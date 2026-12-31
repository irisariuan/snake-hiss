package ruleset

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
)

func inHiss(t *testing.T, text string) *Rules {
	t.Helper()
	d, errs := CompileHiss(text, func(asn int) *Prefixes {
		if asn == 13335 {
			return NewPrefixes([]netip.Prefix{netip.MustParsePrefix("104.16.0.0/13")})
		}
		return nil
	})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	return d
}

// know tells facts: "app=curl port=443".
func know(facts string) func(string, map[string]*hiss.Node) (hiss.Value, bool) {
	return func(fact string, in map[string]*hiss.Node) (hiss.Value, bool) {
		for _, f := range strings.Fields(facts) {
			k, v, _ := strings.Cut(f, "=")
			if k != fact {
				continue
			}
			if in["name"] != nil {
				return hiss.Yes(in["name"].Value().Text == v), true
			}
			kind := hiss.Word
			if fact == "port" {
				kind = hiss.Number
			}
			x, err := hiss.ParseValue(v, kind)
			return x, err == nil
		}
		return hiss.Value{}, false
	}
}

func (a Answer) short() string {
	s := [...]string{"none", "leave", "drop", "route"}[a.What]
	if a.DropType != "" {
		s += " " + a.DropType
	}
	if a.To != "" {
		s += " to " + a.To
	}
	if a.Unsure != "" {
		s += " unsure"
	}
	return s
}

func TestHissAnswers(t *testing.T) {
	const here = "app=curl port=443 protocol=tcp network=Home"
	for _, x := range []struct{ rules, name, addr, facts, want string }{
		{"a.example\nb.a.example -> drop(reply: pretend)", "x.b.a.example", "192.0.2.1", here, "drop pretend"},
		{"a.example\n!b.a.example", "b.a.example", "192.0.2.1", here, "leave"},
		{"a.example -> redirect(b.example)", "a.example", "192.0.2.1", here, "route to b.example"},
		{"a.example -> redirect(10.0.0.1)", "a.example", "192.0.2.1", here, "route to 10.0.0.1"},
		{"AS13335 -> drop", "a.example", "104.16.1.1", here, "drop"},
		{"AS13335 -> drop\n**", "a.example", "192.0.2.1", here, "route"},
		{"AS64500 -> drop\n**", "a.example", "192.0.2.1", here, "route"}, // its list is not there
		{"a.example and port == 8443 -> drop\na.example", "a.example", "192.0.2.1", here, "route"},
		// What is not known never opens a way.
		{"a.example and port == 8443 -> drop\na.example", "a.example", "192.0.2.1", "", "drop"},
		{"!(a.example and network('Home'))\na.example", "a.example", "192.0.2.1", "", "route"},
		{"a.example and network('Home')", "a.example", "192.0.2.1", "", "none unsure"},
		{"a.example and network('Home')", "a.example", "192.0.2.1", here, "route"},
		{"app('curl')", "", "192.0.2.1", here, "route"},
		{"192.0.2.0/24\nnot 192.0.2.0/24 -> drop", "", "192.0.2.1", here, "route"},
		// A lookup goes where connections may go, whatever the conditions say.
		{"if connected(v.example) { a.example }", "a.example", "", here, "route"},
		{"a.example and port == 8443", "a.example", "", here, "route"},
		{"port == 8443 -> route", "a.example", "", here, "none unsure"},
		{"a.example and port == 8443 -> drop", "a.example", "", here, "none"},
		{"~a.ex -> drop\na.example and port == 1", "a.example", "", here, "drop"},
		{"AS13335\n192.0.2.0/24\nnot 192.0.2.0/24 -> drop", "a.example", "", here, "drop"},
		{"if connected(v.example) { a.example }", "a.example", "192.0.2.1", here, "none"},
	} {
		f := Flow{Facts: know(x.facts)}
		if x.name != "" {
			f.Names = []string{x.name}
		}
		if f.Lookup = x.addr == ""; !f.Lookup {
			f.Dst = netip.MustParseAddr(x.addr)
		}
		if got := Match(1, []*Rules{inHiss(t, x.rules)}, f).short(); got != x.want {
			t.Errorf("%s\n%s %s (%s): %s, not %s", x.rules, x.name, x.addr, x.facts, got, x.want)
		}
	}
	d := inHiss(t, "~a.ex -> drop\na.example")
	if got := Match(1, []*Rules{d}, Flow{Names: []string{"a.example"}, Lookup: true, PastDrops: true}); got.short() != "route" || got.Rule != "a.example" {
		t.Error("past drops:", got)
	}
	d = inHiss(t, "@rules 2\n# x\n10.0.0.0/8  ->   drop # why\na.example -> redirect(b.example)")
	if got := Match(1, []*Rules{d}, Flow{Names: []string{"a.example"}, Dst: netip.MustParseAddr("192.0.2.1"), Lead: netip.MustParseAddr("10.0.0.1")}); got.short() != "drop" || got.Rule != "10.0.0.0/8 -> drop" {
		t.Error("lead:", got)
	}
	if n := inHiss(t, "AS13335\nif app('x') { AS64500 -> drop }"); len(n.ASNs()) != 2 || len(n.Missing()) != 1 {
		t.Error("networks", n.ASNs(), n.Missing())
	}
}

func TestHissExtensions(t *testing.T) {
	const rules = "a.example -> drop\nextension('pick') == 'work' -> route\nextension('pick') == 'block' -> drop\nextension('safe', on_fail: drop) == 'yes' and b.example -> route"
	d := inHiss(t, rules)
	for _, x := range []struct {
		name, needs, want string
		said              map[string]Says
	}{
		{"a.example", "", "drop", nil},
		{"c.example", "pick", "none unsure", nil},
		{"c.example", "", "route", map[string]Says{"pick": {Word: "Work"}}},
		{"c.example", "", "none", map[string]Says{"pick": {Yes: true}}},
		{"c.example", "", "drop", map[string]Says{"pick": {Block: true}}},
		{"c.example", "", "none unsure", map[string]Says{"pick": {Failed: true}}},
		{"b.example", "safe", "drop", map[string]Says{"pick": {}}},
		{"b.example", "", "drop", map[string]Says{"pick": {}, "safe": {Failed: true}}},
		{"b.example", "", "route", map[string]Says{"pick": {}, "safe": {Yes: true}}},
		{"b.example", "", "none", map[string]Says{"pick": {}, "safe": {}}},
	} {
		s := &Said{}
		for n, a := range x.said {
			s.Set(n, a)
		}
		got := Match(1, []*Rules{d}, Flow{Names: []string{x.name}, Dst: netip.MustParseAddr("192.0.2.1"), Extensions: s})
		if needs := s.Needs(); got.short() != x.want || needs != x.needs {
			t.Errorf("%s %v: %s, needs %q", x.name, x.said, got.short(), needs)
		}
	}
	if len(d.Extensions()) != 2 {
		t.Error(d.Extensions())
	}
}

func TestHissRemembers(t *testing.T) {
	now := time.Unix(1e9, 0)
	s := NewSessions()
	s.Now = func() time.Time { return now }
	at := netip.MustParseAddr("192.0.2.1")
	ask := func(d *Rules, open bool, names ...string) string {
		return Match(1, []*Rules{d}, Flow{Names: names, Dst: at, Sessions: s, Opening: open}).short()
	}
	want := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %s, not %s", what, got, want)
		}
	}

	// A route that a condition began holds for its time, also by the address.
	d := inHiss(t, "if connected(v.example) { cdn.example -> route(for: 10m) }")
	want("nothing open", ask(d, true, "cdn.example"), "none")
	v := s.Opened("", []string{"v.example"}, netip.MustParseAddr("192.0.2.9"))
	want("only asked", ask(d, false, "cdn.example"), "route")
	v.Close()
	want("asking keeps nothing", ask(d, false, "cdn.example"), "none")
	v = s.Opened("", []string{"v.example"}, netip.MustParseAddr("192.0.2.9"))
	want("opened", ask(d, true, "cdn.example"), "route")
	v.Close()
	now = now.Add(9 * time.Minute)
	want("kept", ask(d, true, "cdn.example"), "route")
	want("by the address", ask(d, false), "route")
	want("for another site there", ask(d, false, "x.example"), "none")
	now = now.Add(11 * time.Minute)
	want("over", ask(d, false, "cdn.example"), "none")

	// drop comes before route, whichever was first; a line with ! before both.
	d = inHiss(t, "on lookup(sw.example) -> drop(for: 10m)\nsw.example -> route(for: 1h)")
	d.Looked(1, Flow{Names: []string{"sw.example"}, Sessions: s}, []netip.Addr{at})
	want("dropped by a lookup", ask(d, true, "sw.example"), "drop")
	now = now.Add(5 * time.Minute)
	want("still", ask(d, true, "sw.example"), "drop")
	now = now.Add(6 * time.Minute)
	want("a connection does not make it longer", ask(d, true, "sw.example"), "route")
	want("left out", ask(inHiss(t, "!sw.example\nsw.example -> route(for: 1h)"), true, "sw.example"), "leave")

	// Rules that are gone take what they decided with them.
	s.Prune(func(int) map[string]bool { return inHiss(t, "x.example -> route(for: 1h)").Texts() })
	want("pruned", ask(d, false), "none")

	// A variable, for each device, that a lookup switches.
	d = inHiss(t, "var lit = false\non lookup(sw.example) -> set($lit, not $lit)\nx.example and $lit -> drop\ny.example -> route, set($lit, true, for: 2h)\non join('Home') -> set($lit, true)\non leave -> set($lit, false)")
	look := func(device string) {
		d.Looked(1, Flow{Device: device, Names: []string{"sw.example"}, Sessions: s}, []netip.Addr{at})
	}
	look("")
	want("switched on", ask(d, true, "x.example"), "drop")
	look("") // the IPv6 address of the same lookup
	want("one lookup", ask(d, true, "x.example"), "drop")
	now = now.Add(time.Minute)
	look("tv")
	want("of another device", ask(d, true, "x.example"), "drop")
	look("")
	want("switched off", ask(d, true, "x.example"), "none")
	want("y", ask(d, false, "y.example"), "route")
	want("asking sets nothing", ask(d, true, "x.example"), "none")
	want("y", ask(d, true, "y.example"), "route")
	want("set", ask(d, true, "x.example"), "drop")
	now = now.Add(2 * time.Hour)
	want("for 2h", ask(d, true, "x.example"), "none")
	d.Joined(s, 1, "Work", true)
	want("another network", ask(d, true, "x.example"), "none")
	d.Joined(s, 1, "Home", true)
	want("home", ask(d, true, "x.example"), "drop")
	d.Joined(s, 1, "Home", false)
	want("left", ask(d, true, "x.example"), "none")
	d.Joined(s, 1, "Home", true)
	s.Prune(func(int) map[string]bool { return nil })
	want("the policy is gone", ask(d, true, "x.example"), "none")
}

func TestHissAbout(t *testing.T) {
	for _, x := range []struct {
		rules, app  string
		some, whole bool
	}{
		{"a.example", "curl", true, false},
		{"app('curl')", "curl", true, true},
		{"app('curl')", "wget", false, false},
		{"app('curl') -> drop", "curl", true, false},
		{"!app('curl')\n**", "curl", false, false},
		{"!(app('curl') and b.example)\n**", "curl", true, false},
		{"if app('curl') { a.example\nb.example -> drop }", "curl", true, false},
		{"if app('curl') { a.example\nb.example -> drop }", "wget", false, false},
		{"not app('curl') -> route", "wget", true, true},
		{"not app('curl') and port == 443 -> route", "curl", false, false},
		{"app('curl') or a.example", "wget", true, false},
		{"!a.example", "curl", false, false},
	} {
		if some, whole := inHiss(t, x.rules).About(Flow{Facts: know("app=" + x.app)}); some != x.some || whole != x.whole {
			t.Errorf("%s: %s %v %v", x.rules, x.app, some, whole)
		}
	}
}
