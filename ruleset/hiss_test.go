package ruleset

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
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
	// A line with ! opens a way: what is not known leaves nothing out.
	for _, x := range []struct{ rules, addr, want string }{
		{"!(a.example and not 10.0.0.0/8)\na.example", "", "route"},
		{"!(a.example and not 10.0.0.0/8)\na.example", "10.0.0.1", "route"},
		{"!(a.example and not 10.0.0.0/8)\na.example", "192.0.2.1", "leave"},
		{"!(a.example and not AS64500)\na.example", "192.0.2.1", "route"},
		{"!(a.example and not AS13335)\na.example", "192.0.2.1", "leave"},
		{"!(a.example and extension('x') != 'bad')\na.example", "192.0.2.1", "route"},
		{"!(a.example and extension('x', on_fail: drop) == 'ok')\na.example", "192.0.2.1", "drop"},
		// What an on lookup or for: rule keeps outlasts it, and lookups go there.
		{"on lookup(a.example) -> route(for: renewed 10m)", "", "route"},
		{"var g = false\nif $g { a.example -> route(for: idle 1h) }", "", "route"},
		{"var g = false\nif $g { a.example -> route }", "", "none"},
		{"if app('nc') { a.example -> route(for: idle 1h) }", "", "none"},
	} {
		f := Flow{Names: []string{"a.example"}, Lookup: x.addr == "", Facts: know(here)}
		if x.addr != "" {
			f.Dst = netip.MustParseAddr(x.addr)
		}
		if got := Match(1, []*Rules{inHiss(t, x.rules)}, f).short(); got != x.want {
			t.Errorf("%s\n%s: %s, not %s", x.rules, x.addr, got, x.want)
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
	d = inHiss(t, "a.example -> redirect(b.example)\n10.0.0.0/8 and network('Home') -> drop")
	if got := Match(1, []*Rules{d}, Flow{Names: []string{"a.example"}, Dst: netip.MustParseAddr("192.0.2.1"), Lead: netip.MustParseAddr("10.0.0.1")}); got.short() != "drop" {
		t.Error("lead, network not known:", got)
	}
	if n := inHiss(t, "AS13335\nif app('x') { AS64500 -> drop }"); len(n.ASNs()) != 2 || len(n.Missing()) != 1 {
		t.Error("networks", n.ASNs(), n.Missing())
	}
}

// A policy and the rule lists that it uses decide together.
func TestHissLists(t *testing.T) {
	texts := []string{
		"@rules 2\nconst x = own.example\nvar own = false\n$x -> route\nads.example\non lookup(*) -> set($own, true)",
		"const x = list.example\nvar listed = true\n$x and $listed -> route\nads.example   ->  drop # why\n!bank.list.example",
		"connected(*) and more.example -> route",
	}
	d, errs := CompileHissAll(texts, nil)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	for name, want := range map[string]string{"own.example": "route", "list.example": "route", "ads.example": "drop", "bank.list.example": "leave", "b.example": "none", "more.example": "none"} {
		a := Match(1, []*Rules{d}, Flow{Names: []string{name}, Dst: netip.MustParseAddr("192.0.2.1"), Sessions: NewSessions()})
		if a.short() != want {
			t.Errorf("%s: %s, want %s", name, a.short(), want)
		}
		if want == "drop" && a.Rule != "ads.example -> drop" {
			t.Errorf("rule %q", a.Rule)
		}
	}
	// * in one text has the sites of the others, and what one leaves out is none.
	set := d.Set()
	for _, r := range set.Rules {
		if r.Part != 2 {
			continue
		}
		site := r.Target.Kids[0].Args[0].Value
		if !site.Site("own.example") || !site.Site("list.example") || site.Site("bank.list.example") || site.Site("b.example") {
			t.Error("* in a list")
		}
	}
	// Lines at the same place in two texts are two.
	d, errs = CompileHissAll([]string{"a.example -> set($p, true)\nvar p = false\nb.example and $p -> drop", "a.example -> set($q, true)\nvar q = false\nc.example and $q -> drop"}, nil)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	s := NewSessions()
	for _, x := range [][2]string{{"c.example", "none"}, {"a.example", "none"}, {"b.example", "drop"}, {"c.example", "drop"}} {
		if a := Match(1, []*Rules{d}, Flow{Names: []string{x[0]}, Dst: netip.MustParseAddr("192.0.2.1"), Sessions: s, Opening: true}); a.short() != x[1] {
			t.Errorf("%s: %s, want %s", x[0], a.short(), x[1])
		}
	}
	d, _ = CompileHissAll([]string{"b.example\na.example and extension('e') == 'yes' -> redirect(r.example)", "a.example -> redirect(s.example)"}, nil)
	said := &Said{}
	Match(1, []*Rules{d}, Flow{Names: []string{"a.example"}, Dst: netip.MustParseAddr("192.0.2.1"), Extensions: said})
	if said.Needs() != "e" {
		t.Error("the extension of the first text is not asked")
	}
	if _, errs := CompileHissAll([]string{"var a = 1", "var a = 2"}, nil); len(errs) != 1 {
		t.Error("two with one name:", errs)
	}
	for text, want := range map[string]bool{"a.example -> drop\n!b.example": false, "a.example": true, "a.example -> redirect(b.example)": true, "# x": false} {
		if d := inHiss(t, text); d.Routes() != want {
			t.Errorf("%q routes: %v", text, !want)
		}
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
		{"c.example", "", "route", map[string]Says{"pick": {Yes: true, Word: "WORK"}}},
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
	d := inHiss(t, "if connected(v.example) { cdn.example -> route(for: idle 10m) }")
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
	d = inHiss(t, "on lookup(sw.example) -> drop(for: renewed 10m)\nsw.example -> route(for: idle 1h)")
	d.Looked(1, Flow{Names: []string{"sw.example"}, Sessions: s}, []netip.Addr{at})
	want("dropped by a lookup", ask(d, true, "sw.example"), "drop")
	now = now.Add(5 * time.Minute)
	want("still", ask(d, true, "sw.example"), "drop")
	now = now.Add(6 * time.Minute)
	want("a connection does not make it longer", ask(d, true, "sw.example"), "route")
	want("left out", ask(inHiss(t, "!sw.example\nsw.example -> route(for: idle 1h)"), true, "sw.example"), "leave")

	// Rules that are gone take what they decided with them.
	s.Prune(func(int) map[string]bool { return inHiss(t, "x.example -> route(for: idle 1h)").Texts() })
	want("pruned", ask(d, false), "none")

	// A variable, for each device, that a lookup switches.
	d = inHiss(t, "var lit = false\non lookup(sw.example) -> set($lit, not $lit)\nx.example and $lit -> drop\ny.example -> route, set($lit, true, for: renewed 2h)\non join('Home') -> set($lit, true)\non leave -> set($lit, false)")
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

// What is kept counts only while its rule could be for the site and the app.
func TestHissKeptFor(t *testing.T) {
	at := netip.MustParseAddr("192.0.2.1")
	for _, by := range []bool{false, true} {
		s := NewSessions()
		s.ByAddress = by
		ask := func(d *Rules, app, name string) string {
			f := Flow{Dst: at, Sessions: s, Opening: true, Facts: know("app=" + app)}
			if name != "" {
				f.Names = []string{name}
			}
			return Match(1, []*Rules{d}, f).short()
		}
		all := func(d *Rules) { s.Prune(func(int) map[string]bool { return d.Texts() }) }
		d := inHiss(t, "if app('curl') { a.example -> drop(for: renewed 10m) }")
		for _, x := range [][3]string{{"curl", "a.example", "drop"}, {"curl", "", "drop"}, {"wget", "a.example", "none"}, {"wget", "", "none"}, {"curl", "b.example", "none"}, {"curl", "a.example", "drop"}} {
			if got := ask(d, x[0], x[1]); got != x[2] {
				t.Error(by, x, got)
			}
		}
		d = inHiss(t, "const sites = a.example|b.example\n$sites -> drop(for: forever)")
		ask(d, "curl", "a.example")
		if l := s.Permanent(); len(l) != 1 || ShownRule(l[0].Rule) != "$sites -> drop(for: forever)" {
			t.Error(l)
		}
		all(inHiss(t, "# more\nconst sites = a.example|b.example\n\n$sites -> drop(for: forever)"))
		if n := len(s.Permanent()); n != 1 {
			t.Error("the same rule:", n)
		}
		d = inHiss(t, "const sites = b.example\n$sites -> drop(for: forever)")
		if got := ask(d, "curl", "a.example"); got != "none" {
			t.Error("taken out:", got)
		}
		all(d)
		if n := len(s.Permanent()); n != 0 {
			t.Error("still there:", n)
		}
	}
}

// What is kept for one app or device does not end what is kept for another, and
// share: reaches whom it names.
func TestHissKeptApart(t *testing.T) {
	now := time.Unix(1e9, 0)
	at := netip.MustParseAddr("192.0.2.1")
	s := NewSessions()
	s.Now = func() time.Time { return now }
	s.Member = func(share, device string) bool { return share == device }
	ask := func(d *Rules, device, facts string) string {
		return Match(1, []*Rules{d}, Flow{Device: device, Names: []string{"a.example"}, Dst: at, Sessions: s, Opening: true, Facts: know(facts)}).short()
	}
	d := inHiss(t, "if app('curl') and connected(v.example) { a.example -> drop(for: renewed 1h) }\nif app('wget') { a.example -> route(for: idle 10m) }")
	v := s.Opened("", []string{"v.example"}, netip.MustParseAddr("192.0.2.9"))
	first := ask(d, "", "app=curl")
	v.Close()
	if a, b, c := ask(d, "", "app=curl"), ask(d, "", "app=wget"), ask(d, "", "app=curl"); first != "drop" || a != "drop" || b != "route" || c != "drop" {
		t.Error(first, a, b, c)
	}
	list := s.Permanent()
	for _, x := range s.List() { // as a program keeps them over a restart
		x.Permanent = true
		list = append(list, x.SavedSession)
	}
	s = NewSessions()
	s.Now = func() time.Time { return now }
	s.Load(list)
	if a := ask(d, "", "app=curl"); a != "drop" || len(list) != 2 {
		t.Error("loaded:", a, list)
	}
	for _, share := range []string{"'phone'", "global"} {
		s = NewSessions()
		s.Member = func(share, device string) bool { return share == device }
		d = inHiss(t, "if device('tv') { a.example -> drop(for: renewed 10m, share: "+share+") }")
		if a, b, c := ask(d, "tv", "device=tv"), ask(d, "phone", "device=phone"), ask(d, "pc", "device=pc"); a != "drop" || b != "drop" || (c == "drop") != (share == "global") {
			t.Error(share, a, b, c)
		}
	}
}

// A program that routes by address has one session for it: a drop takes the
// place of another site's route, and no route that of a drop.
func TestHissByAddress(t *testing.T) {
	at := netip.MustParseAddr("192.0.2.1")
	d := inHiss(t, "a.example -> route(for: idle 10m)\non lookup(b.example) -> drop(for: renewed 10m)")
	for _, first := range []string{"a.example", "b.example"} {
		s := NewSessions()
		s.ByAddress = true
		for range 2 {
			f := Flow{Names: []string{first}, Dst: at, Sessions: s, Opening: true}
			d.Looked(1, f, []netip.Addr{at})
			Match(1, []*Rules{d}, f)
			first = map[string]string{"a.example": "b.example", "b.example": "a.example"}[first]
		}
		if x, ok := s.At(1, "", at); !ok || !x.Drop {
			t.Errorf("%s first: %+v", first, x)
		}
	}
}

// An extension is asked whatever the way is that leads to it.
func TestHissAsksAll(t *testing.T) {
	at, lead := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("10.0.0.1")
	f := Flow{Names: []string{"a.example"}, Dst: at, Lead: lead}
	rev := Flow{Reverse: []string{"x.cdn.net"}, Dst: at}
	for _, x := range []struct {
		rules, needs, want string
		f                  Flow
		said               map[string]Says
	}{
		{"a.example -> redirect(b.example)\nextension('o') == 'x' -> route\n10.0.0.0/8 and extension('guard', on_fail: drop) == 'bad' -> drop", "guard", "drop", f, map[string]Says{"o": {Failed: true}}},
		{"a.example -> redirect(b.example)\n10.0.0.0/8 and extension('guard') == 'bad' -> drop", "guard", "route to b.example", f, nil},
		{"a.example -> redirect(b.example)\n10.0.0.0/8 and extension('guard') == 'bad' -> drop", "", "drop", f, map[string]Says{"guard": {Word: "bad"}}},
		{"a.example -> redirect(b.example)\n10.0.0.0/8 and extension('guard') == 'bad' -> drop", "", "route to b.example", f, map[string]Says{"guard": {Word: "ok"}}},
		{"cdn.net and extension('g') == 'yes' -> route(reverse_dns: true)", "g", "none unsure", rev, nil},
		{"cdn.net and extension('g') == 'yes' -> route(reverse_dns: true)", "", "route", rev, map[string]Says{"g": {Yes: true}}},
		{"cdn.net and network('Home') -> route(reverse_dns: true)", "", "none unsure", rev, nil},
	} {
		x.f.Extensions = &Said{}
		for n, a := range x.said {
			x.f.Extensions.Set(n, a)
		}
		got := Match(1, []*Rules{inHiss(t, x.rules)}, x.f).short()
		if needs := x.f.Extensions.Needs(); got != x.want || needs != x.needs {
			t.Errorf("%s %v: %s, needs %q", x.rules, x.said, got, needs)
		}
	}
	// The addresses that a lookup led to are known then.
	s := NewSessions()
	d := inHiss(t, "on lookup(a.example) and 192.0.2.0/24 -> drop(for: renewed 10m)")
	d.Looked(1, Flow{Names: []string{"a.example"}, Sessions: s}, []netip.Addr{lead, at})
	for addr, want := range map[netip.Addr]string{at: "drop", lead: "none"} {
		if got := Match(1, []*Rules{d}, Flow{Names: []string{"a.example"}, Dst: addr, Sessions: s}).short(); got != want {
			t.Error(addr, got)
		}
	}
}

// Rules ask what Sessions know, and platforms may lock what they like.
func TestHissLocks(t *testing.T) {
	s := NewSessions()
	d := inHiss(t, "on lookup(a.example) -> route(for: renewed 10m)\n!(192.0.2.0/24 and connected(v.example))\na.example and connected(v.example) and app('curl') -> drop(for: renewed 10m)")
	f := Flow{Names: []string{"a.example"}, Sessions: s, Opening: true, Facts: func(string, map[string]*hiss.Node) (hiss.Value, bool) {
		if !s.mu.TryLock() {
			t.Error("Sessions are locked")
			return hiss.Value{}, false
		}
		s.mu.Unlock()
		return hiss.Yes(true), true
	}}
	done := make(chan bool)
	go func() {
		at := netip.MustParseAddr("192.0.2.1")
		d.Looked(1, f, []netip.Addr{at})
		s.Opened("", []string{"v.example"}, at)
		d.Looked(1, f, []netip.Addr{at})
		f.Dst = netip.MustParseAddr("198.51.100.1")
		for range 2 {
			if got := Match(1, []*Rules{d}, f).short(); got != "drop" {
				t.Error(got)
			}
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("stuck")
	}
}

func TestHissVars(t *testing.T) {
	s := NewSessions()
	d := inHiss(t, "var n = false\na.example -> set($n, not $n)\nb.example and $n -> drop")
	at := netip.MustParseAddr("192.0.2.1")
	var wg sync.WaitGroup
	for range 101 {
		wg.Go(func() {
			Match(1, []*Rules{d}, Flow{Names: []string{"a.example"}, Dst: at, Sessions: s, Opening: true})
		})
	}
	wg.Wait()
	if got := Match(1, []*Rules{d}, Flow{Names: []string{"b.example"}, Dst: at, Sessions: s}).short(); got != "drop" {
		t.Error("turned 101 times:", got)
	}
	now := time.Unix(1e9, 0)
	s.Now = func() time.Time { return now }
	for i := range maxVars + 10 {
		now = now.Add(time.Millisecond)
		Match(1, []*Rules{d}, Flow{Device: strconv.Itoa(i), Names: []string{"a.example"}, Dst: at, Sessions: s, Opening: true})
	}
	if n := len(s.vars); n > maxVars || n < maxVars/2 {
		t.Error(n, "variables")
	}
}

// Two requests at once that count both count, and what nothing comes out of is not set.
func TestHissCounts(t *testing.T) {
	s := NewSessions()
	d := inHiss(t, "var n = 0\nvar who = 'me'\na.example -> set($n, $n + 1), set($who, joined($who, '!'))\nc.example -> set($n, number($who))\nb.example and $n * 2 == 202 and length($who) - 2 == 101 -> drop")
	at := netip.MustParseAddr("192.0.2.1")
	var wg sync.WaitGroup
	for range 101 {
		wg.Go(func() {
			Match(1, []*Rules{d}, Flow{Names: []string{"a.example"}, Dst: at, Sessions: s, Opening: true})
		})
	}
	wg.Wait()
	for range 2 {
		if got := Match(1, []*Rules{d}, Flow{Names: []string{"b.example"}, Dst: at, Sessions: s}).short(); got != "drop" {
			t.Error("counted 101 times:", got)
		}
		Match(1, []*Rules{d}, Flow{Names: []string{"c.example"}, Dst: at, Sessions: s, Opening: true})
	}
}

// A variable outside of a block can be from a request, and go into a page.
func TestHissCalculatesSafely(t *testing.T) {
	s := NewSessions()
	d := inHiss(t, "var v = ''\nvar w = ''\na.example -> set($v, slice($v, from: 1, to: 4)), set($w, slice($v, from: 2))")
	k := varKey{policy: 1}
	s.setVars(k, []varSet{{name: "v", v: hiss.Value{Kind: hiss.Text, Text: "abc&amp;#39;"}}}, d.hiss.set, s.Now())
	Match(1, []*Rules{d}, Flow{Names: []string{"a.example"}, Dst: netip.MustParseAddr("192.0.2.1"), Sessions: s, Opening: true})
	now := s.varsOf(k, d.hiss.set)
	if now["v"].Text != "abc&amp;" || now["w"].Text != "bc&amp;#39;" {
		t.Errorf("%+v", now)
	}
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
		{"on join('Home') -> set($x, true)\nvar x = false\nif app('curl') { a.example }", "wget", false, false},
	} {
		if some, whole := inHiss(t, x.rules).About(Flow{Facts: know("app=" + x.app)}); some != x.some || whole != x.whole {
			t.Errorf("%s: %s %v %v", x.rules, x.app, some, whole)
		}
	}
}

func TestRoutesByLookup(t *testing.T) {
	for _, x := range []struct {
		rules string
		want  bool
	}{
		{"on lookup(a.example) -> route(for: renewed 10m)", true},
		{"b.example, on lookup(a.example) -> route(for: renewed 10m)", true},
		{"on lookup(b.example) -> route(for: renewed 10m)", false},
		{"a.example -> route(for: idle 10m)", false},
		{"a.example and network('Office')", false},
		{"on lookup(a.example) and network('Office') -> route(for: renewed 10m)", false},
		{"on lookup(a.example) -> route(for: renewed 10m)\non lookup(a.example) and network('Office') -> drop(for: renewed 10m)", false},
		{"on lookup(a.example) -> route(for: renewed 10m)\n!a.example", false},
		{"var x = false\non lookup(a.example) -> set($x, true)\na.example and $x", false},
	} {
		d := inHiss(t, x.rules)
		f := Flow{Names: []string{"a.example"}, Sessions: NewSessions(), Facts: func(string, map[string]*hiss.Node) (hiss.Value, bool) { return hiss.Value{}, false }}
		if got := d.RoutesByLookup(1, f); got != x.want {
			t.Errorf("%s: %v", x.rules, got)
		}
	}
}

// The night of Friday goes from Friday noon to Saturday noon.
func TestNightOf(t *testing.T) {
	at := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC) // a Friday
	now := at
	s := NewSessions()
	s.Now = func() time.Time { return now }
	d := inHiss(t, "@rules 2.1\na.example and night_of == fri and time in 22:00..07:00 -> drop\nb.example and night_of == fri -> drop\non time(01:00) and night_of == fri -> turn_on('A')\non time(23:00) and night_of == fri -> turn_on('B')")
	dropped := func(site string) bool {
		return strings.Contains(Match(1, []*Rules{d}, Flow{Names: []string{site}, Dst: netip.MustParseAddr("192.0.2.1"), Sessions: s}).short(), "drop")
	}
	for i := range 48 * 4 {
		now = at.Add(time.Duration(i) * 15 * time.Minute)
		night := i >= 12*4 && i < 36*4
		if got := dropped("b.example"); got != night {
			t.Errorf("%v: %v", now, got)
		}
		if got, want := dropped("a.example"), i >= 22*4 && i <= 31*4; got != want {
			t.Errorf("%v: %v", now, got)
		}
	}
	var on []string
	for h := range 48 {
		from := at.Add(time.Duration(h)*time.Hour - time.Second)
		for _, x := range d.Due(from, from.Add(time.Hour)) {
			for _, turn := range d.Clock(s, 1, x, nil) {
				on = append(on, turn.Policy+" "+x.At.Format("Mon 15:04"))
			}
		}
	}
	if got := strings.Join(on, ", "); got != "B Fri 23:00, A Sat 01:00" {
		t.Error(got)
	}
}

func TestClock(t *testing.T) {
	d, errs := CompileHiss(`var night = false
on time(22:00) -> set($night, true), turn_on("Work")
on time(07:00) and weekday == sat -> turn_off("Work")
on time(02:30) and network("Home") -> turn_on("Home")
on time(03:30) -> turn_off("Late")
$night and a.example -> drop`, nil)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip(err)
	}
	s := NewSessions()
	home := true
	facts := func(fact string, in map[string]*hiss.Node) (hiss.Value, bool) {
		return hiss.Yes(in["name"].Value().Text == "Home"), fact == "network" && home
	}
	run := func(from, to time.Time) (out []Turn) {
		for _, at := range d.Due(from, to) {
			out = append(out, d.Clock(s, 1, at, facts)...)
		}
		return out
	}
	on := func(day, h, m, sec int) time.Time { return time.Date(2026, 3, day, h, m, sec, 0, berlin) }
	work, off, atHome, late := Turn{"Work", true}, Turn{"Work", false}, Turn{"Home", true}, Turn{"Late", false}
	for _, x := range []struct {
		from, to time.Time
		want     []Turn
	}{
		{on(5, 21, 59, 30), on(5, 22, 0, 0), []Turn{work}},
		{on(5, 22, 0, 0), on(5, 22, 0, 59), nil}, // each time once
		{on(5, 22, 30, 0), on(6, 9, 0, 0), []Turn{atHome, late}},
		{on(6, 6, 0, 0), on(7, 7, 30, 0), []Turn{work, atHome, late, off}[0:]}, // a day at most, Friday's 7:00 is no Saturday
		{on(1, 6, 0, 0), on(7, 7, 30, 0), []Turn{work, atHome, late, off}},
		{on(7, 9, 0, 0), on(7, 8, 0, 0), nil},                                                        // the clock was put back
		{on(29, 1, 0, 0), on(29, 4, 0, 0), []Turn{atHome, late}},                                     // 2:30 is not there
		{on(29, 1, 0, 0).AddDate(0, 7, -4), on(29, 4, 0, 0).AddDate(0, 7, -4), []Turn{atHome, late}}, // there twice
	} {
		if got := run(x.from, x.to); !slices.Equal(got, x.want) {
			t.Errorf("%v to %v: %v", x.from, x.to, got)
		}
	}
	if v := s.varsOf(varKey{policy: 1}, d.hiss.set); v["night"].Num != 1 {
		t.Error(v)
	}
	// It counts for each device, until that sets the variable itself.
	now := on(5, 22, 0, 0)
	s.Now = func() time.Time { return now }
	d, _ = CompileHiss("var night = false\non time(22:00) -> set($night, true, for: renewed 2h)\nday.example -> set($night, false)\nif $night { a.example -> drop }", nil)
	drops := func(device string) bool {
		v := s.varsOf(varKey{policy: 2, device: device}, d.hiss.set)
		return v["night"].Num == 1
	}
	d.Clock(s, 2, d.Due(now.Add(-time.Second), now)[0], facts)
	if !drops("") || !drops("tv") {
		t.Error("the clock is for all")
	}
	now = now.Add(time.Minute)
	s.setVars(varKey{policy: 2, device: "tv"}, []varSet{{name: "night", v: hiss.Yes(false)}}, d.hiss.set, now)
	if !drops("") || drops("tv") {
		t.Error("the TV has its own")
	}
	if now = now.Add(2 * time.Hour); drops("") {
		t.Error("for: is over")
	}
	d.Clock(s, 2, d.Due(on(6, 21, 0, 0), on(6, 22, 0, 0))[0], facts)
	if now = on(6, 22, 1, 0); !drops("tv") {
		t.Error("the clock was later")
	}
	d, _ = CompileHiss("on time(02:30) and network(\"Home\") -> turn_on(\"Home\")\non time(02:30) and not network(\"x\") -> turn_on(\"No\")\non time(02:30) -> turn_on(\"Work\")", nil)
	if home = false; !slices.Equal(run(on(5, 2, 0, 0), on(5, 3, 0, 0)), []Turn{work}) {
		t.Error("it is not known where")
	}
	if got := Turns(d.Set()); !slices.Equal(got, []string{"Home", "No", "Work"}) {
		t.Error(got)
	}
	if none, _ := CompileHiss("a.example", nil); none.Timed() || none.Due(on(1, 0, 0, 0), on(2, 0, 0, 0)) != nil {
		t.Error("no rule has a time")
	}
}

// Where the clocks go forward at midnight, 0:00 is not there. And of two lines that
// disagree the order does not count.
func TestClockAtMidnight(t *testing.T) {
	havana, err := time.LoadLocation("America/Havana")
	if err != nil {
		t.Skip(err)
	}
	at := time.Date(2026, 3, 8, 6, 0, 0, 0, havana)
	for _, text := range []string{
		"on time(00:00) and weekday == sun -> turn_on('A')\non time(00:00) and weekday != sat -> turn_off('A')",
		"on time(00:00) and weekday != sat -> turn_off('A')\non time(00:00) and weekday == sun -> turn_on('A')",
	} {
		d := inHiss(t, text)
		var got []Turn
		for _, m := range d.Due(at.Add(-12*time.Hour), at) {
			got = append(got, d.Clock(NewSessions(), 1, m, know(""))...)
		}
		if !slices.Equal(got, []Turn{{"A", true}}) {
			t.Error(got)
		}
	}
}

// What is shared with all devices is still so after a restart.
func TestSharedKept(t *testing.T) {
	d := inHiss(t, "if device('tv') { a.example -> drop(for: renewed 10m, share: global) }")
	ask := func(s *Sessions, device string) string {
		f := Flow{Device: device, Names: []string{"a.example"}, Dst: netip.MustParseAddr("192.0.2.1"), Opening: true, Sessions: s, Facts: know("device=" + device)}
		return Match(1, []*Rules{d}, f).short()
	}
	s, s2 := NewSessions(), NewSessions()
	if ask(s, "tv") != "drop" || !slices.ContainsFunc(s.List(), func(x Session) bool { return x.Shared }) {
		t.Fatal(s.List())
	}
	var list []SavedSession
	for _, x := range s.List() {
		x.Permanent = true
		list = append(list, x.SavedSession)
	}
	s2.Load(list)
	if got := ask(s2, "pc"); got != "drop" {
		t.Error(got)
	}
}

// In the hour that is left out, the earlier time is first, whatever the order.
func TestClockLeftOut(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip(err)
	}
	at := time.Date(2026, 3, 29, 4, 0, 0, 0, berlin)
	for _, text := range []string{"on time(02:30) -> turn_on('A')\non time(03:30) -> turn_off('A')", "on time(03:30) -> turn_off('A')\non time(02:30) -> turn_on('A')"} {
		d := inHiss(t, text)
		if due := d.Due(at.Add(-3*time.Hour), at); len(due) != 2 || due[0].Minute != 150 || due[1].Minute != 210 {
			t.Error(due)
		}
	}
}

func extensions21(t testing.TB) hiss.Extensions {
	t.Helper()
	var all []*hiss.Declared
	for _, l := range []string{"good(): boolean", "risk(level: number[] = 1): number", "!lesson(subject: text)", "!bell"} {
		d, err := hiss.Declare(strings.TrimPrefix(l, "!"), l[0] == '!')
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, d)
	}
	return func(name string) ([]*hiss.Declared, bool) { return all, name == "Kids" }
}

// A function of an extension is asked when its answer can change what is decided, and
// without one its rule does not count.
func TestHissCalls(t *testing.T) {
	yes, no := Told{Value: hiss.Yes(true)}, Told{Value: hiss.Yes(false)}
	num := func(n float64) Told { return Told{Value: hiss.Value{Kind: hiss.Number, Num: n}} }
	failed, watches := Told{Failed: true}, Told{Watches: true}
	for _, x := range []struct {
		rules string
		good  Told
		want  string
		asks  int
	}{
		{"a.example and good() -> drop\na.example", yes, "drop", 1},
		{"a.example and good() -> drop\na.example", no, "route", 1},
		{"a.example and good() -> drop\na.example", failed, "route", 1},
		{"a.example and good() -> drop\na.example", num(1), "route", 1},
		{"a.example and good() -> drop\na.example", watches, "route", 1},
		{"a.example and not good() -> drop\na.example", no, "drop", 1},
		{"a.example and not good() -> drop\na.example", failed, "route", 1},
		{"a.example and not good() -> drop\na.example", watches, "route", 1},
		{"a.example and good(on_fail: drop) -> route", failed, "drop", 1},
		{"a.example and good(on_fail: drop) -> route", watches, "none", 1},
		{"a.example and good(on_fail: drop) -> route", no, "none", 1},
		{"a.example and good() -> route", failed, "none unsure", 1},
		{"a.example and good() -> route", watches, "none", 1},
		{"a.example and not good() -> route", failed, "none unsure", 1},
		{"!(a.example and good())\na.example", yes, "leave", 1},
		{"!(a.example and good())\na.example", no, "route", 1},
		{"!(a.example and good())\na.example", failed, "route", 1},
		{"!(a.example and good())\na.example", watches, "route", 1},
		{"!(a.example and good(on_fail: drop))\na.example", failed, "drop", 1},
		{"b.example and good() -> drop\na.example", yes, "route", 0},
		{"a.example -> drop\na.example and good() -> route", yes, "drop", 0},
		{"a.example and port == 80 and good(on_fail: drop) -> route\na.example", failed, "route", 0},
		{"a.example and risk(1|2) > 5 -> drop", num(6), "drop", 1},
		{"a.example and risk(1|2) > 5 -> drop", num(5), "none", 2},
		{"a.example and risk(1) > 5 and risk(2) > 5 -> drop", num(5), "none", 1},
		{"a.example and risk(1) > 5 -> drop\na.example and risk(1) < 3 -> route", num(1), "route", 1},
		// What fits without the answer, or could, still does.
		{"a.example and (port == 443 or good()) -> drop\na.example", failed, "drop", 0},
		{"a.example and (app('x') or good()) -> drop\na.example", failed, "drop", 1},
		{"a.example and (app('x') or good()) -> drop\na.example", watches, "drop", 1},
		{"a.example and not (good() and app('x')) -> drop\na.example", failed, "drop", 1},
		// Nobody is asked where it makes no difference, and then nothing is blocked.
		{"a.example\na.example and good(on_fail: drop) -> route", failed, "route", 0},
		{"a.example and good() and extension('x') == 'yes' -> route", yes, "none unsure", 1},
		{"a.example -> route, prioritize(1)\na.example and good(on_fail: drop) -> drop", failed, "route", 0},
		{"a.example -> drop\na.example and good() -> route, prioritize(1)", yes, "route", 1},
		{"a.example and port == 443 -> route\na.example and good() -> route(for: 1h)", yes, "route", 1},
		{"a.example -> route, prioritize(1)\nextension('x', on_fail: drop) == 'yes' -> drop", yes, "route", 0},
		{"a.example -> drop\na.example and good() -> route, prioritize(1)", failed, "drop", 1},
	} {
		for _, have := range []hiss.Extensions{extensions21(t), nil} {
			d, errs := CompileHissWith([]string{"@rules 2.1\nuse good, risk from extension \"Kids\"\n" + x.rules}, nil, have)
			if len(errs)+len(d.Set().OnSave) > 0 {
				t.Fatal(x.rules, errs, d.Set().OnSave)
			}
			s, asks := &Said{}, 0
			f := Flow{Names: []string{"a.example"}, Dst: netip.MustParseAddr("192.0.2.1"), Facts: know("port=443"), Extensions: s}
			var got Answer
			for {
				got = Match(1, []*Rules{d}, f)
				if name := s.Needs(); name != "" {
					s.Set(name, Says{Failed: true})
				} else if q := s.Asks(); q != nil {
					asks++
					s.Tell(q, x.good)
				} else {
					break
				}
			}
			if have == nil { // as if it failed, and nobody is asked
				if x.good.Failed && got.short() != x.want || asks != 0 {
					t.Errorf("%s without extensions: %s, asked %d times", x.rules, got.short(), asks)
				}
				continue
			}
			if got.short() != x.want || asks != x.asks {
				t.Errorf("%s with %+v: %s, asked %d times", x.rules, x.good, got.short(), asks)
			}
			f.Extensions = nil
			if was := Match(1, []*Rules{d}, f); x.good.Failed && was.short() != x.want {
				t.Errorf("%s with nobody to ask: %s", x.rules, was.short())
			}
		}
	}
	d, _ := CompileHissWith([]string{"@rules 2.1\nuse good from extension \"Kids\"\na.example and good()", "@rules 2.1\nuse bell from extension \"KIDS\"\nextension('other') == 'yes' -> route"}, nil, nil)
	if got := strings.Join(d.Extensions(), ","); got != "other,Kids" {
		t.Error(got)
	}
}

// A trigger of an extension sets variables for the device whose traffic it was.
func TestHissStarted(t *testing.T) {
	d, errs := CompileHissWith([]string{"@rules 2.1\nuse lesson, bell from extension \"Kids\"\nvar done = false\nvar home = false\non lesson(\"maths\") -> set($done, true, for: 1h)\non bell and network(\"Home\") -> set($home, true)\n$done and a.example -> drop\n$home and b.example -> drop"}, nil, extensions21(t))
	if len(errs)+len(d.Set().OnSave) > 0 {
		t.Fatal(errs, d.Set().OnSave)
	}
	s := NewSessions()
	what := func(device, site string) string {
		return Match(1, []*Rules{d}, Flow{Device: device, Names: []string{site}, Dst: netip.MustParseAddr("192.0.2.1"), Sessions: s}).short()
	}
	start := func(trigger, text, facts string) {
		d.Started(1, Flow{Device: "tablet", Sessions: s, Facts: know(facts)}, "kids", trigger, text)
	}
	start("lesson", "art", "network=Home")
	start("bell", "", "network=Work")
	if what("tablet", "a.example") != "none" || what("tablet", "b.example") != "none" {
		t.Error("another text, or another network, starts it")
	}
	start("lesson", "maths", "")
	start("bell", "", "network=Home")
	if what("tablet", "a.example") != "drop" || what("tablet", "b.example") != "drop" {
		t.Error("it is not started")
	}
	if what("phone", "a.example") != "none" {
		t.Error("it counts for another device")
	}
}

// Of two extensions one only watches; and a rule without names is asked for when the
// address has one.
func TestHissCallsMore(t *testing.T) {
	both := func(name string) ([]*hiss.Declared, bool) { return must2(extensions21(t)("Kids")), true }
	run := func(rules string, f Flow, told map[string]Told) string {
		d, errs := CompileHissWith([]string{"@rules 2.1\nuse good as a, risk from extension \"A\"\nuse good as b from extension \"B\"\n" + rules}, nil, both)
		if len(errs)+len(d.Set().OnSave) > 0 {
			t.Fatal(errs, d.Set().OnSave)
		}
		f.Extensions, f.Sessions = &Said{}, NewSessions()
		for {
			got := Match(1, []*Rules{d}, f)
			q := f.Extensions.Asks()
			if q == nil {
				return got.short()
			}
			f.Extensions.Tell(q, told[q.Extension])
		}
	}
	yes, failed := Told{Value: hiss.Yes(true)}, Told{Failed: true}
	at := netip.MustParseAddr("192.0.2.1")
	named := Flow{Names: []string{"a.example"}, Dst: at, Facts: know("port=443")}
	if got := run("a.example and (a() or b()) -> drop\na.example", named, map[string]Told{"A": {Watches: true}, "B": yes}); got != "drop" {
		t.Error("one that only watches silences the other:", got)
	}
	if got := run("a.example and (a() or b(on_fail: drop)) -> route", named, map[string]Told{"A": {Watches: true}, "B": failed}); got != "drop" {
		t.Error(got)
	}
	look := Flow{Names: []string{"a.example"}, Lookup: true}
	if got := run("a.example and (port == 443 or a()) -> route", look, map[string]Told{"A": {Watches: true}}); got != "route" {
		t.Error("the name is asked for outside of the tunnel:", got)
	}
	if got := run("192.0.2.0/24 and not r.example and a() -> drop\nr.example -> route(reverse_dns: true)", Flow{Reverse: []string{"r.example"}, Dst: at}, map[string]Told{"A": yes}); got != "drop" {
		t.Error("not asked about an address without a name:", got)
	}
	led := named
	led.Lead = netip.MustParseAddr("10.0.0.9")
	if got := run("10.0.0.0/8 -> drop\na.example and (192.0.2.0/24 or a()) -> route, prioritize(1)", led, map[string]Told{"A": yes}); got != "route" {
		t.Error("what comes before the drop of where it leads is not asked:", got)
	}
	var many strings.Builder
	for i := range 200 {
		fmt.Fprintf(&many, "a.example and risk(%d) > 5 -> drop\n", i)
	}
	began := time.Now()
	run(many.String(), named, map[string]Told{"A": {}})
	if d := time.Since(began); d > time.Second {
		t.Error(d)
	}
}

func must2(d []*hiss.Declared, _ bool) []*hiss.Declared { return d }

// Without an order of the lines, what is kept and what becomes of a lookup go by the
// lines that count, not by all that fit.
func TestHissUnorderedKept(t *testing.T) {
	now := time.Unix(1e9, 0)
	at := netip.MustParseAddr("192.0.2.1")
	for _, x := range []struct{ rules, after5m, after30m string }{
		{"a.example -> route(for: idle 10m)\n~a -> route(for: idle 1h)", "route", "route"},
		{"~a -> route(for: idle 1h)\na.example -> route(for: idle 10m)", "route", "route"},
		{"~a -> drop(for: renewed 1h)\na.example -> route(for: idle 10m), prioritize(1)", "route", "none"},
	} {
		s := NewSessions()
		s.Now = func() time.Time { return now }
		d := inHiss(t, strings.ReplaceAll("v.example\n"+x.rules, " ->", " and connected(v.example) ->"))
		ask := func() string {
			return Match(1, []*Rules{d}, Flow{Names: []string{"a.example"}, Dst: at, Sessions: s, Opening: now.Unix() == 1e9}).short()
		}
		v := s.Opened("", []string{"v.example"}, netip.MustParseAddr("192.0.2.9"))
		ask()
		v.Close()
		now = now.Add(5 * time.Minute)
		a := ask()
		now = now.Add(25 * time.Minute)
		if b := ask(); a != x.after5m || b != x.after30m {
			t.Errorf("%s: %s, %s", x.rules, a, b)
		}
		now = time.Unix(1e9, 0)
	}
	// While a drop is not known there is none that decides.
	for _, x := range []string{"a.example and port == 443 -> drop(for: renewed 10m)", "@rules 2\na.example and port == 443 -> drop(for: 10m)"} {
		if got := Match(1, []*Rules{inHiss(t, x)}, Flow{Names: []string{"a.example"}, Dst: at, Sessions: NewSessions(), Opening: true}).short(); got != "drop" {
			t.Errorf("%s: %s", x, got)
		}
	}
	// A policy in version 2 has the order of its lines, whatever its lists are in.
	for _, version := range []string{"2", "2.1"} {
		lists, errs := CompileHissAll([]string{"@rules 2\n~a -> drop\na.example -> drop(for: 1h)\n~x.ex -> drop\nx.example -> drop(dns: true)", "@rules " + version + "\nb.example -> route"}, nil)
		if len(errs) > 0 {
			t.Fatal(errs)
		}
		kept := NewSessions()
		Match(1, []*Rules{lists}, Flow{Names: []string{"a.example"}, Dst: at, Sessions: kept, Opening: true})
		if got := Match(1, []*Rules{lists}, Flow{Dst: at, Sessions: kept}).short(); got != "drop" {
			t.Error("with lists:", got)
		}
		if _, refused := lists.RefusesLookup(1, Flow{Names: []string{"x.example"}, Sessions: kept}); !refused {
			t.Error("with lists: looked up")
		}
	}
	lifted, _ := CompileHissAll([]string{"@rules 2\nb.example", "~ads -> drop(dns: true)\nads.shop.example -> route, prioritize(10)"}, nil)
	if _, refused := lifted.RefusesLookup(1, Flow{Names: []string{"ads.shop.example"}, Sessions: NewSessions()}); refused {
		t.Error("the list lifts it above its drop")
	}
	// What the reverse name routes is kept.
	s := NewSessions()
	d := inHiss(t, "a.example -> route(reverse_dns: true, for: idle 1h)")
	first := Match(1, []*Rules{d}, Flow{Dst: at, Reverse: []string{"a.example"}, Sessions: s, Opening: true}).short()
	if then := Match(1, []*Rules{d}, Flow{Dst: at, Sessions: s}).short(); first != "route" || then != "route" {
		t.Error(first, then)
	}
	for _, x := range []struct {
		rules string
		want  bool
	}{
		{"~a -> drop(dns: true)", true},
		{"~a -> drop(dns: true)\na.example -> drop(reply: pretend)", true},
		{"~a -> drop(dns: true)\na.example -> route, prioritize(1)", false},
		{"~a -> route, prioritize(1)\na.example -> drop(dns: true)", false},
	} {
		_, got := inHiss(t, x.rules).RefusesLookup(1, Flow{Names: []string{"a.example"}, Sessions: NewSessions()})
		if got != x.want {
			t.Errorf("%s: %v", x.rules, got)
		}
	}
}

// A redirect can name several destinations and a port, and what refuses addresses goes by
// the new port too.
func TestRedirectElsePort(t *testing.T) {
	d := inHiss(t, "@rules 2.1\na.example -> redirect(x.example else 192.0.2.7, port: 8443)\nb.example -> redirect(x.example)\n192.0.2.0/24 and port == 8443 -> drop\n198.51.100.0/24 and port == 443 -> drop")
	ask := func(site, lead string) Answer {
		f := Flow{Names: []string{site}, Dst: netip.MustParseAddr("203.0.113.1"), Sessions: NewSessions(), Facts: func(fact string, _ map[string]*hiss.Node) (hiss.Value, bool) {
			return hiss.Value{Kind: hiss.Number, Num: 443}, fact == "port"
		}}
		if lead != "" {
			f.Lead = netip.MustParseAddr(lead)
		}
		return Match(1, []*Rules{d}, f)
	}
	a := ask("a.example", "")
	if a.To != "x.example" || a.Port != 8443 || strings.Join(a.Else(), " ") != "192.0.2.7" {
		t.Errorf("%+v", a)
	}
	if b := ask("b.example", ""); b.To != "x.example" || b.Port != 0 || len(b.Else()) != 0 {
		t.Errorf("%+v", b)
	}
	for _, x := range []struct {
		site, lead string
		drop       bool
	}{{"a.example", "192.0.2.7", true}, {"a.example", "198.51.100.1", false}, {"b.example", "192.0.2.7", false}, {"b.example", "198.51.100.1", true}} {
		if got := ask(x.site, x.lead); (got.What == Drop) != x.drop {
			t.Errorf("%v: %+v", x, got)
		}
	}
	// A lookup has no port yet, so neither where it leads nor what comes with that is known.
	if got := Match(1, []*Rules{inHiss(t, "@rules 2.1\na.example and port == 443 -> redirect(192.0.2.10 else 192.0.2.11, port: 8443)")}, Flow{Names: []string{"a.example"}, Lookup: true}); got.What != Route || got.To != "" || got.Port != 0 || len(got.Else()) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestSwitches(t *testing.T) {
	d := inHiss(t, "on join('Home') -> turn_off('VPN'), turn_on('NAS')\non leave('Home') -> turn_on('VPN')\non join -> turn_on('Any')\non leave -> turn_on('VPN')\non time(08:00) -> turn_off('Clock')\non join('Work') -> turn_off('NAS')\non join('Work') -> turn_on('NAS'), prioritize(1)")
	s := NewSessions()
	for _, x := range []struct {
		at   string
		on   bool
		want []Turn
	}{
		{"Home", true, []Turn{{"VPN", false}, {"NAS", true}, {"Any", true}}},
		{"Home", false, []Turn{{"VPN", true}}},
		{"Work", false, []Turn{{"VPN", true}}},
		{"Work", true, []Turn{{"Any", true}, {"NAS", true}}},
		{"Other", true, []Turn{{"Any", true}}},
	} {
		if got := d.Joined(s, 1, x.at, x.on); !slices.Equal(got, x.want) {
			t.Errorf("%v: %v", x, got)
		}
	}
	want := []Switch{{Turn{"VPN", false}, false}, {Turn{"NAS", true}, false}, {Turn{"VPN", true}, true}, {Turn{"Any", true}, false}, {Turn{"NAS", false}, false}}
	if got := d.Switches(); !slices.Equal(got, want) {
		t.Error(got)
	}
	// As many as you like.
	var b strings.Builder
	for i := range 30_000 {
		fmt.Fprintf(&b, "on join('Home') -> turn_on('p%d')\n", i)
	}
	d = inHiss(t, b.String())
	began := time.Now()
	if len(d.Joined(s, 1, "Home", true)) != 30_000 || len(d.Switches()) != 30_000 || len(Turns(d.Set())) != 30_000 || time.Since(began) > 500*time.Millisecond {
		t.Error(time.Since(began))
	}
}
