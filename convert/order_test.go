package convert

import (
	"math/rand/v2"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// Lines without an order do on a router what they do in a Snake App: with prioritize, for
// smaller sites, and with a list.
func TestForRouterUnordered(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	site := func() string {
		n := anyName(r)
		return pick(r, n, n, n, "="+n, "."+n, "*."+n, "**."+n, "**"+n, "~ads", "~x", "~"+n, "ads-?."+n, "**x**", "**", "a*.example", "(a|b)."+n)
	}
	text := func(list bool) string {
		out := "@rules 2.1\n"
		for range 1 + r.IntN(4) {
			at := site()
			do := pick(r, "drop", "route", "route", "redirect("+pick(r, "one.test", "two.test", "198.51.100.9")+")")
			switch {
			case r.IntN(8) == 0:
				at = pick(r, "192.0.2.0/24", "192.0.2.1", "192.0.2.200")
				do = pick(r, "drop", "route", "redirect(198.51.100.7)", "redirect(198.51.100.8)")
			case do == "drop" && r.IntN(2) == 0:
				at = "(" + site() + " or " + site() + ") and not " + site()
			case do == "route" && r.IntN(4) == 0:
				do = pick(r, "route(for: 1m)", "route(for: 1h)")
			}
			if list && strings.HasPrefix(do, "redirect") {
				do = "route"
			}
			if at += " -> " + do; r.IntN(3) == 0 {
				at += ", prioritize(" + strconv.Itoa(r.IntN(5)-2) + ")"
			}
			out += at + "\n"
		}
		if r.IntN(6) == 0 {
			out += "!" + site() + "\n"
		}
		return out
	}
	why := map[string]int{}
	did := map[string]int{}
	for range 30000 {
		texts := []string{text(false)}
		if r.IntN(3) == 0 {
			texts = append(texts, text(true))
		}
		set, errs := ruleset.CompileHissAll(texts, nil)
		if len(errs) > 0 {
			continue // it says two things
		}
		if list, much := set.Set().Clashes(); len(list) > 0 || much != nil {
			continue
		}
		rules, bad := ForRouter(set.Set())
		if len(bad) > 0 {
			why[bad[0].Text]++
			continue
		}
		var names, nets, all []string
		for _, l := range rules {
			all = append(all, l.Line)
			if n, ok := strings.CutPrefix(l.Line, "cidr:"); ok {
				nets = append(nets, n)
			} else {
				names = append(names, l.Line)
			}
		}
		old := ruleset.Compile("", names, nil, nets, nil)
		for range 12 {
			f := ruleset.Flow{Device: "d"}
			if r.IntN(5) > 0 {
				f.Names = []string{anyName(r)}
			}
			if len(f.Names) == 0 || r.IntN(3) == 0 {
				f.Dst = netip.MustParseAddr(pick(r, "192.0.2.1", "192.0.2.200", "198.51.100.1"))
			}
			f.Sessions = ruleset.NewSessions()
			is := ruleset.Match(1, []*ruleset.Rules{old}, f)
			f.Sessions = ruleset.NewSessions()
			want := ruleset.Match(1, []*ruleset.Rules{set}, f)
			if is.What != want.What || is.To != want.To {
				t.Fatalf("%v %v: %v %s, Hiss says %v %s\n%s\n---\n%s", f.Names, f.Dst, is.What, is.To, want.What, want.To, strings.Join(texts, "\n"), strings.Join(all, "\n"))
			}
			did[strings.Trim(strings.Join([]string{strconv.Itoa(int(want.What)), want.To}, " "), " ")]++
		}
	}
	t.Log(did, why)
	if len(did) < 6 || len(why) < 4 {
		t.Error("too little was compared")
	}
}

// What lies in another site is looked at first.
func TestSmallerFirst(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 9))
	rule := func() *hiss.Rule {
		n := anyName(r)
		s, errs := hiss.Compile("@rules 2.1\n"+pick(r, n, "="+n, "."+n, "*."+n, "**."+n, "**"+n, "~"+n, "~ads", "~a", "a?s-*.example", "ads-?."+n, "**x**", "**", "a**."+n, "a*."+n, "10.0.0.0/8", "10.1.0.0/16", "10.1.0.9", "2001:db8::/32", "2001:db8::1"), hiss.Connections)
		if len(errs) > 0 {
			return nil
		}
		return s.Rules[0]
	}
	some := 0
	for range 40000 {
		a, b := rule(), rule()
		if a == nil || b == nil || kind(a.Target) != kind(b.Target) || !hiss.Smaller(a, b) || hiss.Smaller(b, a) {
			continue
		}
		some++
		if smallerFirst(a.Target, b.Target) >= 0 {
			t.Fatalf("%s is smaller than %s", a.Target.Text, b.Target.Text)
		}
	}
	if some < 1000 {
		t.Error(some)
	}
}

func TestForRouterPriority(t *testing.T) {
	for in, want := range map[string]string{
		"~ads -> drop\nads.shop.example -> route, prioritize(1)":                                "drop:and:(~ads, not:ads.shop.example)\nads.shop.example",
		"~ads -> drop\na.test -> route, prioritize(1)":                                          "drop:and:(~ads, not:a.test)\na.test",
		"x.example -> drop\na.test -> route, prioritize(1)":                                     "drop:x.example\na.test",
		"a.example -> drop, prioritize(-1)\nwww.a.example -> redirect(b.example)":               "redirect:www.a.example;to:b.example\ndrop:and:(a.example, not:www.a.example)",
		"a.example -> redirect(x.example)\nwww.a.example -> redirect(y.example)":                "redirect:www.a.example;to:y.example\nredirect:a.example;to:x.example",
		"a.example -> redirect(x.example), prioritize(1)\nwww.a.example -> redirect(y.example)": "redirect:a.example;to:x.example\nredirect:www.a.example;to:y.example",
		"a.example -> route(for: 1h)\nwww.a.example -> route(for: 1m)":                          "route[ttl=1m]:www.a.example\nroute[ttl=1h]:a.example",
		"192.0.2.1 -> redirect(192.0.2.2)\na.example -> redirect(b.example), prioritize(1)":     "redirect:a.example;to:b.example\nredirect:cidr:192.0.2.1;to:192.0.2.2",
		"192.0.2.0/24 -> drop\na.example -> route, prioritize(1)":                               "!an address is taken or blocked",
		"~ads -> drop(for: 1h)\nads.example -> route, prioritize(1)":                            "!with for:",
		"a.example -> redirect(b.example)\nwww.a.example -> route, prioritize(1)":               "!a redirect comes before",
		"a.example -> redirect(b.example)\n192.0.2.1 -> redirect(192.0.2.2), prioritize(1)":     "!a redirect of a name comes before",
	} {
		s, errs := hiss.Compile("@rules 2.1\n"+in, hiss.Connections)
		if len(errs) > 0 {
			t.Fatalf("%s: %v", in, errs)
		}
		rules, bad := ForRouter(s)
		if why, no := strings.CutPrefix(want, "!"); no {
			if len(bad) == 0 || !strings.Contains(bad[0].Text, why) {
				t.Errorf("%s: %v", in, bad)
			}
			continue
		}
		var got []string
		for _, l := range rules {
			got = append(got, l.Line)
		}
		if g := strings.Join(got, "\n"); g != want || len(bad) > 0 {
			t.Errorf("%s:\n%s\nwant\n%s\n%v", in, g, want, bad)
		}
	}
}
