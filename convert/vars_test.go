package convert

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/ruleset"
)

func TestRouterVars(t *testing.T) {
	const head = "@rules 2.2\nvar n = 0\nvar work = false\nvar who = 'me'\nvar day = mon\n"
	for src, want := range map[string]string{
		"a.example and $work -> drop":                               "if:<$work>;then:drop:a.example",
		"a.example and not $work":                                   "if:not:not:<$work>;then:route:=nothing.invalid;else:route:a.example",
		"a.example and $work and $who in ('you'|'I')":               "if:and:(<$work>, <$who in ('you'|'I')>);then:route:a.example",
		"a.example and ($work or $who == 'you') -> drop":            "if:or:(<$work>, <$who == 'you'>);then:drop:a.example",
		"~ads and not ok.example and $work -> drop":                 "if:<$work>;then:drop:and:(~ads, not:ok.example)",
		"a.example and $work -> route(for: idle 10m)":               "if:<$work>;then:route[ttl=10m]:a.example",
		"c.example\nconnected(c.example) and $work and a.example":   "c.example\nif:and:(c.example, <$work>);then:route:a.example",
		"a.example -> set($work, true)":                             "",
		"a.example -> drop, set($work, not $work, for: renewed 1h)": "drop:a.example",
		"on lookup(a.example|b.example) -> set($who, 'x')":          "",
		"a.example and $work -> set($day, weekday)":                 "",
		"a.example and time < 09:00 -> set($work, true)":            "",
		"on time(22:00) and $work -> set($work, false)":             "",
		"a.example and $n + 1 == 3 -> drop":                         "if:<$n + 1 == 3>;then:drop:a.example",
		"a.example -> set($n, $n + 1)":                              "",
		"a.example -> route(b.example, for: renewed 1h)":            "if:<$started>;then:route:b.example",
		"a.example -> drop(^|b.example, for: renewed 1h)":           "if:<$started>;then:drop:b.example\ndrop[ttl=1h]:a.example",
		"(a.example|c.example) -> route(^^, for: renewed 1h)":       "a.example\nc.example\nif:<$started>;then:route:or:(a.example, c.example)",
		// What cannot be done.
		"a.example -> exclude(sites: b.example, for: renewed 1h)":             "!names of sites only",
		"a.example -> redirect(c.example, sites: b.example, for: renewed 1h)": "!would count too late",
		"a.example and port + 1 == 81 -> drop":                                "!the port",
		"a.example -> set($n, port + 1)":                                      "!the port",
		"a.example or $work -> drop":                                          "!a site on one side",
		"$work -> drop":                                                       "!names the sites",
		"a.example and $work -> redirect(b.example)":                          "!would count too late",
		"$work -> set($who, 'x')":                                             "!looks a site up",
		"192.0.2.1 -> set($work, true)":                                       "!looks a site up",
		"not a.example -> set($work, true)":                                   "!looks a site up",
		"connected(a.example) and b.example -> set($work, true)":              "!cannot ask connected",
		"a.example and port == 80 -> set($work, true)":                        "!the port",
		"on time(22:00) -> set($work, true), route":                           "!nothing else",
		"a.example -> drop, prioritize(-1)\na.example and $work -> route\nx.example -> set($work, true)": "!or a variable, and these two",
		"a.example and $work -> drop(for: renewed 1h)\na.example and not $work -> route":                 "!too early",
	} {
		s, bad := hiss.Compile(head+src, hiss.Connections)
		if len(bad) > 0 {
			if !strings.HasPrefix(src, "on time(22:00) -> set($work, true), route") {
				t.Errorf("%s: %v", src, bad)
			}
			continue
		}
		rules, _, errs := ForRouterAll(s)
		if why, no := strings.CutPrefix(want, "!"); no {
			if len(errs) == 0 || !strings.Contains(errs[0].Text, why) {
				t.Errorf("%s: %v", src, errs)
			}
			continue
		}
		conds := Conditions(s)
		var got []string
		for _, r := range rules {
			got = append(got, r.Line)
		}
		all := strings.Join(got, "\n")
		for atom := range conds {
			if !strings.Contains(all, atom) {
				t.Errorf("%s: %s is not asked", src, atom)
			}
		}
		for atom, n := range conds { // of an action on other sites
			if s := hiss.Shown(n.String()); s == "$started" {
				all, want = strings.ReplaceAll(all, atom, "started"), strings.ReplaceAll(want, "<$started>", "started")
			}
		}
		// The names of conditions as they are written.
		for {
			i := strings.Index(want, "<")
			if i < 0 {
				break
			}
			j := i + strings.Index(want[i:], ">")
			c, bad := hiss.Compile(head+"a.example and "+want[i+1:j]+" -> drop", hiss.Connections)
			if len(bad) > 0 {
				t.Fatal(want, bad)
			}
			for atom := range Conditions(c) {
				want = want[:i] + atom + want[j+1:]
			}
		}
		if len(errs) > 0 || all != want {
			t.Errorf("%s:\n%s\nwant\n%s\n%v", src, all, want, errs)
		}
	}
}

// Whatever the variables are, a router decides as the apps do.
func TestVarsAsApps(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	conds := []string{"$a", "$c", "not $c", "not $a", "$b", "$n == 2", "$n in (2|3)", "not $n > 1", "$a == true", "time < 12:00"}
	sites := []string{"a.example", "b.example", "~x", "x.c.example", "c.example", "** and not a.example"}
	names := []string{"a.example", "www.b.example", "x.example", "x.c.example", "c.example", "other.example"}
	pick := func(list []string) string { return list[r.IntN(len(list))] }
	tried := 0
	for range 1500 {
		lines := []string{"@rules 2.1", "var a = false", "var b = true", "var n = 1", "var c = false", "set-a.example -> set($a, not $a)", "on lookup(set-b.example) -> set($b, false)", "set-n.example and $a -> set($n, 2, for: 1h)", "!out.example", "~count -> set($c, true)"}
		for range 1 + r.IntN(4) {
			c := pick(conds)
			switch r.IntN(4) {
			case 0:
				c = "(" + c + " or " + pick(conds) + ")"
			case 1:
				c = "not (" + c + " and " + pick(conds) + ")"
			}
			lines = append(lines, pick(sites)+" and "+c+pick([]string{"", " -> drop"}))
		}
		if r.IntN(2) == 0 {
			lines = append(lines, pick(sites[:5])+pick([]string{"", " -> drop"}))
		}
		if r.IntN(2) == 0 {
			lines[0], lines[7] = "@rules 2.2", "set-n.example and $a -> set($n, 2, for: renewed 1h)"
			lines = append(lines, pick([]string{"set-a.example", "on lookup(set-b.example)", "set-n.example and $c"})+" -> "+pick([]string{"drop", "route"})+"("+pick(sites[:5])+", for: "+pick([]string{"renewed 30s", "forever"})+")")
		}
		text := strings.Join(lines, "\n")
		s, bad := hiss.Compile(text, hiss.Connections)
		if len(bad) > 0 {
			continue // two lines that cannot both be
		}
		_, x, errs := ForRouterAll(s)
		if len(errs) > 0 {
			if strings.Contains(errs[0].Text, "names each site by itself") {
				continue
			}
			t.Fatalf("%s: %v", text, errs)
		}
		tried++
		now := time.Date(2027, 1, 1, r.IntN(24), 0, 0, 0, time.UTC)
		clock := func() time.Time { return now }
		apps, _ := ruleset.CompileHiss(text, nil)
		ofApps, ofRouter := ruleset.NewSessions(), ruleset.NewSessions()
		ofApps.Now, ofRouter.Now = clock, clock
		set, conds := ruleset.SettersOf(s, []string{text}), Conditions(s)
		list, _ := ForRouter(x.Rules(s, x.Way(now)))
		var all []string
		for _, l := range list {
			all = append(all, l.Line)
		}
		rules := match.MustCompile(all)
		dst := netip.MustParseAddr("192.0.2.1")
		for range 12 {
			for _, n := range names {
				got := ruleset.Answer{}.What
				if m := rules.MatchAny(n); m.Drop {
					got = ruleset.Drop
				} else {
					if m.Matched && (!m.Route || m.Plain != "") {
						got = ruleset.Route
					}
					for _, st := range rules.StepsFor(n) {
						holds := st.Route.If == nil || st.Route.If.Eval(func(a *match.Expr) bool {
							c := conds[a.Atom.Raw]
							if c == nil {
								t.Fatalf("%s: what is %s?", text, a.Atom.Raw)
							}
							return set.Holds(ofRouter, 1, "tv", c)
						})
						switch a := st.Route.Pick(holds, n); {
						case a == nil:
						case a.Kind == match.ActDrop:
							got = ruleset.Drop
						default:
							got = ruleset.Route
						}
					}
				}
				a := ruleset.Match(1, []*ruleset.Rules{apps}, ruleset.Flow{Device: "tv", Names: []string{n}, Dst: dst, Sessions: ofApps})
				if a.What != got {
					t.Fatalf("%s\n%s: router %v, apps %v\n%q", text, n, got, a.What, all)
				}
			}
			n := pick([]string{"set-a.example", "set-b.example", "set-n.example", "out.example", "count.out.example", "count.out.example", "count.example"})
			now = now.Add(10 * time.Second)
			f := ruleset.Flow{Device: "tv", Names: []string{n}, Dst: dst, Sessions: ofApps, Opening: true}
			apps.Looked(1, f, []netip.Addr{dst})
			ruleset.Match(1, []*ruleset.Rules{apps}, f)
			set.LookedUp(ofRouter, 1, "tv", []string{n}, nil)
			if set.LookedUp(ofRouter, 1, "tv", []string{n}, nil) {
				t.Fatal("the same lookup sets twice")
			}
		}
	}
	if tried < 500 {
		t.Errorf("only %d texts", tried)
	}
}

func TestConditionsStay(t *testing.T) {
	of := func(src string) (out []string) {
		s, bad := hiss.Compile("@rules 2.1\n"+src, hiss.Connections)
		if len(bad) > 0 {
			t.Fatal(bad)
		}
		for a := range Conditions(s) {
			out = append(out, a)
		}
		return out
	}
	a := of("var a = false\na.example and $a")
	b := of("var b = 1\nvar a = false\nb.example and $b == 2\na.example and $a -> drop\n$b == 3 and c.example -> set($a, true)")
	if len(a) != 1 || len(b) != 2 || !slices.Contains(b, a[0]) || !IsCondition(a[0]) {
		t.Error(a, b)
	}
}
