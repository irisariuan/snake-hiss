package hiss

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// goesTo is what the rules do with a connection to a.example: the action, or "left".
func goesTo(t *testing.T, text string, c *Case) string {
	t.Helper()
	s, errs := Compile("@rules 2.2\n"+text, Connections)
	if len(errs) > 0 {
		t.Fatalf("%s: %v", text, errs)
	}
	return result(s, c)
}

func result(s *Set, c *Case) string {
	d := s.Decide(c)
	switch {
	case d.Left != nil:
		return "left"
	case d.One == nil:
		return ""
	}
	return d.One.does
}

func TestExclude(t *testing.T) {
	for _, x := range []struct{ text, want string }{
		{"a.example -> exclude\na.example -> route", "left"},
		{"!a.example\n~a -> drop", "left"},
		{"~a -> exclude\na.example -> route, prioritize(1)", "route"},
		{"!a.example\na.example -> route, prioritize(1)", "route"},
		{"~a -> exclude, prioritize(2)\na.example -> route, prioritize(1)", "left"},
		{"~a -> exclude, prioritize(2)\na.example -> drop, prioritize(2)", "left"},
		{"~a -> exclude, prioritize(-1)\na.example -> route", "route"},
		{"a.example -> exclude(route)\n~a -> route", "left"},
		{"a.example -> exclude(route)\n~a -> drop", "drop"},
		{"a.example -> exclude(action: route)\n~a -> redirect(c.example)", "redirect"},
		{"a.example -> exclude(route), prioritize(5)\n~a -> drop\na.example -> route", "drop"},
		{"a.example -> exclude(route)\n~a -> drop, prioritize(-1)\na.example -> route", "drop"},
		{"a.example -> exclude(route), prioritize(5)\na.example -> redirect(c.example)", "redirect"},
		{"a.example -> exclude(route)\na.example -> route, prioritize(1)", "route"},
		{"a.example -> exclude(route), prioritize(5)\n~a -> exclude, prioritize(-5)\n** -> drop", "drop"},
		{"b.example, a.example -> exclude\n~a -> drop", "left"},
		{"fn skip() => exclude\na.example -> skip\n~a -> drop", "left"},
		{"on connect(a.example) -> exclude\n~a -> drop", "left"},
		{"if a.example { ** -> exclude }\n~a -> drop", "left"},
		{"b.example -> exclude\n~a -> drop", "drop"},
	} {
		if got := goesTo(t, x.text, &Case{Names: []string{"a.example"}}); got != x.want {
			t.Errorf("%s: %q, want %q", x.text, got, x.want)
		}
	}
	for text, want := range map[string]string{
		"@rules 2.1\na.example -> exclude":                               "exclude",
		"@rules 2.2\na.example -> exclude, route":                        "only prioritize goes with it",
		"@rules 2.2\na.example -> exclude, exclude":                      "once",
		"@rules 2.2\na.example -> exclude(drop)":                         "route",
		"@rules 2.2\non lookup(a.example) -> exclude":                    "exclude",
		"@rules 2.2\n@place mitm\na.example -> exclude, prioritize(3)":   "stays closed",
		"@rules 2.2\n@place mitm\na.example -> exclude then record":      "waits for nothing",
		"@rules 2.2\n@place mitm\na.example -> exclude(route)":           "exclude",
		"@rules 2.2\nvar x = false\na.example -> exclude, set($x, true)": "only prioritize",
		"@rules 2.2\nvar x = false\na.example -> set($x, true), exclude": "only prioritize",
		"@rules 2.2\non time(08:00) -> exclude":                          "exclude",
		"@rules 2.2\nfn exclude() = a.example\nexclude -> route":         "exclude",
	} {
		_, _, errs := CompileBoth(text)
		if len(errs) == 0 || !strings.Contains(errs[0].Error(), want) {
			t.Errorf("%s: %v", text, errs)
		}
	}
}

// What only one action is stopped by leaves the others of its site alone.
func TestExcludeRouteAndSet(t *testing.T) {
	for text, n := range map[string]int{"exclude(route)": 1, "exclude": 0} {
		s, _ := Compile("@rules 2.2\nvar x = false\na.example -> set($x, true)\na.example -> "+text, Connections)
		d := s.Decide(&Case{Names: []string{"a.example"}})
		if d.Left == nil || len(s.Steps(&d)) != n {
			t.Error(text, d.Left, s.Steps(&d))
		}
	}
}

// Law: !X is X -> exclude, in both places and beside any other lines. And while something
// is not known, what could come before an exclusion is waited for.
func TestExcludeIsTheSign(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	sites := []string{"a.example", "b.example", "~a", "**", "(a.example|b.example)", "a.example and port == 443", "app(\"x\")"}
	acts := []string{"exclude(route)", "exclude(route), prioritize(1)", "route", "drop", "redirect(c.example)", "route, prioritize(1)", "drop, prioritize(-1)", "redirect(c.example), prioritize(2)"}
	pick := func(l []string) string { return l[r.IntN(len(l))] }
	for range 3000 {
		var rest []string
		for range r.IntN(4) {
			rest = append(rest, pick(sites)+" -> "+pick(acts))
		}
		x := pick(sites)
		all := "\n" + strings.Join(rest, "\n")
		a, errs := Compile("@rules 2.2\n!"+parens(x)+all, Connections)
		b, errs2 := Compile("@rules 2.2\n"+x+" -> exclude"+all, Connections)
		if len(errs) != len(errs2) {
			t.Fatal(x, all, errs, errs2)
		}
		if len(errs) > 0 {
			continue
		}
		for _, name := range []string{"a.example", "b.example", "ba.example"} {
			known := 0
			ask := func(fact string, in map[string]*Node) (Value, bool) {
				if fact == "port" {
					return Value{Kind: Number, Num: 443}, known&1 > 0
				}
				return Yes(true), known&2 > 0
			}
			c := &Case{Names: []string{name}, Ask: ask}
			known = 3
			final := result(a, c)
			for known = range 4 {
				da, db := a.Decide(c), b.Decide(c)
				if result(a, c) != result(b, c) || da.Sure() != db.Sure() {
					t.Fatalf("%s%s: %s is not the same", x, all, name)
				}
				if da.Sure() && result(a, c) != final {
					t.Fatalf("%s%s: %s with %d known is %q, and in the end %q", x, all, name, known, result(a, c), final)
				}
				// Asked apart, as a place does.
				left, open, fit := a.LeavesOut(c)
				if left != nil && final != "left" {
					t.Fatalf("%s%s: %s is left out too early", x, all, name)
				}
				apart := *c
				apart.NoOuts, apart.Outs = true, fit
				if got := result(a, &apart); left == nil && len(open) == 0 && (da.Left != nil) != (got == "left") {
					t.Fatalf("%s%s: %s apart is %q, together %q", x, all, name, got, result(a, c))
				}
			}
		}
	}
}

func parens(x string) string {
	if strings.Contains(x, " ") {
		return "(" + x + ")"
	}
	return x
}

func TestUpgradeExclusion(t *testing.T) {
	for in, want := range map[string]string{
		"!a.example\nb.example -> drop":                                "!a.example\nb.example -> drop\n",
		"!a.example # x\nb.example -> drop, prioritize(7)\n!~c":        "a.example -> exclude, prioritize(7)  # x\nb.example -> drop, prioritize(7)\n~c        -> exclude, prioritize(7)\n",
		"if port == 443 { !not a.example }\n~a -> drop, prioritize(1)": "if port == 443 { not a.example -> exclude, prioritize(1) }\n~a -> drop, prioritize(1)\n",
		"~a -> drop, prioritize(-1)\n!a.example":                       "~a -> drop, prioritize(-1)\n!a.example\n",
		"~a -> drop, prioritize(1)\n@place mitm {\n!a.example\n}":      "~a -> drop, prioritize(1)\n@place mitm {\n  !a.example\n}\n",
		"fn exclude() = a.example\nexclude -> drop":                    "fn my_exclude() = a.example\nmy_exclude -> drop\n",
	} {
		u := Upgrade22("@rules 2.1\n" + in)
		if slices.ContainsFunc(u.Notes, func(n UpgradeNote) bool { return n.Lost }) || u.Text != "@rules 2.2\n"+want {
			t.Errorf("%s: %s %v", in, u.Text, u.Notes)
		}
	}
}

// A list counts as 0 beside the policy, and one in 2.1 still stands above all.
func TestExcludeInAList(t *testing.T) {
	for i, x := range []struct{ policy, list, want string }{
		{"@rules 2.2\na.example", "@rules 2.2\n!a.example", "left"},
		{"@rules 2.2\na.example -> route, prioritize(1)", "@rules 2.2\n!a.example", "route"},
		{"@rules 2.2\na.example -> route, prioritize(1)", "@rules 2.2\na.example -> exclude, prioritize(9)", "route"},
		{"@rules 2.2\na.example -> route, prioritize(1)", "@rules 2.1\n!a.example", "left"},
		{"@rules 2.1\na.example -> route, prioritize(1)", "@rules 2.2\n!a.example", "route"},
		{"@rules 2.2\na.example -> drop, prioritize(-1)", "@rules 2.2\na.example -> exclude, prioritize(-9)", "left"},
		{"@rules 2.2\na.example -> exclude", "@rules 2.2\na.example -> route, prioritize(5)", "left"},
		{"@rules 2\na.example", "@rules 2.2\na.example -> exclude", "left"},
		{"@rules 2\n!a.example", "@rules 2.2\na.example -> route, prioritize(5)", "left"},
	} {
		a, e1 := Compile(x.policy, Connections)
		b, e2 := Compile(x.list, Connections)
		s, err := Join(a, b)
		if got := result(s, &Case{Names: []string{"a.example"}}); got != x.want || err != nil || len(e1)+len(e2) > 0 {
			t.Error(i, x, got, err, e1, e2)
		}
	}
}

func TestExcludeLost(t *testing.T) {
	for text, lost := range map[string]bool{
		"a.example -> exclude":                          false,
		"a.example -> exclude\nb.example -> nothing()":  true,
		"a.example -> exclude(":                         true,
		"!a.example\nb.example -> nothing()":            false,
		"!a.example(\nb.example -> exclude":             true,
		"fn skip() => exclude, drop\na.example -> skip": true,
	} {
		if s, errs := Compile("@rules 2.2\n"+text, Connections); s.Lost != lost {
			t.Error(text, s.Lost, errs)
		}
	}
}

// What was agreed to is known by its key: that of 2.1 stays, and that of 2.2 is another one.
func TestExcludeKey(t *testing.T) {
	had := map[string]string{}
	for _, text := range []string{"@rules 2.1\n!a.example", "@rules 2.2\n!a.example", "@rules 2.2\na.example -> exclude(route)", "@rules 2.2\na.example -> exclude, prioritize(1)"} {
		s, _ := Compile(text, Connections)
		k := s.Rules[0].Key()
		if had[k] != "" {
			t.Errorf("%s is %s", text, had[k])
		}
		had[k] = text
	}
	a, _ := Compile("@rules 2\n!a.example", Connections)
	if had[a.Rules[0].Key()] != "@rules 2.1\n!a.example" {
		t.Error("another key in version 2")
	}
}

func TestExcludeNames(t *testing.T) {
	for i, x := range []struct {
		text string
		want bool
	}{
		{"a.example -> exclude\na.example -> route", false},
		{"a.example -> exclude\na.example -> route, prioritize(1)", true},
		{"a.example -> exclude(route)\na.example -> route", false},
	} {
		s, _ := Compile("@rules 2.2\n"+x.text, Connections)
		if got := s.names("a.example"); got != x.want || s.Naming().names("a.example") != x.want {
			t.Error(i, x.text, got)
		}
	}
}

// Whom the rules are about goes by the same order.
func TestExcludeAbout(t *testing.T) {
	for _, x := range []struct {
		text        string
		some, whole bool
	}{
		{"!app(\"Slack\")\na.example", false, false},
		{"!app(\"Slack\")\napp(\"Slack\") and a.example -> route, prioritize(1)\napp(\"Slack\")", true, false},
		{"!app(\"Slack\")\napp(\"Slack\") -> route, prioritize(1)", true, true},
		{"app(\"Slack\") -> exclude(route)\na.example -> drop\napp(\"Slack\")", true, false},
		{"app(\"Slack\") -> exclude(route)\na.example", false, false},
		{"app(\"Slack\") -> exclude, prioritize(-1)\na.example -> drop", true, false},
		{"app(\"Slack\") -> exclude, prioritize(-1)\napp(\"Slack\") -> exclude, prioritize(3)\na.example -> drop", false, false},
	} {
		s, errs := Compile("@rules 2.2\n"+x.text, Connections)
		some, whole := s.About("app").Ask(func(string, map[string]*Node) (Value, bool) { return Yes(true), true })
		if some != x.some || whole != x.whole || len(errs) > 0 {
			t.Error(x.text, some, whole, errs)
		}
	}
}
