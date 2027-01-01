package hiss

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"regexp"
	"strings"
	"testing"
)

// Each text in version 2 decides the same after Upgrade, where that names nothing lost.
func TestUpgradeMeansTheSame(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	one := func(s ...string) string { return s[r.IntN(len(s))] }
	atom := func() string {
		return one("a.example", "a.example", "b.example", "www.a.example", "=a.example", "~b", "~exam", "*.a.example", "**", "192.0.2.0/24", "port == 443", "port in [80, 443]", "$v == 1", "$v == 0")
	}
	cond := func() string {
		s := atom()
		for r.IntN(3) == 0 {
			s += one(" and ", " or ", " and not ", ", ") + atom()
		}
		return s
	}
	act := func() string {
		s := one("route", "drop", "drop(reply: pretend)", "drop(reply: refuse)", "drop(for: 10m)", "route(for: 5m)", "route(reverse_dns: true)", "redirect(x.example)", "redirect(y.example)", "redirect(z.example)", "set($v, 1)", "set($v, 2)", "set($b, not $b)")
		if r.IntN(4) == 0 {
			s += ", " + one("set($v, 1)", "set($v, 0)", "set($w, 1)", "set($b, not $b)", "set($b, true)")
		}
		return s
	}
	inner := func() string {
		if r.IntN(5) == 0 {
			return "if " + atom() + " {\n" + cond() + " -> " + act() + "\n}"
		}
		return cond() + " -> " + act()
	}
	line := func() string {
		s := inner()
		if r.IntN(8) == 0 {
			s = atom() + " -> " + one("mark()", "see()", "mark(), route")
		}
		if r.IntN(6) == 0 {
			s = "if " + strings.ReplaceAll(cond(), ",", " or") + " {\n" + s + "\n" + inner() + "\n}"
			if r.IntN(2) == 0 {
				s += " else {\n" + atom() + " -> " + act() + "\n}"
			}
		}
		return s
	}
	taken, lost, whys := 0, 0, map[string]int{}
	for range 12000 {
		lines := []string{"@rules 2", "var v = 0", "var w = 0", "var b = false", "fn mark() = -> set($v, 3), drop(reply: refuse)", "fn see() = -> redirect(z.example)"}
		for range 2 + r.IntN(3) {
			lines = append(lines, line())
		}
		old := strings.Join(lines, "\n")
		x, errs := Compile(old, Connections)
		if len(errs) > 0 {
			continue
		}
		u := Upgrade(old, "")
		if wasLost(u) {
			lost++
			for _, n := range u.Notes {
				if n.Lost {
					text := regexp.MustCompile(`\d+`).ReplaceAllString(n.Text, "N")
					if whys[text]++; whys[text] < 3 {
						t.Logf("lost: %s\n%s\n%s: %s", old, u.Text, n.Rule, n.Text)
					}
					break
				}
			}
			continue
		}
		taken++
		y, errs := Compile(u.Text, Connections)
		if len(errs) > 0 {
			t.Fatalf("%v\n%s", errs, u.Text)
		}
		for range 30 {
			v := float64(r.IntN(3))
			port := []float64{80, 443, 22}[r.IntN(3)]
			names := []string{one("a.example", "b.example", "www.a.example", "c.test", "x.www.a.example", "bexam.test")}
			if r.IntN(3) == 0 { // it is another name of that one
				names = append(names, one("a.example", "b.example", "www.a.example", "c.test"))
			}
			c := &Case{Names: names, Addr: netip.MustParseAddr(one("192.0.2.7", "198.51.100.1")),
				Ask: func(f string, _ map[string]*Node) (Value, bool) {
					return Value{Kind: Number, Num: port}, f == "port"
				},
				Var: func(n string) (Value, bool) { return Value{Kind: Number, Num: v}, true }}
			if p, q := outcome(x, c), outcome(y, c); p != q {
				if len(names) > 1 && goes(p) == goes(q) {
					continue // two lines for two sites, and this one is both: see LANGUAGE.md
				}
				t.Fatalf("%v %v port %v v %v:\n%s\n= %s\n\n%s\n= %s", c.Names, c.Addr, port, v, old, p, u.Text, q)
			}
		}
	}
	t.Log(taken, lost, whys)
	if taken < 3000 || lost > taken/8 {
		t.Error(taken, lost)
	}
}

func wasLost(u Upgraded) bool {
	for _, n := range u.Notes {
		if n.Lost {
			return true
		}
	}
	return false
}

// goes is only where the connection goes.
func goes(outcome string) string {
	to, _, _ := strings.Cut(outcome, "map[")
	if i := strings.Index(to, ";"); i > 0 && !strings.Contains(to, "redirect") {
		to = to[:i]
	}
	return to
}

// outcome is what a text does with a connection: what one line alone says, and what the
// variables hold after it.
func outcome(s *Set, c *Case) string {
	d := s.Decide(c)
	if !d.Sure() || d.Left != nil {
		return fmt.Sprint(says(d), d.Sure())
	}
	out, vars := "", map[string]string{}
	for _, x := range s.Steps(&d) {
		if x.Do.Name == "set" {
			vars[x.Do.Args[0].Value.Text] = x.Do.Args[1].Value.String() // all go by what was before
			continue
		}
		out += x.Do.key() + ";"
	}
	return fmt.Sprint(says(d) == "none", out, vars)
}

func TestUpgrade(t *testing.T) {
	for _, x := range []struct{ policy, mitm, want, lost string }{
		{"@rules 2\na.example\nwww.a.example -> redirect(x.example)  # hi\n", "", "@rules 2.1\na.example\nwww.a.example -> redirect(x.example)  # hi\n", ""},
		{"@rules 2\n~ads -> redirect(x.example)\n~shop or ~buy -> redirect(y.example)\n", "", "@rules 2.1\n~ads -> redirect(x.example)\n(~shop or ~buy) and not (~ads) -> redirect(y.example)\n", "alias"},
		{"@rules 2\na.example -> drop\nwww.a.example, ~b -> drop(reply: pretend)\n", "", "@rules 2.1\na.example              -> drop\n~b and not (a.example) -> drop(reply: pretend)\n", ""},
		{"@rules 2\nvar v = 0\na.example -> drop\nwww.a.example -> drop(reply: pretend), set($v, 1) # no\n", "", "@rules 2.1\nvar v = 0\na.example -> drop\n# never counted: www.a.example -> drop(reply: pretend)\nwww.a.example -> set($v, 1)  # no\n", ""},
		{"@rules 2\nvar v = 0\n# first\na.example -> set($v, 1)  # c1\nb.example\n# second\n~ads -> set($v, 2)\n", "", "@rules 2.1\nvar v = 0\nsequence {\n  # first\n  a.example -> set($v, 1)  # c1\n  # second\n  ~ads -> set($v, 2)\n}\nb.example\n", ""},
		{"@rules 2\nweekday == fri and time in 22:00..07:00 -> drop\n", "", "@rules 2.1\nweekday == fri and (time >= 22:00 or time <= 07:00) -> drop\n", ""},
		{"@rules 2\nvar x = 1\na.example -> set($x, 2)", "@rules 2\nvar x = 1\na.example and $x == 1", "@rules 2.1\n@place policy {\n  local var x = 1\n  a.example -> set($x, 2)\n}\n\n@place mitm {\n  local var x = 1\n  a.example and $x == 1\n}\n", ""},
		{"@rules 2\nvar v = 0\nif port == 443 {\n  www.a.example -> set($v, 1)\n  if $v != 0 {\n    a.example -> set($v, 0)\n  }\n}\n", "",
			"@rules 2.1\nvar v = 0\nif port == 443 {\n  sequence {\n    www.a.example -> set($v, 1)\n    if $v != 0 {\n      a.example -> set($v, 0)\n    }\n  }\n}\n", ""},
		{"@rules 2\nvar v = 0\nfn mark() = -> route(for: 5m), set($v, 1)\na.example -> route(for: 1m)\nwww.a.example -> mark()\n", "",
			"@rules 2.1\nvar v = 0\nfn mark() = -> route(for: 5m), set($v, 1)\na.example     -> route(for: 1m)\nwww.a.example -> mark()\n", "function"},
		{"@rules 2\n# one\n~cdn and ~shop -> drop(reply: pretend)\n~b, # two\n ~c # three\n -> # four\n drop # five\n", "",
			"@rules 2.1\n# one\n~cdn and ~shop -> drop(reply: pretend)\n# two\n# three\n# four\n~b and not (~cdn and ~shop), ~c and not (~cdn and ~shop) -> drop  # five\n", "alias"},
		{"@rules 2\nvar v = 0\n# above\na.example -> set($v, 1), # in\n set($v, 2) # two\n", "",
			"@rules 2.1\nvar v = 0\nsequence {\n  # above\n  # in\n  # two\n  a.example -> set($v, 1)\n  a.example -> set($v, 2)\n}\n", ""},
		{"", "@rules 2\na.example", "@rules 2.1\n\n@place mitm {\n  a.example\n}\n", ""},
		{"a.example\n", "", "@rules 2.1\na.example\n", "not in version 2"},
		{"@rules 2\na.example -> nothing(\n", "", "@rules 2.1\na.example -> nothing(\n", "missing"},
		{"", "", "@rules 2.1\n", ""},
	} {
		u := Upgrade(x.policy, x.mitm)
		lost := ""
		for _, n := range u.Notes {
			if n.Lost {
				lost += n.Text
			}
		}
		if u.Text != x.want || (x.lost == "") != (lost == "") || !strings.Contains(lost, x.lost) {
			t.Errorf("%s\n%s\nis\n%s\nnot\n%s\nlost: %s", x.policy, x.mitm, u.Text, x.want, lost)
		}
	}
}

// Long lists take no longer than it takes to press a button, and give up by saying so.
func TestUpgradeLong(t *testing.T) {
	for _, form := range []string{"s%d.example", "s%d.example -> redirect(x%[1]d.example)", "~s%d -> redirect(x%[1]d.example)"} {
		var b strings.Builder
		b.WriteString("@rules 2\n")
		for i := range 20000 {
			fmt.Fprintf(&b, form+"\n", i)
		}
		if u := Upgrade(b.String(), ""); wasLost(u) != (form[0] == '~') || len(u.Notes) > 3 {
			t.Error(form, len(u.Notes))
		}
	}
}
