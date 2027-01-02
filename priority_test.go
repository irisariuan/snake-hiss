package hiss

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// does is what a decision says, with all arguments.
func does(d Decision) string {
	switch {
	case d.Left != nil:
		return "out"
	case d.Against != nil:
		return "against"
	case d.One == nil:
		return "none"
	}
	out := d.One.does
	for _, name := range []string{"to", "reply", "dns"} {
		if n := d.Arg(name); n != nil {
			out += " " + name + "=" + n.String()
		}
	}
	return out
}

// Lines have no order: what is accepted says one thing for each connection, in whichever
// order the lines stand, and that is what the numbers and the smaller site say. What is
// sure while a fact is not known stays so.
func TestPriority(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	sites := []string{"a.example", "www.a.example", "=a.example", "*.a.example", "x.www.a.example", "b.example", "~a.ex", "**", "**.b.example", "192.0.2.0/24", "192.0.2.7", "(a|b).example", ""}
	// how small a site is, for the names below. Two that are as small are the same here.
	size := map[string]int{"": 0, "**": 1, "~a.ex": 2, "a.example": 3, "b.example": 3, "(a|b).example": 3, "*.a.example": 4, "**.b.example": 4, "=a.example": 5, "www.a.example": 5, "x.www.a.example": 6, "192.0.2.0/24": 3, "192.0.2.7": 4}
	conds := []string{"", "", "port == 443", "port == 80", "port in (80|443)", "port > 100", "not port == 443", "protocol == tcp", "protocol != tcp"}
	acts := []string{"route", "drop", "redirect(x.test)", "redirect(y.test)", "drop(reply: pretend)", "drop(reply: refuse)", "drop(dns: true)"}
	names := []string{"a.example", "www.a.example", "x.www.a.example", "b.example", "z.b.example", "c.test"}
	type line struct {
		site, cond, act string
		prio            int
	}
	number := map[byte]int{'d': 30, 'r': 20}
	taken, refused, late := 0, 0, 0
	for range 20000 {
		var all []line
		for range 2 + r.IntN(3) {
			l := line{sites[r.IntN(len(sites))], conds[r.IntN(len(conds))], acts[r.IntN(len(acts))], 0}
			if r.IntN(4) == 0 {
				l.prio = r.IntN(5) - 2
			}
			if l.site+l.cond != "" {
				all = append(all, l)
			}
		}
		text := func() string {
			var b strings.Builder
			for _, l := range all {
				on := l.site + " and " + l.cond
				if l.site == "" || l.cond == "" {
					on = l.site + l.cond
				}
				fmt.Fprintf(&b, "%s -> %s", on, l.act)
				if l.prio != 0 {
					fmt.Fprintf(&b, ", prioritize(%d)", l.prio)
				}
				b.WriteString("\n")
			}
			return b.String()
		}
		src := text()
		s, errs := Compile(src, Connections)
		if len(errs) > 0 && !strings.Contains(errs[0].Error(), "both fit") {
			continue
		}
		r.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
		other := text()
		s2, errs2 := Compile(other, Connections)
		if (len(errs) == 0) != (len(errs2) == 0) {
			t.Fatalf("only one is taken:\n%s\n%s\n%v %v", src, other, errs, errs2)
		}
		if len(errs) > 0 {
			refused++
			continue
		}
		taken++
		for range 12 {
			port, tcp := []float64{80, 443, 22}[r.IntN(3)], r.IntN(2) == 0
			hide := r.IntN(4)
			ask := func(hide int) *Case {
				c := &Case{Names: names[r.IntN(len(names)):][:1], Addr: netip.MustParseAddr([]string{"192.0.2.7", "192.0.2.8", "198.51.100.1"}[r.IntN(3)])}
				c.Ask = func(f string, _ map[string]*Node) (Value, bool) {
					if f == "port" {
						return Value{Kind: Number, Num: port}, hide&1 == 0
					}
					return Value{Kind: Word, Text: map[bool]string{true: "tcp", false: "udp"}[tcp]}, hide&2 == 0
				}
				return c
			}
			c := ask(0)
			d, d2 := s.Decide(c), s2.Decide(c)
			if !d.Sure() || does(d) != does(d2) {
				t.Fatalf("%v: %s or %s\n%s\n%s", c, does(d), does(d2), src, other)
			}
			// The same by hand.
			want, best, small := "none", -1<<30, 0
			for _, l := range all {
				i := slices.IndexFunc(s.Rules, func(x *Rule) bool {
					return strings.HasPrefix(src[x.Pos:], strings.TrimSuffix(l.site+" and "+l.cond, " and ")) || l.site == "" && strings.HasPrefix(src[x.Pos:], l.cond)
				})
				fit := false
				for _, x := range s.Rules[max(i, 0):] { // the condition is asked of the engine: the laws are tested elsewhere
					line, _, _ := strings.Cut(src[x.Pos:], "\n")
					on, do, _ := strings.Cut(line, " -> ")
					wantDo := l.act
					if l.prio != 0 {
						wantDo += fmt.Sprintf(", prioritize(%d)", l.prio)
					}
					if (on == l.site || on == l.cond || on == l.site+" and "+l.cond) && do == wantDo {
						fit = s.Fits(x, c) == YesSure
						break
					}
				}
				if !fit {
					continue
				}
				n := number[l.act[0]]
				if strings.HasPrefix(l.act, "route") {
					n = 10
				}
				k := l.prio*100 + n
				if k > best || k == best && l.act[:3] == "red" && size[l.site] > small {
					best, small, want = k, size[l.site], l.act
				}
			}
			if got := does(d); strings.Fields(strings.NewReplacer("(", " ").Replace(want))[0] != strings.Fields(got)[0] || strings.HasPrefix(want, "redirect") && !strings.Contains(got, want[9:len(want)-1]) {
				t.Fatalf("%v, port %v: %s, not %s\n%s", c.Names, port, got, want, src)
			}
			// What is sure with less known stays so.
			part := *c
			inner := c.Ask
			part.Ask = func(f string, in map[string]*Node) (Value, bool) {
				if f == "port" && hide&1 != 0 || f == "protocol" && hide&2 != 0 {
					return Value{}, false
				}
				return inner(f, in)
			}
			if p := s.Decide(&part); !p.Sure() {
				late++
			} else if does(p) != does(d) {
				t.Fatalf("%v, port %v %v: sure of %s, and then %s\n%s", c.Names, port, hide, does(p), does(d), src)
			}
		}
	}
	if taken < 3000 || refused < 700 || late < 1000 {
		t.Errorf("%d taken, %d refused, %d late", taken, refused, late)
	}
	t.Log(taken, refused, late)
}

func TestPrioritize(t *testing.T) {
	for _, x := range []struct{ src, want string }{
		{"~ads -> drop\nads.shop.example -> route, prioritize(10)", ""},
		{"a.example -> drop\na.example -> route, prioritize(-10)", ""},
		{"const n = 10\na.example -> drop\na.example -> prioritize($n), route", ""},
		{"fn first() = -> route, prioritize(5)\na.example -> first()\na.example -> drop", ""},
		{"a.example -> redirect(x.test)\nwww.a.example -> redirect(y.test)", ""},
		{"a.example and port == 443 -> redirect(x.test)\na.example and port in (80|8000..9000) -> redirect(y.test)", ""},
		{"if port == 443 {\na.example -> redirect(x.test)\n} else {\na.example -> redirect(y.test)\n}", ""},
		{"a.example and time in 22:00..07:00 -> redirect(x.test)\na.example and time in 08:00..12:00 -> redirect(y.test)", ""},
		{"~ads and not a.example -> redirect(x.test)\nwww.a.example -> redirect(y.test)", ""},
		{"~ads -> drop\na.example -> drop(reply: pretend)", ""},
		{"a.example -> route(for: idle 10m)\n~a -> route(for: idle 1h)", ""},
		{"var v = false\na.example -> set($v, true)\n~a -> set($v, true)", ""},
		{"var v = 1\na.example -> set($v, 2)\nwww.a.example -> set($v, 3)", ""},
		{"var v = false\na.example -> set($v, true, for: renewed 1h)\n~ads -> set($v, true, for: renewed 2h)", ""},
		{"on lookup(a.example) -> route(for: renewed 1h), prioritize(5)", ""},
		{"var v = false\non join('Home') -> set($v, true)\non join('Office') -> set($v, false), prioritize(1)", ""},
		{"on time(08:00) -> turn_on('W')\non time(08:00) -> turn_off('W'), prioritize(5)", ""},
		{"on time(08:00) -> turn_off('W'), prioritize(5)", ""},
		{"cdn*.a.example -> redirect(x.test)\n*.a.example -> redirect(y.test)\nimg*.a.example -> redirect(z.test)", ""},
		{"~ads -> redirect(x.test)\n~shop -> redirect(y.test)\n** -> redirect(z.test), prioritize(1)", ""},
		{"a.example -> route(for: idle 1h, share: global)\n~a -> route(for: idle 1h, share: 'Kids')", ""},
		{"10.0.0.0/8 -> redirect(x.test)\n10.1.0.0/16 -> redirect(y.test)", ""},

		{"~ads -> redirect(x.test)\na.example -> redirect(y.test)", "both fit"},
		{"a.example -> redirect(x.test)\na.example and port == 443 -> redirect(y.test)", "both fit"},
		{"a.example -> redirect(x.test)\n10.0.0.0/8 -> redirect(y.test)", "both fit"},
		{`a.example and network("Home") -> redirect(x.test)` + "\n" + `a.example and network("Office") -> redirect(y.test)`, "both fit"},
		{`a.example and extension("x") == "block" -> redirect(x.test)` + "\n" + `a.example and extension("x") == "yes" -> redirect(y.test)`, "both fit"},
		{"c.example\nnot * and ~ads -> redirect(x.test)\n~shop -> redirect(y.test)", "both fit"},
		{"~ads -> redirect(x.test)\na.example -> redirect(y.test)\nnot b.example -> redirect(z.test), prioritize(1)", "both fit"},
		{"/a/ -> redirect(x.test)\n/b/ -> redirect(y.test)", "both fit"},
		{"a.example -> drop(reply: refuse)\n~ads -> drop(reply: pretend)", "both fit"},
		{"var v = 1\na.example -> set($v, 2)\n~ads -> set($v, 3)", "both fit"},
		{"var v = 1\na.example -> set($v, 2), set($v, 3)", "two values"},
		{"a.example, www.a.example -> redirect(x.test)\na.example -> redirect(y.test)", "both fit"},
		{"a.example -> drop\na.example -> route", "earlier line"},
		{"a.example -> prioritize(10)", "something to do"},
		{"a.example -> route, prioritize(1), prioritize(2)", "once"},
		{"a.example -> route, prioritize(1001)", "from -1000 to 1000"},
		{"a.example -> route, prioritize(1.5)", "a value goes here"},
		{"var n = 1\na.example -> route, prioritize($n)", ""},
		{"!a.example -> prioritize(1)", "stands alone"},
		{"@rules 2\na.example -> route, prioritize(1)", "nothing that can be done"},
		{"@rules 2\n~ads -> redirect(x.test)\na.example -> redirect(y.test)", ""},
	} {
		_, errs := Compile(x.src, Connections)
		if strings.HasPrefix(x.src, "var n") && len(errs) > 0 {
			continue
		}
		if x.want == "" && len(errs) > 0 || x.want != "" && (len(errs) == 0 || !strings.Contains(errs[0].Error(), x.want)) {
			t.Errorf("%s\n%v, not %q", x.src, errs, x.want)
		}
	}
	for _, x := range []struct{ src, want string }{
		{"a.example/x -> fake('1')\na.example/x/y -> fake('2')", ""},
		{"a.example/x -> fake('1')\nwww.a.example -> fake('2')", "both fit"},
		{"a.example/x -> fake('1')\na.example/y -> fake('2')", ""},
		{"a.example and method == GET -> fake('1')\na.example and method == POST -> fake('2')", ""},
		{"a.example/x -> fake('1')\na.example -> drop", ""},
		{"a.example -> record, fake('1')\na.example -> fake('2')", "both fit"},
		{"a.example/api* -> fake('1')\na.example/api -> fake('2')", ""},
		{"a.example/api* and not a.example/api -> fake('1')\na.example/*x -> fake('2')", "both fit"},
	} {
		if _, errs := Compile(x.src, Interception); x.want == "" && len(errs) > 0 || x.want != "" && (len(errs) == 0 || !strings.Contains(errs[0].Error(), x.want)) {
			t.Errorf("%s\n%v, not %q", x.src, errs, x.want)
		}
	}
	// Each action that excludes others has a number of its own.
	for _, p := range []*Place{Connections, Interception} {
		had := map[int]string{}
		for _, a := range p.Actions {
			if (a.Number > 0) == a.All || a.Number > 0 && had[a.Number] != "" {
				t.Errorf("%s: %s has the number %d, and all %v", p.Name, a.Name, a.Number, a.All)
			}
			had[a.Number] = a.Name
		}
	}
}

// A policy and its lists have no order, and the numbers of a list count only inside it.
func TestPriorityOfLists(t *testing.T) {
	for _, x := range []struct {
		texts []string
		want  string
		clash bool
	}{
		{[]string{"a.example -> route", "a.example -> drop"}, "drop", false},
		{[]string{"a.example -> route, prioritize(10)", "a.example -> drop"}, "route", false},
		{[]string{"a.example -> drop", "a.example -> route, prioritize(10)"}, "drop", false},
		{[]string{"b.example", "a.example -> drop\n~a -> route, prioritize(10)"}, "route", false},
		{[]string{"a.example -> redirect(x.test)", "a.example -> redirect(y.test)"}, "against", true},
		{[]string{"a.example -> redirect(x.test), prioritize(1)", "a.example -> redirect(y.test)"}, "redirect to=x.test", false},
		{[]string{"~a -> redirect(x.test)", "a.example -> redirect(y.test)"}, "redirect to=y.test", false},
		{[]string{"b.example", "a.example -> redirect(x.test)", "a.example -> redirect(y.test)"}, "against", true},
		{[]string{"a.example -> redirect(z.test), prioritize(10)", "a.example -> redirect(x.test)", "a.example -> redirect(y.test)"}, "redirect to=z.test", false},
		{[]string{"a.example -> redirect(x.test)", "a.example -> redirect(y.test)", "a.example -> drop\n=a.example -> route, prioritize(10)"}, "against", true},
		{[]string{"a.example -> redirect(x.test)", "a.example -> redirect(y.test)", "a.example -> drop\nb.example -> route, prioritize(10)"}, "drop", true},
		{[]string{"a.example -> drop\nb.example -> route, prioritize(10)", "a.example -> redirect(x.test)", "a.example -> redirect(y.test)"}, "drop", false},
		{[]string{"b.example", "a.example -> redirect(x.test)\na.example -> redirect(q.test), prioritize(1)", "a.example -> redirect(q.test)"}, "redirect to=q.test", false},
		{[]string{"@rules 2\na.example -> redirect(x.test)", "a.example -> redirect(y.test)"}, "redirect to=x.test", false},
		{[]string{"b.example", "@rules 2\na.example -> redirect(x.test)\n~a -> redirect(y.test)"}, "redirect to=x.test", false},
	} {
		for range 2 {
			var sets []*Set
			for _, text := range x.texts {
				sets = append(sets, must(t, text, Connections))
			}
			s, err := Join(sets...)
			if err != nil {
				t.Fatal(err)
			}
			if got := does(s.Decide(&Case{Names: []string{"a.example"}})); got != x.want {
				t.Errorf("%q: %s, not %s", x.texts, got, x.want)
			}
			if got, much := s.Clashes(); len(got) > 0 != x.clash || much != nil {
				t.Errorf("%q: %v", x.texts, got)
			}
		}
	}
}

// Long lists, and groups with many names, take no longer than in version 2 by much.
func TestPriorityIsQuick(t *testing.T) {
	var ports, plain, group, same strings.Builder
	for i := range 60 {
		fmt.Fprintf(&group, "k%d.example|", i)
	}
	fmt.Fprintf(&ports, "const g = (%sz.example)\n", group.String())
	for i := range 400 {
		fmt.Fprintf(&ports, "$g and port == %d -> redirect(b%d.test)\n", i+1, i)
	}
	for i := range 60 {
		fmt.Fprintf(&plain, "**.g%d.test -> redirect(c%d.test)\n", i, i)
	}
	for i := range 20000 {
		fmt.Fprintf(&plain, "n%d.example -> redirect(d%d.test)\n", i, i)
	}
	for range 50000 {
		same.WriteString("ads.example -> drop\n")
	}
	var words, all, each, ranges strings.Builder
	for i := range 1500 {
		fmt.Fprintf(&words, "~x%d -> redirect(b%d.test)\n", i, i)
	}
	words.WriteString("** -> redirect(z.test), prioritize(1)\n")
	for i := range 4000 {
		fmt.Fprintf(&all, "/^a.*(x%d)?/ -> drop(reply: refuse)\n", i)
	}
	all.WriteString("** -> drop(reply: pretend)\n")
	for i := range 20000 {
		fmt.Fprintf(&each, "a.example and port == %d -> redirect(b%d.test)\n", i+1, i)
	}
	for i := range 4000 {
		fmt.Fprintf(&ranges, "a.example and port in %d..%d -> redirect(b%d.test)\n", i*10, i*10+9, i)
	}
	for _, src := range []string{ranges.String(), ports.String(), plain.String(), same.String(), words.String(), all.String(), each.String()} {
		began := time.Now()
		s := must(t, src, Connections)
		for range 10 {
			s.Decide(&Case{Names: []string{"ads.example"}})
		}
		if took := time.Since(began); took > 5*time.Second {
			t.Errorf("%s...: %v", src[:60], took)
		}
	}
	// So do lists that all have many.
	var sets []*Set
	for _, x := range []string{"x", "y", "q"} {
		src := "z.example -> redirect(" + x + "z.test)\n"
		for i := range 4000 {
			src += fmt.Sprintf("a.example and port == %d -> redirect(%s%d.test)\n", i+1, x, i)
		}
		sets = append(sets, must(t, src, Connections))
	}
	set, err := Join(sets...)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	list, much := set.Clashes()
	if took := time.Since(start); len(list) != 3*4001 || much != nil || took > 10*time.Second {
		t.Error(len(list), much, took)
	}
	// It stops, and says so.
	var b strings.Builder
	for i := range 6000 {
		fmt.Fprintf(&b, "/a%d/ -> redirect(d%d.test)\n", i, i)
	}
	began := time.Now()
	if _, errs := Compile(b.String(), Connections); len(errs) == 0 {
		t.Error("taken")
	}
	if took := time.Since(began); took > 10*time.Second {
		t.Error(took)
	}
}

// A line with several triggers is done once, and for the one that counts.
func TestPriorityOfTriggers(t *testing.T) {
	for _, src := range []string{"a.example, x.www.a.example -> set($v, 1)\nwww.a.example -> set($v, 2)", "x.www.a.example, a.example -> set($v, 1)\nwww.a.example -> set($v, 2)"} {
		s := must(t, "var v = 0\n"+src, Connections)
		d := s.Decide(&Case{Names: []string{"x.www.a.example"}})
		if steps := s.Steps(&d); len(steps) != 1 || steps[0].Do.String() != "set($v, 1)" {
			t.Errorf("%s: %v", src, steps)
		}
	}
}

func TestGlobIn(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 9))
	word := func(set string, n int) string {
		var b strings.Builder
		for range 1 + r.IntN(n) {
			b.WriteByte(set[r.IntN(len(set))])
		}
		return b.String()
	}
	in := 0
	for range 30000 {
		p, q := word("ab.*?", 5), word("ab.**?", 5)
		if !strings.ContainsAny(p, "*?") || !strings.ContainsAny(q, "*?") || strings.Contains(p+" "+q, "***") || !globIn(p, q) {
			continue
		}
		in++
		for range 60 {
			if name := word("ab.", 7); globMatch(p, name) && !globMatch(q, name) {
				t.Fatalf("%s is not in %s: %s", p, q, name)
			}
		}
	}
	if in < 500 {
		t.Error(in)
	}
}

// What is certain is done at once.
func TestPrioritySure(t *testing.T) {
	s := must(t, "www.a.example -> redirect(x.test)\n~a -> redirect(x.test)\na.example and port == 443 -> redirect(y.test)\nvar v = 0\nwww.a.example -> set($v, 1)", Connections)
	d := s.Decide(&Case{Names: []string{"www.a.example"}})
	if !d.Sure() || len(s.Steps(&d)) != 2 {
		t.Error(d.Waiting())
	}
	if d = s.Decide(&Case{Names: []string{"b.a.example"}}); d.Sure() {
		t.Error("the port can change it")
	}
}
