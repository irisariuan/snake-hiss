package hiss

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

// The laws of sets hold for rules: see LANGUAGE.md. Each pair of texts has to decide
// the same for every connection, also while a fact is not known.
func TestLaws(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	atoms := []string{"a.example", "b.example", "www.a.example", "=a.example", "~b", "*.a.example", "port == 443", "port in [80, 443]", "protocol == tcp", `network("H")`, "192.0.2.0/24", "$v"}
	var some func(depth int) string
	some = func(depth int) string {
		if depth == 0 || r.IntN(3) == 0 {
			return atoms[r.IntN(len(atoms))]
		}
		switch r.IntN(3) {
		case 0:
			return "not (" + some(depth-1) + ")"
		case 1:
			return "((" + some(depth-1) + ") and (" + some(depth-1) + "))"
		}
		return "((" + some(depth-1) + ") or (" + some(depth-1) + "))"
	}
	laws := []struct{ name, a, b string }{
		{"and over or", "((A) or (B)) and (C) -> drop", "((A) and (C)) or ((B) and (C)) -> drop"},
		{"or over and", "((A) and (B)) or (C) -> drop", "((A) or (C)) and ((B) or (C)) -> drop"},
		{"order of or", "(A) or (B) -> drop", "(B) or (A) -> drop"},
		{"order of and", "(A) and (B) -> drop", "(B) and (A) -> drop"},
		{"not over or", "not ((A) or (B)) -> drop", "not (A) and not (B) -> drop"},
		{"not over and", "not ((A) and (B)) -> drop", "not (A) or not (B) -> drop"},
		{"not twice", "not (not (A)) -> drop", "(A) -> drop"},
		{"association of or", "((A) or (B)) or (C) -> drop", "(A) or ((B) or (C)) -> drop"},
		{"association of and", "((A) and (B)) and (C) -> drop", "(A) and ((B) and (C)) -> drop"},
		{"or twice", "(A) or (A) -> drop", "(A) -> drop"},
		{"and twice", "(A) and (A) -> drop", "(A) -> drop"},
		{"transposition", "not (A) or (B) -> drop", "not (not (B)) or not (A) -> drop"},
		{"equivalence", "((A) and (B)) or (not (A) and not (B)) -> drop", "(not (A) or (B)) and (not (B) or (A)) -> drop"},
		{"exportation", "if (A) {\nif (B) {\n(C) -> drop\n}\n}", "(A) and (B) and (C) -> drop"},
		{"or as lines", "(A) or (B) -> drop", "(A) -> drop\n(B) -> drop"},
		{"comma as lines", "(A), (B) -> drop", "(A) -> drop\n(B) -> drop"},
		{"order of lines", "(A) -> drop\n(B) -> route", "(B) -> route\n(A) -> drop"},
		{"if as and", "if (C) {\n(A) -> drop\n}", "(A) and (C) -> drop"},
		{"else as not", "if (C) {\n(A) -> drop\n} else {\n(B) -> drop\n}", "(A) and (C) -> drop\n(B) and not (C) -> drop"},
		{"drop before route", "(A) -> drop\n(B) -> route", "(A) -> drop\n(B) and not (A) -> route"},
		{"one of several", `(A) and network("H"|"I") -> drop`, `(A) and (network("H") or network("I")) -> drop`},
		{"none of several", `(A) and not network("H"|"I") -> drop`, `(A) and not network("H") and not network("I") -> drop`},
		{"several and none", `(A) and network("H"|none) -> drop`, `(A) and network("H") -> drop`},
		{"any of sites", "a.example|b.example and (C) -> drop", "a.example and (C) -> drop\nb.example and (C) -> drop"},
		{"any of values", "(A) and port == (80|443) -> drop", "(A) and (port == 80 or port == 443) -> drop"},
		{"any of ranges", "(A) and port in (80|400..500) -> drop", "(A) and (port == 80 or (port >= 400 and port <= 500)) -> drop"},
		{"none of values", "(A) and port != (80|443) -> drop", "(A) and port != 80 and port != 443 -> drop"},
		{"how close | is", "not a.example|b.example and (C) -> drop", "not a.example and not b.example and (C) -> drop"},
		{"comma and and", "(A), ((B) and (C)) -> drop", "(A) -> drop\n(B) and (C) -> drop"},
		{"own function", "fn f(n: text[]) = (A) or not network($n)\nf(\"H\"|\"I\") -> drop", "fn f(n: text[]) = (A) or not network($n)\nf(\"H\") or f(\"I\") -> drop"},
	}
	n := map[string]int{}
	for range 8000 {
		l := laws[r.IntN(len(laws))]
		fill := strings.NewReplacer("(A)", "("+some(2)+")", "(B)", "("+some(2)+")", "(C)", "("+some(2)+")")
		a, b := "var v = false\n"+fill.Replace(l.a), "var v = false\n"+fill.Replace(l.b)
		x, xe := Compile(a, Connections)
		y, ye := Compile(b, Connections)
		if len(xe) > 0 || len(ye) > 0 {
			continue // as one that can never be, which is refused
		}
		n[l.name]++
		for range 20 {
			facts := map[string]Value{}
			if r.IntN(2) == 0 {
				facts["port"] = Value{Kind: Number, Num: []float64{80, 443, 22}[r.IntN(3)]}
			}
			if r.IntN(2) == 0 {
				facts["protocol"] = Value{Kind: Word, Text: []string{"tcp", "udp"}[r.IntN(2)]}
			}
			if r.IntN(2) == 0 {
				facts["H"] = Yes(r.IntN(2) == 0)
			}
			if r.IntN(2) == 0 {
				facts["I"] = Yes(r.IntN(2) == 0)
			}
			on := Yes(r.IntN(2) == 0)
			c := &Case{Names: []string{[]string{"a.example", "b.example", "www.a.example", "c.test", "x.www.a.example"}[r.IntN(5)]},
				Ask: func(f string, in map[string]*Node) (Value, bool) {
					if f == "network" {
						f = in["name"].Text
					}
					v, ok := facts[f]
					return v, ok
				},
				Var: func(string) (Value, bool) { return on, true }}
			p, q := x.Decide(c), y.Decide(c)
			if strings.Contains(l.a+l.b, "\n") && l.name != "own function" || strings.Contains(l.a, ",") {
				// Of several lines one that is not known yet can come before one that
				// fits: then the place waits, though both say the same.
				if says(p) == says(q) || !p.Sure() || !q.Sure() {
					continue
				}
			}
			if s, w := fmt.Sprint(says(p), p.Sure()), fmt.Sprint(says(q), q.Sure()); s != w {
				t.Fatalf("%s, %v %v:\n%s\n= %s\n\n%s\n= %s", l.name, c.Names, facts, a, s, b, w)
			}
		}
	}
	for _, l := range laws {
		if n[l.name] < 20 {
			t.Errorf("%s: only %d", l.name, n[l.name])
		}
	}
	t.Log(n)
}

// Three answers, tried in every way there is: what holds here for three facts holds for
// all conditions in their place, as each of and, or and not goes only by the answers.
func TestLawsInFull(t *testing.T) {
	no, open, yes := 0, 1, 2
	not := func(a int) int { return yes - a }
	laws := []struct {
		name, a, b string
		want       func(p, q, r int) int
	}{
		{"De Morgan, and", "not (P and Q)", "not P or not Q", func(p, q, r int) int { return max(not(p), not(q)) }},
		{"De Morgan, or", "not (P or Q)", "not P and not Q", func(p, q, r int) int { return min(not(p), not(q)) }},
		{"commutation, or", "P or Q", "Q or P", func(p, q, r int) int { return max(p, q) }},
		{"commutation, and", "P and Q", "Q and P", func(p, q, r int) int { return min(p, q) }},
		{"association, or", "(P or Q) or R", "P or (Q or R)", func(p, q, r int) int { return max(p, q, r) }},
		{"association, and", "(P and Q) and R", "P and (Q and R)", func(p, q, r int) int { return min(p, q, r) }},
		{"distribution, and", "P and (Q or R)", "(P and Q) or (P and R)", func(p, q, r int) int { return min(p, max(q, r)) }},
		{"distribution, or", "P or (Q and R)", "(P or Q) and (P or R)", func(p, q, r int) int { return max(p, min(q, r)) }},
		{"double negation", "not (not P)", "P", func(p, q, r int) int { return p }},
		{"transposition", "not P or Q", "not (not Q) or not P", func(p, q, r int) int { return max(not(p), q) }},
		{"equivalence", "(P and Q) or (not P and not Q)", "(not P or Q) and (not Q or P)", func(p, q, r int) int { return max(min(p, q), min(not(p), not(q))) }},
		{"exportation", "if P {\nif Q {\n** and R -> drop\n}\n}", "P and Q and R", func(p, q, r int) int { return min(p, q, r) }},
		{"tautology, or", "P or P", "P", func(p, q, r int) int { return p }},
		{"tautology, and", "P and P", "P", func(p, q, r int) int { return p }},
	}
	fill := strings.NewReplacer("P", `network("p")`, "Q", `network("q")`, "R", `network("r")`)
	for _, l := range laws {
		for _, text := range []string{l.a, l.b} {
			if !strings.Contains(text, "->") {
				text = "** and (" + text + ") -> drop"
			}
			s := must(t, fill.Replace(text), Connections)
			for i := range 27 {
				at := map[string]int{"p": i % 3, "q": i / 3 % 3, "r": i / 9}
				c := &Case{Names: []string{"a.example"}, Ask: func(_ string, in map[string]*Node) (Value, bool) {
					v := at[in["name"].Text]
					return Yes(v == yes), v != open
				}}
				got := open
				switch d := s.Decide(c); {
				case d.One != nil && d.Sure():
					got = yes
				case d.One == nil && len(d.Open) == 0:
					got = no
				}
				if want := l.want(at["p"], at["q"], at["r"]); got != want {
					t.Errorf("%s: %s with %v is %d, not %d", l.name, text, at, got, want)
				}
			}
		}
	}
}

// The index only leaves out rules that cannot fit: with many lines around it a rule is
// decided as if each had been asked by itself.
// A calculation gives the same in every way to write it, also for several values, for
// none and while something is not known.
func TestLawsOfCalculations(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	laws := [][2]string{
		{"N + M", "M + N"}, {"(N + M) + K", "N + (M + K)"}, {"N * M", "M * N"}, {"N * (M + K)", "(N * M) + (N * K)"},
		{"N - M", "0 - (M - N)"}, {"N + 0", "N * 1"}, {"lowest(N, M)", "0 - highest(0 - N, 0 - M)"}, {"absolute(N)", "highest(N, 0 - N)"},
		{"divided(N, by: 4) * 4", "N + 0"}, {"remainder(N, by: 3)", "N - (rounded(divided(N - 1, by: 3)) * 3)"},
		{"length(joined(T, U))", "length(T) + length(U)"}, {"count(T, \"a\")", "length(T) - length(replaced(T, \"a\", \"\"))"},
		{"length(uppercase(T))", "length(lowercase(T))"}, {"joined(slice(T, from: 1, to: 2), slice(T, from: 3))", "joined(T, \"\")"},
		{"count(T, \"b\") + 1", "with_default(length(item(joined(T, \"b\"), by: \"b\", at: -1)), 9) + count(joined(T, \"b\"), \"b\")"},
	}
	texts := []string{"", "a", "ab", "éaba", " b "}
	for range 4000 {
		l := laws[r.IntN(len(laws))]
		names := strings.NewReplacer("T", `request_header("t")`, "U", `request_header("u")`, "N", "$n", "M", "$m", "K", "$k")
		form := func(s string) string {
			fn := strings.Contains(s, "length") || strings.Contains(s, "count") || strings.Contains(s, "number")
			if kind := "k"; !fn && strings.Contains(s, "T") {
				kind = "w"
				return "a.example -> set($" + kind + ", " + names.Replace(s) + ")"
			}
			return "a.example -> set($k, " + names.Replace(s) + ")"
		}
		facts := map[string]Value{}
		for _, h := range []string{"t", "u"} {
			switch one := (Value{Kind: Text, Text: texts[r.IntN(len(texts))]}); r.IntN(4) {
			case 0:
			case 1:
				facts[h] = Value{}
			case 2:
				if strings.Count(l[0], "T") == 1 && strings.Count(l[1], "T") == 1 {
					one = Value{Kind: Text, List: []Value{one, {Kind: Text, Text: "b"}}}
				}
				fallthrough
			default:
				facts[h] = one
			}
		}
		vars := map[string]Value{"n": number(float64(r.IntN(41) - 20)), "m": number(float64(r.IntN(41) - 20)), "k": number(float64(r.IntN(9)))}
		var got [2]string
		for i, s := range l {
			set := must(t, "@rules 2.2\n@place mitm\nvar n = 0\nvar m = 0\nvar k = 0\nvar w = \"\"\n"+form(s), Interception)
			v, ok := set.Eval(set.Rules[0].Do[0].Arg("to"), &Case{Var: func(name string) (Value, bool) { v, ok := vars[name]; return v, ok }, Ask: func(_ string, in map[string]*Node) (Value, bool) {
				v, ok := facts[in["name"].Value().Text]
				return v, ok
			}})
			got[i] = fmt.Sprint(v, ok)
		}
		if got[0] != got[1] {
			t.Fatalf("%s: %s\n%s: %s\n%v %v", l[0], got[0], l[1], got[1], facts, vars)
		}
	}
}

func TestLawsWithIndex(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	names := []string{"a.example", "b.example", "www.a.example", "x.www.a.example", "cdn1.a.example", "ads.test", "example", "b.a.example"}
	sites := []string{"a.example", "=a.example", "www.a.example", "*.a.example", "cdn*.a.example", "~ads", "(a|b).example", "/^b/", "b.example", "not a.example", ".a.example", "(www|x).a.example", "**"}
	for range 400 {
		var b strings.Builder
		for i := range 60 {
			s := sites[r.IntN(len(sites))]
			switch r.IntN(4) {
			case 0:
				s = "(" + s + " or " + sites[r.IntN(len(sites))] + ")"
			case 1:
				s += " and (" + sites[r.IntN(len(sites))] + " or port == 443)"
			case 2:
				s = fmt.Sprintf("n%d.test", i)
			}
			fmt.Fprintf(&b, "%s and port in [%d, 443] -> %s\n", s, i+1, []string{"drop", "route", "redirect(c.test)"}[r.IntN(3)])
		}
		s, _ := Compile(b.String(), Connections)
		for range 30 {
			c := &Case{Names: names[r.IntN(len(names)):][:1]}
			port, known := float64([]int{r.IntN(60), 443}[r.IntN(2)]), r.IntN(3) > 0
			c.Ask = func(string, map[string]*Node) (Value, bool) { return Value{Kind: Number, Num: port}, known }
			d := s.Decide(c)
			var one *Rule
			for _, x := range s.Rules {
				switch f := s.Fits(x, c); {
				case f == YesSure && (one == nil || s.over(x, one) > 0):
					one = x
				case f != No && f != YesSure && (d.One == nil || s.over(x, d.One) > 0) && d.Sure() && d.One != nil:
					t.Fatalf("%v: sure, but %s is open", c.Names, x.Target)
				}
			}
			if one != nil && (d.One == nil || d.One.order(one) != 0) && d.Sure() {
				t.Fatalf("%v, port %v %v: %v, not %s\n%s", c.Names, port, known, d.One, one.Target, b.String())
			}
			if one == nil && d.One != nil && d.Sure() {
				t.Fatalf("%v: %s does not fit", c.Names, d.One.Target)
			}
		}
	}
}
