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
				facts["network"] = Yes(r.IntN(2) == 0)
			}
			on := Yes(r.IntN(2) == 0)
			c := &Case{Names: []string{[]string{"a.example", "b.example", "www.a.example", "c.test", "x.www.a.example"}[r.IntN(5)]},
				Ask: func(f string, _ map[string]*Node) (Value, bool) { v, ok := facts[f]; return v, ok },
				Var: func(string) (Value, bool) { return on, true }}
			p, q := x.Decide(c), y.Decide(c)
			if strings.Contains(l.a+l.b, "\n") || strings.Contains(l.a, ",") {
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
