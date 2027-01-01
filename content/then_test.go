package content

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

// chained has each rule wait for the one before it, as then does.
func chained(rules []*Rule) {
	done := &Done{}
	for i, r := range rules {
		r.Then = func() []*Rule { done.Add(i); return nil }
		if i > 0 {
			r.Ready = func() bool { return done.Has(i - 1) }
		}
	}
}

// A rule that waits for another one begins at the same place, however the body is cut.
func TestThenChunks(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 5))
	pats := []struct {
		pat   string
		regex bool
	}{{"a", false}, {"ab", false}, {"b", false}, {"bca", false}, {"a+", true}, {"[bc]x?", true}, {"x", false}}
	for range 3000 {
		var rules []Rule
		for range 2 + r.IntN(2) {
			p := pats[r.IntN(len(pats))]
			rules = append(rules, rule(Download, Body, p.pat, Replace, []string{"x", "ab", "", "c"}[r.IntN(4)], p.regex))
		}
		if r.IntN(3) == 0 {
			rules = append(rules, Rule{Direction: Download, Where: Body, Action: Append, Replace: "!"})
		}
		text := make([]byte, 1+r.IntN(40))
		for i := range text {
			text[i] = "abcx "[r.IntN(5)]
		}
		want := ""
		for i := range 4 {
			c := compile(t, rules)
			chained(c)
			var out bytes.Buffer
			ch := newChain(c, func(*Rule) {}, func(b []byte) error { out.Write(b); return nil })
			for rest := text; len(rest) > 0; {
				n := len(rest)
				if i > 0 {
					n = 1 + r.IntN(len(rest))
				}
				if err := ch.write(rest[:n:n]); err != nil {
					t.Fatal(err)
				}
				rest = rest[n:]
			}
			if err := ch.close(); err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				want = out.String()
			} else if out.String() != want {
				t.Fatalf("%q through %+v: %q, in pieces %q", text, rules, want, out.String())
			}
		}
	}
}
