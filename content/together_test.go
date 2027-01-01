package content

import (
	"bytes"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// at once is what rules that look at the same text make of it, in the plainest way.
func atOnce(pairs [][2]string, text string) string {
	var out strings.Builder
	for i := 0; i < len(text); {
		best := [2]string{}
		for _, p := range pairs {
			if len(p[0]) > len(best[0]) && len(text)-i >= len(p[0]) && strings.EqualFold(text[i:i+len(p[0])], p[0]) {
				best = p
			}
		}
		if best[0] == "" {
			out.WriteByte(text[i])
			i++
			continue
		}
		out.WriteString(best[1])
		i += len(best[0])
	}
	return out.String()
}

func TestTogether(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 1))
	word := func(n int) string {
		b := make([]byte, 1+r.IntN(n))
		for i := range b {
			b[i] = "abcAB"[r.IntN(5)]
		}
		return string(b)
	}
	for range 20000 {
		var pairs [][2]string
		var rules []*Rule
		had := map[string]bool{}
		for range 1 + r.IntN(4) {
			p := [2]string{word(3), word(3)}
			if k := strings.ToLower(p[0]); !had[k] {
				had[k] = true
				pairs = append(pairs, p)
				rule, err := Rule{Direction: Download, Where: Body, Action: Replace, Pattern: p[0], Replace: p[1], Together: 1}.Compile()
				if err != nil {
					t.Fatal(err)
				}
				rules = append(rules, rule)
			}
		}
		text := word(30)
		want := atOnce(pairs, text)
		var out bytes.Buffer
		c := newChain(rules, func(*Rule) {}, func(b []byte) error { out.Write(b); return nil })
		for rest := text; rest != ""; {
			n := 1 + r.IntN(len(rest))
			if c.write([]byte(rest[:n])) != nil {
				t.Fatal("blocked")
			}
			rest = rest[n:]
		}
		if c.close() != nil || out.String() != want {
			t.Fatalf("%q in %q: %q, not %q", pairs, text, out.String(), want)
		}
		h := http.Header{"X": {text}}
		if EditHeaders(rules, h, func(*Rule) {}); h["X"][0] != want {
			t.Fatalf("a header, %q in %q: %q, not %q", pairs, text, h["X"][0], want)
		}
		u := &url.URL{Path: "/" + text}
		for _, r := range rules {
			if strings.EqualFold(r.Pattern, "a") || strings.EqualFold(r.Pattern, "b") {
				u = nil // https://a.test has it too, and one byte is often in it
				break
			}
		}
		if u != nil {
			if EditURL(rules, u, "1.test", func(*Rule) {}); u.Path != "/"+want {
				t.Fatalf("an address, %q in %q: %q", pairs, text, u.Path)
			}
		}
	}
}

// One pass for many texts takes about as long as one for each.
func BenchmarkTogether(b *testing.B) {
	var rules []*Rule
	for i := range 20 {
		r, _ := Rule{Direction: Download, Where: Body, Action: Replace, Pattern: "word" + string(rune('a'+i)), Replace: "x", Together: 1}.Compile()
		rules = append(rules, r)
	}
	text := bytes.Repeat([]byte("some text with wordb and wordq in it, and more "), 20000)
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		_, _ = Apply(rules, text, func(*Rule) {})
	}
}
