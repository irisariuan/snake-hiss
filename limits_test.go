package hiss

import (
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Texts from strangers: they are refused or cheap, whatever is in them.
func TestLimits(t *testing.T) {
	many := func(s string, n int) string { return strings.Repeat(s, n) }
	lines := func(f string, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, f+"\n", i)
		}
		return b.String()
	}
	for name, src := range map[string]string{
		"parentheses": many("(", 1<<20), "not": many("not ", 1<<20), "brackets": "a.example and port in " + many("[", 1<<20),
		"ifs": many("if $a {\n", 1<<17), "else ifs": "var a = true\nif $a {\n" + many("} else if $a {\n", 20000) + "}",
		"open parentheses": lines("(a%d.example or", 50000), "arrows": lines("(a%d.example -> drop", 50000),
		"texts":          "const a = '" + many("x", 1<<20) + "'\n" + lines(`h%d.example -> fake("$a!")`, 1500),
		"regexes":        lines(`/x%d(?:[a-z]{30}){30}/ -> drop`, 20000),
		"conditions":     "if " + many("not ~aa and ", 3000) + "port == 1 {\n" + lines("h%d.example -> drop", 3000) + "}",
		"else chain":     "if port == 0 {\n" + lines("} else if port == %d {", 90) + "}",
		"one line":       "a.example" + many(" and not b.example", 20000) + " -> drop",
		"sites":          "~a" + strings.ReplaceAll(strings.TrimSpace(lines("~and~not~~x%d", 10000)), "\n", "") + " -> drop",
		"dollars":        `a.example -> fake("` + many("$5", 200000) + `")`,
		"empty lines":    "a.example" + many("\n", 400000) + "-> drop",
		"comments":       many("# x\n", 200000),
		"words":          "a.example -> drop(" + many("a, ", 100000) + ")",
		"long word":      many("a.", 200000) + "example -> drop",
		"wrong lines":    lines("||ads%d.example^", 100000),
		"wrong texts":    lines("a%d.example -> 'x", 100000),
		"nothing closed": many("a.example -> fake('{\n", 50000),
	} {
		t.Run(name, func(t *testing.T) {
			src := strings.ReplaceAll(src, "~and~", " and ")
			src = strings.ReplaceAll(src, "not~~", "not ~")
			for tool, f := range map[string]func(){
				"Compile": func() {
					var a, b runtime.MemStats
					runtime.ReadMemStats(&a)
					s, _ := Compile(src, Interception)
					runtime.ReadMemStats(&b)
					if mb := (b.TotalAlloc - a.TotalAlloc) >> 20; mb > 400 {
						t.Errorf("%d MB for %d KB", mb, len(src)>>10)
					}
					runtime.KeepAlive(s)
				},
				"Format": func() { Format(src) },
				"Spans":  func() { Spans(src, Interception) },
				"other":  func() { Complete(src, len(src), Interception, Known{}); At(src, len(src)/2, Interception) },
			} {
				begun := time.Now()
				f()
				if d := time.Since(begun); d > 3*time.Second {
					t.Errorf("%s took %v for %d KB", tool, d, len(src)>>10)
				} else if d > 500*time.Millisecond {
					t.Logf("%s took %v for %d KB", tool, d, len(src)>>10)
				}
			}
		})
	}
}

func TestRefusedMeanings(t *testing.T) {
	for _, x := range []struct {
		place *Place
		src   string
	}{
		{Interception, "a.example and status in 499..400 -> drop"},
		{Interception, `a.example and request_url contains /id=\d+/ -> drop`},
		{Interception, "a.example and request_url == /x.*/ -> drop"},
		{Interception, "a.example and request_url in [/x.*/, 'a'] -> drop"},
		{Interception, `a.example and status matches "4*" -> drop`},
		{Interception, "a.example and method >= POST -> drop"},
		{Interception, "a.example and method == post -> drop"},
		{Interception, "a.example and method in [GET, post] -> drop"},
		{Interception, "a.example and connected(b.example/x) -> drop"},
		{Interception, "a.example -> fake('x', status: [400, 401])"},
		{Interception, "a.example -> fake('x', status: 400..401)"},
		{Connections, "a.example/news -> drop"},
		{Connections, "a.example/news"},
		{Connections, "on lookup(a.example/x) -> drop(for: 1m)"},
		{Connections, "a.example -> redirect(~ads)"},
		{Connections, "a.example -> redirect(**)"},
		{Connections, "a.example -> redirect(*)"},
		{Connections, "a.example -> redirect(192.0.2.0/24)"},
		{Connections, "a.example -> redirect(n.example/p)"},
		{Connections, `site("!a.example") -> drop`},
		{Connections, `site("") -> drop`},
		{Connections, "const a = ''\n$a$a -> drop"},
		{Connections, "var g = false\na.example -> set($g, [1, 2])"},
		{Connections, "var g = 'x'\na.example -> set($g, /x/)"},
		{Connections, "var g = 1\na.example -> set($g, 400..499)"},
		{Connections, "var n = 1\na.example -> drop(dns: $n)"},
		{Connections, "a.example -> drop(dns: port)"},
		{Connections, "@rules 1\na.example"},
		{Connections, "@rules 3\na.example"},
		{Connections, "a.example\n@rules 2"},
	} {
		if s, errs := Compile(x.src, x.place); len(errs) == 0 {
			t.Errorf("%q is taken: %d rules", x.src, len(s.Rules))
		} else if testing.Verbose() {
			t.Logf("%-70q %v", x.src, errs[0])
		}
	}
	must(t, "@rules 2\na.example", Connections)
	if got := Format("@rules 2 \na.example->drop"); got != "@rules 2\na.example -> drop\n" {
		t.Errorf("%q", got)
	}
}

func TestDecideWhatIsMeant(t *testing.T) {
	facts := map[string]Value{}
	c := &Case{Names: []string{"a.example"}, Ask: func(f string, _ map[string]*Node) (Value, bool) { v, ok := facts[f]; return v, ok }}
	decide := func(src string, p *Place) string {
		s := must(t, src, p)
		d := s.Decide(c)
		if !d.Sure() {
			return "?"
		}
		var out []string
		for _, x := range s.Steps(&d) {
			out = append(out, x.Do.String())
		}
		return strings.Join(out, " ")
	}
	num := func(n float64) Value { return Value{Kind: Number, Num: n} }
	for _, x := range []struct {
		place     *Place
		fact      string
		is        any // nil: not known
		src, want string
	}{
		{Connections, "", nil, "a.example and port == 443 -> redirect(x.example)\na.example -> redirect(y.example)", "?"},
		{Connections, "", nil, "a.example -> redirect(y.example)\na.example and port == 443 -> redirect(x.example)", "redirect(y.example)"},
		{Connections, "", nil, "var s = false\na.example and port == 443 -> set($s, true)", ""},
		{Interception, "status", num(404), "a.example and status in [400..499, 503] -> drop", "drop"},
		{Interception, "status", num(503), "a.example and status in [400..499, 503] -> drop", "drop"},
		{Interception, "status", num(500), "a.example and status in [400..499, 503] -> drop", ""},
		{Interception, "param", Value{}, `a.example and param("id") -> drop`, ""},
		{Interception, "param", Value{}, `a.example and param("id") == "" -> drop`, ""},
		{Interception, "param", Value{}, `a.example and param("id") != "1" -> drop`, "drop"},
		{Interception, "param", Value{Kind: Text}, `a.example and param("id") -> drop`, "drop"},
		{Connections, "port", num(1), "var g = false\na.example -> set(for: 2h, $g, true)", "set($g, true, for: 2h)"},
		{Connections, "port", num(1), "var g = false\na.example -> set(to: true, var: $g)", "set($g, true)"},
		{Connections, "port", num(1), "var y = false\nfn f(x: condition, y: site) = $x and $y\nf($y, a.example) -> drop", ""},
		{Connections, "port", num(1), "@rules 2\na.example -> drop", "drop"},
	} {
		clear(facts)
		if v, ok := x.is.(Value); ok {
			facts[x.fact] = v
		}
		if got := decide(x.src, x.place); got != x.want {
			t.Errorf("%q with %s %v: %q, not %q", x.src, x.fact, x.is, got, x.want)
		}
	}
	for src, addr := range map[string]string{"::ffff:192.0.2.1 -> drop": "192.0.2.1", "::ffff:192.0.2.0/120 -> drop": "192.0.2.9", "fe80::/10 -> drop": "fe80::1%eth0", "192.0.2.1 -> drop": "::ffff:192.0.2.1"} {
		s := must(t, src, Connections)
		if d := s.Decide(&Case{Addr: netip.MustParseAddr(addr)}); d.One == nil {
			t.Errorf("%s does not fit %s", src, addr)
		}
	}
	s := must(t, "a.example and connected(*) -> drop\nb.example", Connections)
	to := s.Rules[0].Target.Kids[1].Args[0].Value
	if to.Site("other.example") || !to.Site("b.example") {
		t.Error("connected(*) is not the sites that are named")
	}
	s = must(t, "a.example -> replace(/buy/i, 'x')", Interception)
	if v := s.Rules[0].Do[0].Args[0].Value; !v.Fold || v.String() != "/buy/i" || !v.Value().Regexp().MatchString("BUY") {
		t.Errorf("%+v", v)
	}
	must(t, "a.example and request_url matches /x/i and not request_url matches /x/ -> drop", Interception)
	s = must(t, "var s = false\na.example -> set($s, true)\na.example and port == 1 -> drop", Connections)
	clear(facts)
	if _, why := s.Explain(c); why[0].Did || !why[0].Waits {
		t.Errorf("what is not decided was done: %+v", why)
	}
}
