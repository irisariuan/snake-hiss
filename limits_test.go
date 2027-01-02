package hiss

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"regexp"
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
		"texts":              "const a = '" + many("x", 1<<20) + "'\n" + lines(`h%d.example -> fake("$a!")`, 1500),
		"regexes":            lines(`/x%d(?:[a-z]{30}){30}/ -> drop`, 20000),
		"conditions":         "if " + many("not ~aa and ", 3000) + "port == 1 {\n" + lines("h%d.example -> drop", 3000) + "}",
		"else chain":         "if port == 0 {\n" + lines("} else if port == %d {", 90) + "}",
		"one line":           "a.example" + many(" and not b.example", 20000) + " -> drop",
		"sites":              "~a" + strings.ReplaceAll(strings.TrimSpace(lines("~and~not~~x%d", 10000)), "\n", "") + " -> drop",
		"dollars":            `a.example -> fake("` + many("$5", 200000) + `")`,
		"empty lines":        "a.example" + many("\n", 400000) + "-> drop",
		"comments":           many("# x\n", 200000),
		"words":              "a.example -> drop(" + many("a, ", 100000) + ")",
		"long word":          many("a.", 200000) + "example -> drop",
		"wrong lines":        lines("||ads%d.example^", 100000),
		"wrong texts":        lines("a%d.example -> 'x", 100000),
		"long path":          "a.example/" + many("a*", 2<<20) + " -> drop",
		"stars":              lines("h%d.example/"+many("a*", 1000)+"b -> drop", 500),
		"const site":         "const a = " + many("a", 1<<20) + "\n" + lines("~${a}b%d -> drop", 1500),
		"const path":         "const a = '" + many("ab*", 30000) + "'\n" + lines("h%d.example/$a -> drop", 60),
		"const sites":        "const w = (a.example" + many(" or b.example", 1000) + ")\n" + lines("$w and port == %d -> drop", 3000),
		"const list":         "const w = [1" + many(",1", 50000) + "]\n" + lines("h%d.example and port in $w -> drop", 150),
		"wrong in ( )":       "a.example and (\n" + many("'x\n", 120000),
		"text of a function": "fn f(x: text) = -> fake(\"" + many("x", 1<<20-10) + "$x\")\n" + lines("h%d.example -> f('a')", 1200),
		"list of a function": "fn f(x: site) = $x and port in (1" + many("|1", 900) + ")\n" + lines("f(h%d.example) -> drop", 300),
		"list with a name":   "fn f(x: number) = port in ($x" + many("|1", 900) + ")\n" + lines("f(%d) -> drop", 300),
		"chain of groups":    "(x0" + strings.ReplaceAll(lines("|x%d", 99), "\n", "") + ")" + many(".(a)", 200000) + " -> drop",
		"groups of globs":    lines("*.(a|b|c|d|e|f|g|h|i|j).(a|b|c|d|e|f|g|h|i|j).h%d.example -> drop", 200),
		"nothing closed":     many("a.example -> fake('{\n", 50000),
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
				"Format":   func() { Format(src) },
				"Spans":    func() { Spans(src, Interception) },
				"Complete": func() { Complete(src, len(src), Interception, Known{}) },
				"At":       func() { At(src, len(src)/2, Interception) },
			} {
				// The best of three, as in TestPathsTogether.
				d := time.Hour
				for i := 0; i < 3 && d > 3*time.Second; i++ {
					begun := time.Now()
					f()
					d = min(d, time.Since(begun))
				}
				if d > 3*time.Second {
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
		{Interception, "a.example and request_url in (/x.*/|'a') -> drop"},
		{Interception, `a.example and status matches "4*" -> drop`},
		{Interception, "a.example and method >= POST -> drop"},
		{Interception, "a.example and method == post -> drop"},
		{Interception, "a.example and method in (GET|post) -> drop"},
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
		{Connections, "var v = [1, 2]\na.example"},
		{Connections, "var v = 400..499\na.example"},
		{Connections, "var v = /x/\na.example"},
		{Connections, "a.example and port == 99999 -> drop"},
		{Connections, "a.example and port in 1..70000 -> drop"},
		{Connections, "a.example and port in (80|70000) -> drop"},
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
		{Connections, "", nil, "@rules 2\na.example and port == 443 -> redirect(x.example)\na.example -> redirect(y.example)", "?"},
		{Connections, "", nil, "@rules 2\na.example -> redirect(y.example)\na.example and port == 443 -> redirect(x.example)", "redirect(y.example)"},
		{Connections, "", nil, "var s = false\na.example and port == 443 -> set($s, true)", ""},
		{Interception, "status", num(404), "a.example and status in (400..499|503) -> drop", "drop"},
		{Interception, "status", num(503), "a.example and status in (400..499|503) -> drop", "drop"},
		{Interception, "status", num(500), "a.example and status in (400..499|503) -> drop", ""},
		{Interception, "param", Value{}, `a.example and param("id") -> drop`, ""},
		{Interception, "param", Value{}, `a.example and param("id") == "" -> drop`, ""},
		{Interception, "param", Value{}, `a.example and param("id") != "1" -> drop`, "drop"},
		{Interception, "param", Value{Kind: Text}, `a.example and param("id") -> drop`, "drop"},
		{Connections, "port", num(1), "var g = false\na.example -> set(for: renewed 2h, $g, true)", "set($g, true, for: renewed 2h)"},
		{Connections, "port", num(1), "var g = false\na.example -> set(to: true, var: $g)", "set($g, true)"},
		{Connections, "port", num(1), "@rules 2\nvar y = false\nfn f(x: condition, y: site) = $x and $y\nf($y, a.example) -> drop", ""},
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

// What does not fit costs its own line, not those after it.
func TestTooLargeStaysAlone(t *testing.T) {
	src := "/(?:[a-z]{100}){3}(?:[a-z]{1000}){900}/ -> drop\n!/^bank/\n/^ads/ -> drop"
	if s, errs := Compile(src, Connections); len(s.Rules) != 2 || len(errs) != 1 {
		t.Errorf("%d rules, %v", len(s.Rules), errs)
	}
	var b strings.Builder
	for i := range 22000 {
		fmt.Fprintf(&b, "h%d.example/api/v1/item -> drop\n", i)
	}
	b.Reset()
	for i := range 90000 {
		fmt.Fprintf(&b, "web(h%d.example) -> drop\n", i)
	}
	s, errs := Compile("fn web(s: site) = $s and port in (80|443)\n"+b.String()+"!bank.example", Connections)
	if n := len(s.Rules); n < 50000 || !s.Rules[n-1].Out || len(errs) == 0 {
		t.Errorf("%d rules, the last is %v", n, s.Rules[n-1].Target)
	}
	b.Reset()
	for i := range 22000 {
		fmt.Fprintf(&b, "h%d.example/api/v1/item -> drop\n", i)
	}
	must(t, b.String()+"!/^bank/\n** and request_url matches \"*x*\" -> drop", Interception)
}

func TestSettled(t *testing.T) {
	var port *Value
	c := &Case{Names: []string{"a.example"}, Ask: func(string, map[string]*Node) (Value, bool) {
		if port == nil {
			return Value{}, false
		}
		return *port, true
	}}
	s := must(t, "@rules 2\nvar n = false\na.example -> set($n, not $n)\na.example and port == 443 -> set($n, true)", Connections)
	d := s.Decide(c)
	if !d.Sure() || d.Settled() {
		t.Errorf("sure %v, settled %v", d.Sure(), d.Settled())
	}
	before := s.Steps(&d)
	port = &Value{Kind: Number, Num: 443}
	d = s.Decide(c)
	if after := s.Steps(&d, before...); !d.Settled() || len(before) != 1 || len(after) != 1 {
		t.Errorf("settled %v, first %v, then %v", d.Settled(), before, after)
	}
}

// inPath says the same as the regular expression that it stands for.
func TestInPath(t *testing.T) {
	slow := func(p string) *regexp.Regexp {
		var b strings.Builder
		b.WriteString("(?s)^")
		for i := 0; i < len(p); i++ {
			switch {
			case p[i] == '*' && (i+1 == len(p) || i+2 == len(p) && p[i+1] == '*'):
				b.WriteString(".*")
				i = len(p)
			case p[i] == '*' && p[i+1] == '*':
				b.WriteString(".*")
				i++
			case p[i] == '*':
				b.WriteString("[^/]*")
			default:
				b.WriteString(regexp.QuoteMeta(p[i : i+1]))
			}
		}
		b.WriteString("(?:/.*)?$")
		return regexp.MustCompile(b.String())
	}
	fits := func(p, s string) bool {
		if twoStars(p) {
			return inPathOf2(p, s)
		}
		return inPath(p, s)
	}
	r := rand.New(rand.NewPCG(1, 2))
	word := func(letters string, n int) string {
		b := []byte("/")
		for range r.IntN(n) {
			b = append(b, letters[r.IntN(len(letters))])
		}
		return string(b)
	}
	for range 100000 {
		p := strings.TrimRight(word("ab/**", 9), "/")
		if p == "" {
			continue
		}
		re := slow(p)
		for range 5 {
			if s := word("aab/", 10); fits(p, s) != re.MatchString(s) {
				t.Fatalf("%s in %s: %v", s, p, fits(p, s))
			}
		}
	}
}

func TestLongPath(t *testing.T) {
	begun := time.Now()
	inPathOf2("/**a*"+strings.Repeat("a", 4000)+"b", "/"+strings.Repeat("a", 8000))
	inPath("/**"+strings.Repeat("a", 4000)+"b", "/"+strings.Repeat("a", 8000))
	if d := time.Since(begun); d > time.Second {
		t.Error(d)
	}
}

func TestLineIsDoneOnce(t *testing.T) {
	port := Value{Kind: Number, Num: 443}
	known := false
	c := &Case{Names: []string{"a.example"}, Ask: func(string, map[string]*Node) (Value, bool) { return port, known }}
	s := must(t, "var n = false\n(a.example and port == 443), a.example -> set($n, not $n)", Connections)
	d := s.Decide(c)
	before := s.Steps(&d)
	known = true
	d = s.Decide(c)
	if after := s.Steps(&d, before...); len(before) != 1 || len(after) != 0 {
		t.Errorf("first %v, then %v", before, after)
	}
}

func TestPathsTogether(t *testing.T) {
	src := "const a = '*" + strings.Repeat("a", 4000) + "b'\n" + strings.Repeat("**/$a -> drop\n", 400) + "c.example/x/* -> drop\nc.example/y"
	s, errs := Compile(src, Interception)
	if n := len(s.Rules); n != 18 || len(errs) == 0 {
		t.Errorf("%d rules, %d mistakes", n, len(errs))
	}
	// The best of three: other tests that run at the same time can take the
	// processor away from one.
	best := time.Hour
	for i := 0; i < 3 && best > 2*time.Second; i++ {
		begun := time.Now()
		s.Decide(&Case{Names: []string{"a.example"}, Path: "/" + strings.Repeat("a", 8000)})
		best = min(best, time.Since(begun))
	}
	if best > 2*time.Second {
		t.Error(best)
	}
	s, _ = Compile("const a = '"+strings.Repeat("a", 4000)+"'\n"+strings.Repeat("h.example/$a -> drop\n", 100000), Interception)
	if n := len(s.Rules); n > 2200 {
		t.Errorf("%d rules", n)
	}
}

// What rules share is compared once, however many have it.
func TestSharedIsAskedOnce(t *testing.T) {
	many := func(s string, n int) string { return strings.Repeat(s, n) }
	lines := func(f string) string {
		var b strings.Builder
		for i := range 400 {
			fmt.Fprintf(&b, f+"\n", i)
		}
		return b.String()
	}
	p := "**/*" + many("a", 4000) + "b"
	re := "** and request_url matches /" + many("(?:a?){1000}", 4) + "b/"
	long := "/" + many("a", 8000)
	c := &Case{Names: []string{"aa.example"}, Path: long, Ask: func(f string, _ map[string]*Node) (Value, bool) {
		if f == "port" {
			return Value{Kind: Number, Num: 1}, true
		}
		if f == "anywhere" {
			return Value{Kind: Text, Text: many("a", 1<<20)}, true
		}
		return Value{Kind: Text, Text: "https://a.example" + long}, true
	}}
	for name, src := range map[string]string{
		"const":    "const a = " + p + "\n" + lines("$a and port != %d -> drop"),
		"function": "fn f(x: number) = " + p + " and port == $x\n" + lines("f(%d) -> drop"),
		"if":       "if " + p + " {\n" + lines("~a and port != %d -> drop") + "}",
		"regex":    "const a = " + re + "\n" + lines("$a and port != %d -> drop"),
		"star":     "/" + many("(?:a?){1000}", 4) + "b/ -> record\n" + lines("* and port != %d -> drop"),
		"contains": "if anywhere contains 'zzz' {\n" + lines("~a and port != %d -> drop") + "}",
		"site":     "const a = /" + many("(?:a?){1000}", 4) + "b/\n" + lines("$a and port != %d -> drop"),
	} {
		s := must(t, src, Interception)
		begun := time.Now()
		s.Decide(c)
		if d := time.Since(begun); d > 2*time.Second {
			t.Errorf("%s: %v", name, d)
		} else {
			t.Logf("%s: %v", name, d)
		}
		s.Explain(c)
		if d := time.Since(begun); d > 6*time.Second {
			t.Errorf("%s with Explain: %v", name, d)
		}
	}
	var b strings.Builder
	for i := range 20000 {
		fmt.Fprintf(&b, "h%d.example/api/v1/* -> drop\n", i)
	}
	must(t, b.String(), Interception)
}

func TestGlobsAreSmall(t *testing.T) {
	src := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "*.(a|b|c|d|e|f|g|h|i|j).(a|b|c|d|e|f|g|h|i|j).h%d.example -> drop\n", i)
		}
		return b.String()
	}
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	s, errs := Compile(src(2700), Interception)
	runtime.GC()
	runtime.ReadMemStats(&b)
	if mb := (int64(b.HeapAlloc) - int64(a.HeapAlloc)) >> 20; mb > 250 {
		t.Errorf("%d MB held", mb)
	} else {
		t.Logf("%d MB held", mb)
	}
	begun := time.Now()
	s.Decide(&Case{Names: []string{"a.a.a.h7.example"}})
	if d := time.Since(begun); d > 500*time.Millisecond {
		t.Error(d)
	} else {
		t.Log(d)
	}
	if n := len(s.Rules); n != 2621 || len(errs) != 79 {
		t.Errorf("%d rules, %d mistakes", n, len(errs))
	}
}

func TestGlobsAreQuick(t *testing.T) {
	many := func(s string, n int) string { return strings.Repeat(s, n) }
	hundred := "(x0"
	for i := range 99 {
		hundred += fmt.Sprintf("|x%d", i+1)
	}
	hundred += ")"
	for _, x := range []string{"**a" + many("**a", 149) + "**" + hundred + ".*h%d*", many("**a", 7) + "**" + hundred + ".**h%d**",
		many("*a", 9) + "*" + hundred + ".*h%d*", "**" + many("a", 200) + "**" + hundred + "h%d*"} {
		var b strings.Builder
		for i := range 1300 {
			fmt.Fprintf(&b, x+" -> drop\n", i)
		}
		begun := time.Now()
		s, _ := Compile(b.String(), Interception)
		made := time.Since(begun)
		begun = time.Now()
		s.Decide(&Case{Names: []string{many("a", 253)}})
		asked := time.Since(begun)
		t.Logf("%.20s: %d rules, %v, then %v", x, len(s.Rules), made, asked)
		if made > 5*time.Second || asked > time.Second {
			t.Error("too slow")
		}
	}
}
