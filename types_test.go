package hiss

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// FUNC("A"|"B") is FUNC("A") or FUNC("B").
func TestOneOrMore(t *testing.T) {
	for in, want := range map[string]string{
		`x.example and network("A"|"B") -> drop`:                                                               `x.example and (network("A") or network("B")) -> drop`,
		`x.example and not network("A"|"B") -> drop`:                                                           `x.example and not (network("A") or network("B")) -> drop`,
		`x.example and connected(a.example|b.example) -> drop`:                                                 `x.example and (connected(a.example) or connected(b.example)) -> drop`,
		`x.example and connected((a|b).example|c.example) -> drop`:                                             `x.example and (connected(a.example) or connected(b.example) or connected(c.example)) -> drop`,
		"const s = (a.example|b.example)\nx.example and connected($s) -> drop":                                 `x.example and (connected(a.example) or connected(b.example)) -> drop`,
		"const s = a.example|b.example\nx.example and connected($s|c.example) -> drop":                         `x.example and (connected(a.example) or connected(b.example) or connected(c.example)) -> drop`,
		`x.example and app("A"|"B", folder: "/x"|"/y") -> drop`:                                                `x.example and (app("A", folder: "/x") or app("A", folder: "/y") or app("B", folder: "/x") or app("B", folder: "/y")) -> drop`,
		`x.example and app("A"|none) -> drop`:                                                                  `x.example and app("A") -> drop`,
		"const h = \"A\"\nx.example and device($h|\"B\") -> drop":                                              `x.example and (device("A") or device("B")) -> drop`,
		"const a = b.example\non lookup($a|c.example) -> drop(for: renewed 1m)":                                "on lookup((b.example|c.example)) -> drop(for: renewed 1m)",
		"fn busy(sites: site[]) = connected($sites)\nx.example and busy(a.example|b.example) -> drop":          `x.example and (connected(a.example) or connected(b.example)) -> drop`,
		"fn busy(sites: site[]) = connected($sites)\nx.example and busy(a.example) -> drop":                    `x.example and connected(a.example) -> drop`,
		"fn of(sites: site[]) = $sites and port == 1\nof(a.example|b.example) -> drop":                         `(a.example and port == 1) or (b.example and port == 1) -> drop`,
		"fn either(a: text, b: text? = none) = app($a|$b)\nx.example and either(\"A\") -> drop":                `x.example and app("A") -> drop`,
		"fn either(a: text, b: text? = none) = app($a|$b)\nx.example and either(\"A\", \"B\") -> drop":         `x.example and (app("A") or app("B")) -> drop`,
		"fn either(a: text, b: text? = none) = app($a|$b)\nx.example and either(\"A\", none) -> drop":          `x.example and app("A") -> drop`,
		"fn some(a: text?[]) = app($a)\nx.example and some(\"A\"|none|\"B\") -> drop":                          `x.example and (app("A") or app("B")) -> drop`,
		"fn all(a: text, b: text?[]? = none) = app($a|$b)\nx.example and all(\"A\", \"B\"|\"C\") -> drop":      `x.example and ((app("A") or app("B")) or (app("A") or app("C"))) -> drop`,
		"fn all(a: text, b: text[]? = none) = app($a|$b)\nx.example and all(\"A\") -> drop":                    `x.example and app("A") -> drop`,
		"fn f(a: text[]) = network(\"x $a\")\nx.example and f(\"A\"|\"B\") -> drop":                            `x.example and (network("x A") or network("x B")) -> drop`,
		"fn f(a: site[]) = not $a\nx.example and f(a.example|b.example) -> drop":                               `x.example and ((not a.example) or not b.example) -> drop`,
		"const s = (a.example|b.example)\nfn f(x: site[] = $s) = not connected($x)\ny.example and f() -> drop": `y.example and ((not connected(a.example)) or not connected(b.example)) -> drop`,
		"fn f(a: text[], b: text[], c: text[], d: text[], e: text[], g: text[], h: text[]) = app($a) or app($h)\nx.example and f(\"A\", \"A\", \"A\", \"A\", \"A\", \"A\", \"B\") -> drop": `x.example and (app("A") or app("B")) -> drop`,
		"@rules 2\nconst a = \"Z\"\nfn f(a: text, b: text = \"$a\") = app($a) and device($b)\nx.example and f(\"Q\") -> drop":                                                              `x.example and (app("Q") and device("Q")) -> drop`,
		"fn stop(how: duration? = none) = -> drop(for: renewed $how)\nx.example -> stop()":                                                                                                 `x.example -> drop`,
		"fn stop(how: duration? = none) = -> drop(for: renewed $how)\nx.example -> stop(1m)":                                                                                               `x.example -> drop(for: renewed 1m)`,
		"x.example -> drop(for: none)": "x.example -> drop",
	} {
		sets := [2]*Set{must(t, in, Connections), must(t, want, Connections)}
		var got [2][]string
		for i, s := range sets {
			for _, r := range s.Rules {
				got[i] = append(got[i], ruleText(r))
			}
		}
		if a, b := strings.Join(got[0], "\n"), strings.Join(got[1], "\n"); a != b {
			t.Errorf("%s\n got %s\nwant %s", in, a, b)
		}
	}
	for in, want := range map[string]string{
		`x.example and app(none) -> drop`:                                                                                         "nothing to ask for",
		`x.example and app(pid: none) -> drop`:                                                                                    "nothing to ask for",
		`x.example and not network(none|none) -> drop`:                                                                            "nothing to ask for",
		"fn f(a: text? = none) = app($a)\nx.example and f() -> drop":                                                              "nothing to ask for",
		"fn f(a: text?[]) = network($a)\nx.example and not f(none) -> drop":                                                       "nothing to ask for",
		"var v = false\non join(none) -> set($v, true)":                                                                           "nothing to ask for",
		`x.example and network("A"||"B") -> drop`:                                                                                 "unexpected",
		`x.example and network("A"|) -> drop`:                                                                                     "unexpected",
		`x.example and network("A", "B") -> drop`:                                                                                 "no more than",
		`x.example and network("A" or "B") -> drop`:                                                                               "goes here",
		`x.example -> redirect(a.example|b.example)`:                                                                              "not several",
		`on time(22:00) -> turn_on("A"|"B")`:                                                                                      "not several",
		`on time(22:00|23:00) -> turn_on("A")`:                                                                                    "one time of day",
		`x.example and extension("A"|"B") == "x" -> route`:                                                                        "not several",
		`x.example and port > (80|443) -> drop`:                                                                                   "",
		"fn f(a: text) = app($a)\nx.example and f(\"A\"|\"B\") -> drop":                                                           "the type is text[]",
		"fn f(a: text) = app($a)\nx.example and f(none) -> drop":                                                                  "as in text?",
		"fn f(a: text[]) = app($a)\nx.example and f(\"A\"|none) -> drop":                                                          "as in text?",
		"fn f(a: text[]) = app($a)\nx.example and f(\"A\"|1) -> drop":                                                             "a text goes here",
		"fn f(a: text?) = app($a)\nx.example":                                                                                     "a: text? = none",
		"fn f(a: text[]?) = app($a)\nx.example":                                                                                   "a: text[]? = none",
		"fn f(a: text[) = app($a)\nx.example":                                                                                     "no type",
		"fn f(a: text[][]) = app($a)\nx.example":                                                                                  "no type",
		"fn f(a: text[?]) = app($a)\nx.example":                                                                                   "",
		"fn f(a: text[]) = -> replace($a, \"x\")\nx.example":                                                                      "takes one value",
		"@rules 2\nx.example and network(\"A\"|\"B\") -> drop":                                                                    "came with version 2.1",
		"@rules 2\nx.example and connected(a.example|b.example) -> drop":                                                          "came with version 2.1",
		"@rules 2\nx.example -> drop(for: none)":                                                                                  "this came with version 2.1",
		"@rules 2\nfn f(a: text[]) = app($a)\nx.example":                                                                          "came with version 2.1",
		"@rules 2\nfn f(a: text? = none) = app($a)\nx.example":                                                                    "came with version 2.1",
		"on lookup(a.example) -> drop(for: none)":                                                                                 "say how long",
		"fn stop(h: duration? = none) = -> drop(for: renewed $h)\non lookup(a.example) -> stop()":                                 "say how long",
		"var v = false\nx.example -> route, set($v, app(none))":                                                                   "nothing to ask for",
		"var v = false\nx.example -> route, set($v, not app(none))":                                                               "nothing to ask for",
		"@rules 2\nx.example and app(\"A\"|none) -> drop":                                                                         "came with version 2.1",
		"@rules 2\nx.example -> drop(for: 1m|none)":                                                                               "came with version 2.1",
		"@rules 2\nconst a = b.example\non lookup($a|c.example) -> drop(for: renewed 1m)":                                         "came with version 2.1",
		"const n = none\nfn f(a: text? = $n) = network(\"x $a\")\nx.example and f() -> drop":                                      "none here",
		"const a = z.example\nfn f(a: site[], b: site = $a) = $a and not connected($b)\nx.example":                                "already something called a",
		"@rules 2.3\nx.example":                                                                                                   "newer version of Snake",
		"@rules 1\nx.example":                                                                                                     "version 1",
		"fn f(a: condition[]) = $a\nx.example":                                                                                    "write condition",
		"fn f(a: text, b: text? = none) = network(\"$a $b\")\nx.example and f(\"A\") -> drop":                                     "none here",
		"fn f(a: site? = none) = $a and port == 1\nf() -> drop":                                                                   "this is none",
		"fn f(a: number? = none) = port == $a\nx.example and f() -> drop":                                                         "a value goes here",
		"x.example and network(\"" + strings.Repeat("a\"|\"", 100) + "\") -> drop":                                                "more than 100",
		"x.example and app(\"a\"" + strings.Repeat("|\"a\"", 20) + ", folder: \"a\"" + strings.Repeat("|\"a\"", 20) + ") -> drop": "more than 100",
	} {
		_, errs := Compile(in, Connections)
		if len(errs) == 0 || !strings.Contains(errs[0].Error(), want) {
			t.Errorf("%q: %v", in, errs)
		}
	}
	s := must(t, "var v = false\non join(\"A\"|\"B\") -> set($v, true)", Connections)
	if r := s.Rules[0]; r.Trigger != "join" || r.Target.String() != `network("A") or network("B")` {
		t.Error(ruleText(r))
	}
	// As before: a word like others, where any value can go.
	must(t, "var m = none\nx.example and $m == none -> set($m, none)", Connections)
}

// What names stand for can be far more than the text: it is refused before it is
// walked through.
func TestDeep(t *testing.T) {
	ones := "1" + strings.Repeat("|1", 99)
	calls, consts, now := "", "const s0 = a.example or b.example\n", "const s0 = a.example|b.example\n"
	for i := 1; i < 5; i++ {
		calls += fmt.Sprintf("fn c%d(a: number[]) = c%d(%s)\n", i, i-1, ones)
		consts += fmt.Sprintf("const s%d = $s%d%s\n", i, i-1, strings.Repeat(fmt.Sprintf(" or $s%d", i-1), 99))
		now += fmt.Sprintf("const s%d = $s%d%s\n", i, i-1, strings.Repeat(fmt.Sprintf("|$s%d", i-1), 99))
	}
	for _, src := range []string{
		"fn c0(a: number[]) = a.example or port == 1\n" + calls + "c4(" + ones + ") -> drop",
		"fn c0(a: number[]) = a.example or port == 1\n" + calls + "if c4(" + ones + ") {\na.example\n}",
		"fn c0(a: number[]) = a.example|b.example\n" + calls + "on connect(c4(" + ones + ")) -> drop",
		"fn c0(a: number[]) = port == 1 or port == 2\n" + calls + "c4(" + ones + ")",
		now + "x.example and connected($s4) -> drop",
		now + "$s4 -> drop",
		"@rules 2.1\n" + consts + "x.example and connected($s4) -> drop",
		"@rules 2\nfn f(c: condition) = $c\n" + consts + "f($s4) -> drop",
		"@rules 2\n" + consts + "$s4 -> drop",
	} {
		at := time.Now()
		_, errs := Compile(src, Connections)
		if len(errs) == 0 || !strings.Contains(errs[0].Error(), "too") && !strings.Contains(errs[0].Error(), "more than") || time.Since(at) > 5*time.Second {
			t.Errorf("%d letters take %v: %v", len(src), time.Since(at), errs)
		}
	}
}

func TestTypes(t *testing.T) {
	for s, want := range map[string]Type{"text": {Name: "text"}, "text?": {Name: "text", Left: true}, "site[]": {Name: "site", Many: true}, "site<>": {Name: "site", Order: true},
		"site?[]": {Name: "site", None: true, Many: true}, "site[]?": {Name: "site", Many: true, Left: true}, "site?[]?": {Name: "site", None: true, Many: true, Left: true}} {
		got, err := ParseType(s)
		if err != nil || got != want || got.String() != s {
			t.Errorf("%s: %+v, %v", s, got, err)
		}
	}
	for _, s := range []string{"", "str", "text??", "text[", "text[?]", "text[][]", "[]", "text|text", "text[]??", "text|...", "<>", "text<>", "site<>?", "site?<>", "site[]<>", "site<"} {
		if got, err := ParseType(s); err == nil {
			t.Errorf("%q is %+v", s, got)
		}
	}
	src := `x.example and network("A"|"B") -> drop`
	if i := At(src, strings.Index(src, "network"), Connections); i == nil || i.Text != "network(name: text?[]): boolean" {
		t.Errorf("%+v", i)
	}
	src = "fn either(a: text, b: text?[]? = none) = app($a|$b)"
	if f := Format("fn either(a: text, b: text?[ ] ? = none) = app($a | $b)"); f != src+"\n" {
		t.Errorf("%q", f)
	}
	kinds := ""
	for _, s := range Spans(src, Connections) {
		if s.Kind == SpanType || s.Kind == SpanValue {
			kinds += src[s.Start:s.End] + " "
		}
	}
	if kinds != "text text? [ ] ? none " {
		t.Error(kinds)
	}
}

func ruleText(r *Rule) string {
	var do []string
	for _, d := range r.Do {
		do = append(do, d.String())
	}
	return r.Trigger + ": " + r.Target.String() + " -> " + strings.Join(do, ", ")
}
