package hiss

import (
	"strings"
	"testing"
)

func lines(s *Set) string {
	var out []string
	for _, r := range s.Rules {
		out = append(out, ruleText(r))
	}
	return strings.Join(out, "\n")
}

// A text in version 2.1 has the rules of both places.
func TestBlocks(t *testing.T) {
	for _, c := range []struct{ src, policy, mitm string }{
		{"@rules 2.1\na.example -> drop\n@place mitm {\nb.example -> record\n}\nc.example -> route", "connect: a.example -> drop\nconnect: c.example -> route", "request: b.example -> record"},
		{"@rules 2.1\n@place mitm {\na.example/x -> drop\n}\n@place policy {\nb.example\n}\n@place mitm {\nc.example/x -> drop }", "connect: b.example -> route", "request: a.example/x -> drop\nrequest: c.example/x -> drop"},
		{"@rules 2.1\n@place mitm\na.example/x -> drop", "", "request: a.example/x -> drop"},
		{"@rules 2.1\n@place policy\na.example", "connect: a.example -> route", ""},
		{"@rules 2.1\n$shops\n@place mitm {\nconst shops = (a.example|b.example)\nlocal const ads = \"/ads/\"\n$shops and request_url contains $ads -> drop\n}", "connect: a.example or b.example -> route", `request: (a.example or b.example) and request_url contains "/ads/" -> drop`},
		{"@rules 2.1\nfn posts(s: site) = $s and method == POST\nglobal fn web() = port == 443\na.example and web() -> drop\n@place mitm {\nposts(a.example) -> drop\n}", "connect: a.example and port == 443 -> drop", "request: a.example and method == POST -> drop"},
		{"@rules 2.1\n@place mitm {\nlocal const x = a.example\nlocal fn f(y: site) = $y and connected(${x})\nlocal fn g() = -> drop\nf(b.example) -> g()\n}\n@place policy {\nlocal const x = c.example\non connect($x) and app(\"$x\") -> drop\nwww.$x\n}", "connect: c.example and app(\"c.example\") -> drop\nconnect: www.c.example -> route", "request: b.example and connected(a.example) -> drop"},
		{"@rules 2.1\nvar seen = false\n$seen and a.example -> drop\n@place mitm {\nlocal var n = \"1\"\na.example -> set($seen, true), set($n, \"2\"), replace(\"a\", \"$n\")\nb.example and $n == \"2\" -> drop\n}", "connect: $seen and a.example -> drop", "request: a.example -> set($seen, true), set($n, \"2\"), replace(\"a\", \"${n}\")\nrequest: b.example and $n == \"2\" -> drop"},
		{"@rules 2.1\n@place mitm {\n!a.example\n}\nb.example", "connect: b.example -> route", "request: a.example -> "},
	} {
		p, m, errs := CompileBoth(c.src)
		if len(errs) > 0 || lines(p) != c.policy || lines(m) != c.mitm || p.Lost || m.Lost {
			t.Errorf("%s\n%v %v %v\n%s\n--\n%s", c.src, errs, p.Lost, m.Lost, lines(p), lines(m))
		}
		if f := Format(c.src); Format(f) != f {
			t.Errorf("%q", f)
		} else if p2, m2, errs := CompileBoth(f); len(errs) > 0 || lines(p2) != c.policy || lines(m2) != c.mitm {
			t.Errorf("%s: %v", f, errs)
		}
	}
	for src, want := range map[string]string{
		"@rules 2\n@place mitm {\na.example/x -> drop\n}":                                            "came with version 2.1",
		"@rules 2\nlocal const a = b.example\nb.example":                                             "came with version 2.1",
		"@rules 2.1\n@place foo {\na.example\n}\nb.example":                                          "write @place policy { ... }",
		"@rules 2.1\n@place mitm {\na.example/x -> drop":                                             "a } is missing",
		"@rules 2.1\n@place mitm {\n@place policy {\na.example\n}\n}":                                "stands by itself",
		"@rules 2.1\nif port == 1 {\n@place policy {\na.example\n}\n}":                               "stands by itself",
		"@rules 2.1\n@place mitm\n@place policy {\na.example\n}":                                     "the line @place above",
		"@rules 2.1\na.example\n@place mitm":                                                         "stands once",
		"@rules 2.1\nlocal const a = b.example\n$a":                                                  "local goes with a name in a place block",
		"@rules 2.1\nconst a = b.example\n@place mitm {\nlocal const a = c.example\n$a\n}":           "already something called a",
		"@rules 2.1\n@place mitm {\nlocal const a = c.example\nlocal var a = 1\n$a\n}":               "already something called a",
		"@rules 2.1\n@place mitm {\nlocal const a = c.example\nlocal fn f(a: site) = $a\n$a\n}":      "already something called a",
		"@rules 2.1\n@place mitm {\nlocal const a = c.example\n$a\n}\n$a":                            "there is no $a",
		"@rules 2.1\n@place mitm {\nconst a = c.example\n}\n@place policy {\nconst a = b.example\n}": "already something called a",
		"@rules 2.1\nconst method = a.example\nb.example":                                            "means something already",
		"@rules 2.1\nif port == 1 {\nlocal const a = b.example\n}":                                   "stands outside of { }",
		"@rules 2.1\nfn f() = metod == GET and prt == 1\na.example":                                  "metod",
		"@rules 2.1\nmethod == GET -> drop":                                                          "method",
		"@rules 2.1\n@place mitm {\na.example -> turn_on(\"X\")\n}":                                  "turn_on",
	} {
		_, _, errs := CompileBoth(src)
		if len(errs) != 1 || !strings.Contains(errs[0].Error(), want) || strings.Contains(errs[0].Error(), "\x00") {
			t.Errorf("%q: %v", src, errs)
		}
	}
	if p, m, _ := CompileBoth("@rules 2.1\n@place mitm {\n!'x\n}\na.example"); !p.Lost || !m.Lost {
		t.Error("a ! that cannot be read is not told of")
	}
}

// An editor knows in which block it is.
func TestEditBlocks(t *testing.T) {
	src := "@rules 2.1\na.example -> drop\n@place mitm {\nlocal const x = a.example\n$x and method == GET -> fake(\"\")\nb.example -> drop\n}\nc.example -> "
	has := func(at int, want string) bool {
		for _, i := range Complete(src, at, Interception, Known{}).Items {
			if i.Text == want {
				return true
			}
		}
		return false
	}
	first, in, last := strings.Index(src, "drop\n@"), strings.Index(src, "drop\n}"), len(src)
	for _, at := range []int{first, last} {
		if !has(at, "redirect") || has(at, "record") {
			t.Errorf("at %d", at)
		}
	}
	if has(in, "redirect") || !has(in, "record") {
		t.Error("in the block")
	}
	at := strings.Index(src, "local")
	if !has(at, "local") || has(at, placeWord) || !has(strings.Index(src, "const"), "var") || !has(strings.Index(src, "a.example"), placeWord) {
		t.Error("the words that begin a line")
	}
	if i := At(src, strings.Index(src, "method"), Connections); i == nil || i.Doc == "" {
		t.Error(i)
	}
	if i := At(src, strings.Index(src, "$x and"), Connections); i == nil || i.Defined == nil {
		t.Error(i)
	}
	kinds := map[string]string{}
	for _, s := range Spans(src, Connections) {
		kinds[src[s.Start:s.End]] = s.Kind
	}
	for w, want := range map[string]string{"local": SpanKeyword, placeWord: SpanKeyword, "mitm": SpanValue, "method": SpanFact, "fake": SpanAction, "const": SpanKeyword, "x": SpanName} {
		if kinds[w] != want {
			t.Errorf("%s is a %s", w, kinds[w])
		}
	}
}
