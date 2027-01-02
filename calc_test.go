package hiss

import (
	"slices"
	"strings"
	"testing"
)

// worked is what set($t, FORM) gives for facts that are texts, numbers, lists or none.
func workedOut(t *testing.T, form string, facts map[string]Value) (Value, bool) {
	t.Helper()
	kind := "0"
	s, errs := Compile("var t = \"\"\na.example -> set($t, "+form+")", Interception)
	if len(errs) > 0 && strings.Contains(errs[0].Error(), "stays one") {
		s, errs = Compile("var t = "+kind+"\na.example -> set($t, "+form+")", Interception)
	}
	if len(errs) > 0 {
		t.Fatalf("%s: %v", form, errs)
	}
	return s.Eval(s.Rules[0].Do[0].Arg("to"), &Case{Ask: func(f string, in map[string]*Node) (Value, bool) {
		if in["name"] != nil {
			f = in["name"].Value().Text
		}
		v, ok := facts[f]
		return v, ok
	}})
}

func TestFunctions(t *testing.T) {
	text := func(s string) Value { return Value{Kind: Text, Text: s} }
	facts := map[string]Value{"u": text("/a/Bé/c"), "n": text(" 12.5 "), "e": text(""), "big": text(strings.Repeat("9", 40)), "x": {}, "status": {Kind: Number, Num: 404},
		"many": {Kind: Text, List: []Value{text("a"), text("bb"), text("7")}}, "wide": text(strings.Repeat("é", maxWorked))}
	h := func(s string) string { return strings.ReplaceAll(s, "@", "request_header(\"") }
	for form, want := range map[string]string{
		`length(@u"))`: "7", `length(@e"))`: "0", `length("é")`: "1",
		`lowercase(@u"))`: "/a/bé/c", `uppercase(@u"))`: "/A/BÉ/C", `trimmed(@n"))`: "12.5",
		`replaced(@u"), "/", "-")`: "-a-Bé-c", `replaced(@u"), "/", "")`: "aBéc", `replaced("aaa", "aa", "b")`: "ba",
		`slice(@u"), from: 2)`: "a/Bé/c", `slice(@u"), from: 2, to: 2)`: "a", `slice(@u"), from: -1)`: "c", `slice(@u"), from: 4, to: -3)`: "Bé", `slice(@u"), from: -99, to: 99)`: "/a/Bé/c", `slice(@u"), from: 9)`: "", `slice(@u"), from: 3, to: 2)`: "",
		`item(@u"), by: "/", at: 2)`: "a", `item(@u"), by: "/", at: 1)`: "", `item(@u"), by: "/", at: -1)`: "c", `item(@u"), by: "/", at: -4)`: "", `item(@u"), by: "/", at: 5)`: "none", `item(@u"), by: "/", at: -5)`: "none",
		`count(@u"), "/")`: "3", `count("aaa", "aa")`: "1",
		`joined(@u"), status)`: "/a/Bé/c404", `joined("a", "b", between: "-")`: "a-b",
		`number(@n"))`: "12.5", `number(@u"))`: "none", `number(@big"))`: "9007199254740991", `number("-3")`: "-3",
		`status + 1`: "405", `status - 405`: "-1", `status * 2`: "808", `(status + 1) * 2`: "810", `status - 1 - 1`: "402", `0.1 + 0.2`: "0.3", `status * 9007199254740991`: "9007199254740991", `0 - status * 9007199254740991`: "bad",
		`divided(status, by: 8)`: "50.5", `divided(1, by: 3)`: "0.333333", `remainder(status, by: 10)`: "4", `remainder(0 - 1, by: 10)`: "9", `remainder(5.5, by: 2)`: "1.5",
		`divided(1, by: status - 404)`: "none", `remainder(1, by: status - 405)`: "none",
		`rounded(2.5)`: "3", `rounded(-2.5)`: "-3", `rounded(2.1, to: up)`: "3", `rounded(2.9, to: down)`: "2", `rounded(divided(status, by: 8), to: nearest)`: "51",
		`absolute(status - 500)`: "96", `lowest(status, 500)`: "404", `highest(status, 500)`: "500",
		`with_default(@x"), "-")`: "-", `with_default(@u"), "-")`: "/a/Bé/c", `length(@x"))`: "none", `with_default(length(@x")), 0)`: "0", `with_default(number(@u")), 7)`: "7",
		`length(@many"))`: "[1 2 1]", `number(@many"))`: "[7]", `joined(@many"), "!")`: "[a! bb! 7!]", `length(@wide"))`: "65536",
		`length(@unknown"))`: "?", `with_default(@unknown"), "-")`: "?",
	} {
		if want == "bad" {
			continue
		}
		v, ok := workedOut(t, h(form), facts)
		got := v.String()
		switch {
		case !ok:
			got = "?"
		case v.List != nil:
			var all []string
			for _, x := range v.List {
				all = append(all, x.String())
			}
			got = "[" + strings.Join(all, " ") + "]"
		case v.Kind == "":
			got = "none"
		}
		if got != want {
			t.Errorf("%s: %s, not %s", h(form), got, want)
		}
	}
}

func TestCalcMistakes(t *testing.T) {
	for in, want := range map[string]string{
		"@rules 2.1\na.example and status + 1 > 3 -> drop":                       "came with version 2.2",
		"@rules 2\na.example and length(request_url) > 3 -> drop":                "came with version 2.2",
		"var n = 0\na.example -> set($n, $n+1)":                                  "space on both sides",
		"const n = 10*60\na.example":                                             "space on both sides",
		"a.example and ($n + 1)*2 > 3":                                           "space on both sides",
		"var n = 0\na.example -> set($n, $n -1)":                                 "space on both sides",
		"a.example and status + 1 * 2 > 3 -> drop":                               "needs parentheses",
		"a.example and status + 1 -> drop":                                       "neither yes nor no",
		"a.example and length(request_url) -> drop":                              "neither yes nor no",
		"a.example and 1 + 1 == 2 -> drop":                                       "only a fact or a variable",
		"var n = 0\na.example and status == $n + 1 -> drop":                      "on the left",
		"a.example and request_url + \"a\" == \"b\" -> drop":                     "first: a number goes here",
		"a.example and length(status) == 1 -> drop":                              "text: a text goes here",
		"a.example and length(response_body) > 1 -> drop":                        "cannot be calculated with",
		"a.example and length(weekday) > 1 -> drop":                              "cannot be calculated with",
		"a.example and divided(status, by: 0) > 1 -> drop":                       "above 0",
		"a.example and item(request_url, by: \"/\", at: 0) == \"\" -> drop":      "a whole number",
		"a.example and count(request_url, \"\") > 1 -> drop":                     "text to look for",
		"a.example and number(\"x\") == 1 -> drop":                               "nothing comes out",
		"a.example and length() > 1 -> drop":                                     "lacks its text",
		"a.example and length(request_url, 1) > 1 -> drop":                       "takes no more",
		"a.example and rounded(status, to: left) > 1 -> drop":                    "none of nearest, up, down",
		"a.example and with_default(request_url, 1) == \"\" -> drop":             "this is a number",
		"fn length(a: text) = a.example\na.example":                              "means something already",
		"var n = 0\na.example -> set($n, 1KB + 1)":                               "a number goes here",
		"a.example and length(request_url) + 1 == \"a\" -> drop":                 "length(request_url) + 1 is a number",
		"const a = $a + 1\na.example and $a > 1 -> drop":                         "leads back to itself",
		"const a = status + 1\na.example -> fake(\"$a\")":                        "worked out when the rule is used",
		"a.example -> fake(\"a\", status: status + 1)":                           "worked out when the rule is used",
		"fn f(a: number) = status + $a > 3\na.example and f(status * 2) -> drop": "a number goes here",
		"var n = status + 1\na.example":                                          "has to be known when saving",
		"a.example and status * 99999999999999999999 > 1 -> drop":                "numbers go up to",
	} {
		_, errs := Compile(in, Interception)
		if len(errs) == 0 || !strings.Contains(errs[0].Error(), want) {
			t.Errorf("%q: %v, not %s", in, errs, want)
		}
	}
	for _, in := range []string{
		"const limit = 10 * 60\nvar n = 2 * 3\na.example and status > $limit -> fake(\"$limit\", status: 400 + 4)",
		"fn twice(n: number) = $n * 2\na.example and status == twice(200) -> drop",
		"fn long(t: text, n: number) = length(request_header($t)) > divided($n, by: 2)\na.example and long(\"a\", 7) -> drop",
		"fn part(n: number) = item(request_url, by: \"/\", at: $n)\na.example and part(3) == \"news\" and lowercase(part(4)) != \"x\" -> drop",
		"const len = length(request_url)\na.example and $len > 5 and $len * 2 < 99 -> drop",
		"fn n(t: text) = status == number($t) + 1\na.example and n(\"400\") -> drop",
		"var count = 0\na.example and $count - 3 > 1 -> set($count, $count + 1)",
		"a.example and (status - 1) * 1.5 > 3 and remainder(status, by: 1.5) == 0 -> drop",
		"@rules 2.1\nfn count(a: text) = request_header($a) == \"x\"\n@place mitm {\na.example and count(\"a\") -> drop\n}",
	} {
		if _, errs := Compile(in, Interception); len(errs) > 0 {
			t.Errorf("%q: %v", in, errs)
		}
	}
}

// What the first review of calculations found.
func TestCalcEdges(t *testing.T) {
	for in, want := range map[string]string{
		"fn f(c: condition) = $c\na.example and f(status + 1) -> drop":                      "neither yes nor no",
		"fn f(c: condition) = $c\na.example and f(length(request_url)) -> drop":             "neither yes nor no",
		"fn f(t: text[]) = length(request_header($t))\na.example and f(\"a\") == 1 -> drop": "without []",
		"fn f(t: text[]) = length(request_header($t))\na.example":                           "without []",
		"var n = [1, 2]\na.example":                                                         "a var has one value",
		"const l = [1, 2]\nvar n = $l\na.example":                                           "a var has one value",
		"a.example and length(none) == 1 -> drop":                                           "this is none",
		"fn f(t: text? = none) = uppercase($t)\na.example and f() == \"A\" -> drop":         "this is none",
		"site(lowercase(request_url)) -> drop":                                              "has to be known when saving",
		"fn same(t: text) = request_url == \"$t\"\na.example and same(request_url) -> drop": "goes here",
		"@rules 2.1\na.example and status > -5 -> drop":                                     "needs quotation marks",
		"a.example and status in [status + 1, 500] -> drop":                                 "",
	} {
		_, errs := Compile(in, Interception)
		if len(errs) == 0 || !strings.Contains(errs[0].Error(), want) {
			t.Errorf("%q: %v, not %s", in, errs, want)
		}
	}
	for _, in := range []string{
		"a.example and status in [400 + 4, 500] -> drop",
		"site(joined(\"a\", \".example\")) -> drop",
		"var n = $limit * 2\nconst limit = 10\na.example and $n > $limit -> drop",
		"fn ten() = 5 * 2\nvar n = ten()\na.example and $n > 3 -> drop",
		"192.168.*.1 -> drop",
		"a.example and status - 500 > -5 and status - 500 in -5..5 and status != -0.5 -> drop",
		"fn other(t: text? = none) = with_default(request_header(\"a\"), $t)\na.example and other(\"b\") == \"b\" -> drop",
		"fn both(t: text? = none) = joined(request_url, \"a\", between: $t)\na.example and both() == \"b\" and both(\"-\") == \"c\" -> drop",
		"fn twice(n: number) = $n * 2\nvar v = 0\na.example and twice(status) > 800 and twice($v) == 2 and twice(status + 1) < 900 -> drop",
		"fn tail(t: text) = slice($t, from: 3)\na.example and tail(request_url) == \"x\" -> drop",
	} {
		if _, errs := Compile(in, Connections); len(errs) > 0 {
			if _, errs = Compile(in, Interception); len(errs) > 0 {
				t.Errorf("%q: %v", in, errs)
			}
		}
	}
	for _, in := range []string{ // one mistake, told once
		"fn f(n: number) = f($n) + 1\na.example and f(status) > 1 -> drop",
		"fn f(n: number) = g($n) * 2\nfn g(n: number) = f($n)\na.example and g(1) == 2 -> drop",
		"fn a() = highest(b(), 1)\nfn b() = lowest(a(), 2)\na.example and a() == 2 -> drop\na.example and b() == 2 -> drop",
		"var v = $a\nconst a = $b\nconst b = $a\na.example",
		"const a = status + $b\nconst b = $a + 1\na.example and $b > 1 -> drop",
	} {
		if _, errs := Compile(in, Interception); len(errs) != 1 || !strings.Contains(errs[0].Error(), "leads back to itself: ") {
			t.Errorf("%q: %v", in, errs)
		}
	}
	if v, ok := workedOut(t, "remainder(1, by: 0.1)", nil); !ok || v.Num != 0 {
		t.Errorf("remainder(1, by: 0.1): %v", v)
	}
	s, errs := Compile("var n = $limit * 2\nconst limit = 10\na.example", Interception)
	if len(errs) > 0 || s.Vars["n"].Num != 20 {
		t.Errorf("first value: %v %v", s, errs)
	}
	// Long texts made of short ones.
	big := "const a = \"" + strings.Repeat("a", 60000) + "\"\n"
	var many strings.Builder
	for range 2000 {
		many.WriteString("a.example and request_url == joined($a, \"b\") -> drop\n")
	}
	if _, errs := Compile(big+many.String(), Interception); len(errs) == 0 || !strings.Contains(errs[0].Error(), "too long") {
		t.Error("texts that calculations make are not counted")
	}
	long := strings.Repeat("a", 60000)
	_, errs = Compile("fn f(c: condition) = $c\na.example and f(length(joined(request_url, \""+long+"\"))) and (with_default(\""+long+"\", 1) == 1) -> drop\nc.example and status + length(request_header(\""+long+"\")) -> drop\nb.example and with_default(\""+long+"\", 1) == 1 -> drop\na.example and with_default(request_url, \""+long+"\") + 1 == 1 and length(replaced(request_url, \""+long+"\", \"\")) == \"x\" -> drop", Interception)
	for _, e := range errs {
		if len(e.Error()) > 1000 {
			t.Errorf("a message of %d letters", len(e.Error()))
		}
	}
}

func TestCalcTools(t *testing.T) {
	const src = "@rules 2.2\n@place mitm {\nvar n = 0\n* and $n * 2 > 3 and length(request_url) == 3 -> set($n, lowest($n, 2) + 1)\n}"
	kinds := map[string][]string{}
	for _, s := range Spans(src, Connections) {
		kinds[src[s.Start:s.End]] = append(kinds[src[s.Start:s.End]], s.Kind)
	}
	for word, want := range map[string]string{"*": "site sign", "+": "sign", "length": "function", "lowest": "function", "request_url": "fact"} {
		if got := strings.Join(kinds[word], " "); got != want {
			t.Errorf("%s: %s, not %s", word, got, want)
		}
	}
	for word, want := range map[string]string{"length(": "length(text: text): number", "lowest(": "lowest(first: number, second: number): number"} {
		if i := At(src, strings.Index(src, word), Connections); i == nil || i.Text != want || i.Doc == "" {
			t.Errorf("%s: %+v", word, i)
		}
	}
	for name, want := range map[string]string{"joined": "joined(first: text|number, second: text|number, between: text?): text", "with_default": "with_default<T>(value: T, default: T): T", "rounded": "rounded(number: number, to: nearest | up | down?): number"} {
		if got := functionOf(name).as(); got != want {
			t.Errorf("%s, not %s", got, want)
		}
	}
	has := func(src string, list ...string) {
		t.Helper()
		var all []string
		if c := Complete(src, len(src), Interception, Known{}); c != nil {
			for _, x := range c.Items {
				all = append(all, x.Text)
			}
		}
		for _, x := range list {
			x, no := strings.CutPrefix(x, "!")
			if slices.Contains(all, x) == no {
				t.Errorf("%q: %s: %v", src, x, all)
			}
		}
	}
	has("@rules 2.2\n@place mitm\na.example and ", "length", "joined", "status", "!+")
	has("@rules 2.1\n@place mitm\na.example and ", "!length", "status")
	has("@rules 2.2\n@place mitm\na.example and length(", "request_url", "lowercase", "!status", "!divided")
	has("@rules 2.2\n@place mitm\na.example and item(request_url, ", "by:", "at:")
	has("@rules 2.2\n@place mitm\na.example and rounded(status, to: ", "up", "nearest")
	has("@rules 2.2\n@place mitm\nvar n = 0\na.example -> set($n, ", "status", "length", "$n")
	has("@rules 2.1\n@place mitm\nvar n = 0\na.example -> set($n, ", "!status", "!length")
	place := []*Place{Connections, Interception}
	for _, f := range Functions() {
		for _, p := range place {
			if find(p.Facts, f.Name, func(x Fact) string { return x.Name }) != nil || find(p.Actions, f.Name, func(x Action) string { return x.Name }) != nil || find(p.Triggers, f.Name, func(x Trigger) string { return x.Name }) != nil {
				t.Errorf("%s has two meanings", f.Name)
			}
		}
	}
}
