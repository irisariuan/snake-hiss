package interception_test

import (
	"math/rand/v2"
	"strings"
	"testing"

	hiss "github.com/irisariuan/snake-hiss"
	. "github.com/irisariuan/snake-hiss/interception"
)

func TestChanges(t *testing.T) {
	get := exchange{method: "GET", url: "https://a.example/", status: 200, got: "a b"}
	body := func(text string) exchange { e := get; e.got = text; return e }
	last := func(s string) string { return s[strings.LastIndex(s, ";")+1:] }
	for _, x := range []struct {
		rules, in, want string // want "": it is refused
	}{
		{"a.example -> replace('a', 'b', in: response_body), replace('b', 'c', in: response_body)", "a b", "b c"},
		{"@rules 2\na.example -> replace('a', 'b', in: response_body), replace('b', 'c', in: response_body)", "a b", "c c"},
		{"a.example -> replace('b', 'c', in: response_body)\n~a -> replace('a', 'b', in: response_body)", "a b", "b c"},
		{"sequence {\na.example -> replace('a', 'b', in: response_body)\na.example -> replace('b', 'c', in: response_body)\n}", "a b", "c c"},
		{"sequence {\na.example -> replace('b', 'c', in: response_body)\na.example -> replace('a', 'b', in: response_body)\n}", "a b", "b c"},
		{"sequence {\na.example -> replace(/[0-9]+/, 'n', in: response_body)\na.example -> replace(/n+/, 'N', in: response_body)\n}", "a1n", "aN"},
		{"a.example -> replace('ab', 'x', in: response_body), replace('bc', 'x', in: response_body)", "abc", "xc"},
		{"a.example -> replace('ab', 'x', in: response_body), replace('bc', 'y', in: response_body)", "", ""},
		{"a.example -> replace('abc', 'x', in: response_body), replace('B', 'y', in: response_body)", "", ""},
		{"a.example -> replace('abc', 'x', in: response_body), replace('dAbe', 'y', in: response_body)", "abcdabe", "xy"},
		{"a.example -> replace(/a/, 'x', in: response_body), replace('b', 'y', in: response_body)", "", ""},
		{"a.example, ~exam -> replace(/a/, 'aa', in: response_body)", "a", "aa"},
		{"a.example, ~exam -> append('x', in: response_body)", "a", "ax"},
		{"a.example -> append('x', in: response_body)\n~a -> append('x', in: response_body)", "a", "ax"},
		{"a.example -> append('x', in: response_body)\n~a -> append('y', in: response_body)", "", ""},
		{"a.example -> append('b', in: response_body), replace('b', 'c', in: response_body)", "b", "cb"},
		{"a.example -> remove('a', in: response_body)\na.example -> replace('b', '', in: response_body)", "", ""},
		{"a.example and method == GET -> replace('a', 'x', in: response_body)\na.example and method == POST -> replace('a', 'y', in: response_body)", "a", "x"},
		{"a.example -> replace('a', 'x', in: response_body)\na.example and status == 200 -> replace('a', 'y', in: response_body)", "", ""},
		{"a.example -> replace('a', 'x', in: response_body)\na.example and status == 200 -> replace('a', 'y', in: response_body), prioritize(1)", "a", "y"},
		{"a.example -> replace('a', 'x', in: response_body)\na.example and status == 404 -> replace('a', 'y', in: response_body), prioritize(1)", "a", "x"},
		{"b.example -> replace('a', 'x', in: response_body)\na.example -> replace('a', 'y', in: response_body)", "a", "y"},
		{"a.example -> replace('a', 'x', in: response_body), replace('a', 'y', in: request_body)", "a", "x"},
		{"a.example -> set_field('x', 1, in: response)\na.example -> set_field('y', 2, in: response)", `{"x":0,"y":0}`, `{"x":1,"y":2}`},
		{"a.example -> set_field('x', 1, in: response)\na.example -> set_field('x.y', 2, in: response)", "", ""},
		{"a.example -> remove_field('x[0]', in: response)\na.example -> set_field('x[1]', 2, in: response)", "", ""},
		{"a.example -> set_field('x', 1, in: response)\na.example -> replace('1', '2', in: response_body)", "", ""},
		{"sequence {\na.example -> set_field('x', 1, in: response)\na.example -> replace('1', '2', in: response_body)\n}", `{"x":0}`, `{"x":2}`},
		// What only looks sees what came.
		{"a.example -> replace('ads', 'x', in: response_body)\na.example and response_body contains 'ads' -> drop", "ads", "drop got"},
		// More than one change in a sequence does not go with one outside of it.
		{"sequence {\na.example -> replace('a', 'b', in: response_body)\na.example -> replace('b', 'c', in: response_body)\n}\na.example -> replace('x', 'y', in: response_body)", "", ""},
		{"sequence {\na.example -> replace('a', 'b', in: response_body)\n}\na.example -> replace('x', 'a', in: response_body)", "ax", "ba"},
		{"a.example -> run('x')\na.example -> run('y')", "", ""},
		{"a.example -> slow(delay: 1s)\na.example -> slow(delay: 2s)", "", ""},
		{"a.example -> set_header('X', '1', in: response)\na.example -> set_header('x', '2', in: response)", "", ""},
		{"a.example -> set_header('X', '1', in: response)\na.example -> replace('x', '2', in: response_headers)", "", ""},
		{"a.example -> rewrite('/x')\na.example -> replace('x', '2', in: request_url)", "", ""},
		// The headers are gone before the body comes.
		{"sequence {\na.example -> replace('a', 'x', in: response_body)\na.example -> set_header('X', '1', in: response)\n}", "", ""},
		{"sequence {\na.example -> set_header('X', '1', in: response)\na.example -> replace('a', 'x', in: response_body)\n}", "a", "x"},
		{"sequence {\na.example -> replace('a', 'x', in: response_body)\na.example -> replace('a', 'x', in: request_body)\n}", "", ""},
		{"var v = 'a'\na.example -> replace(\"$v\", 'x', in: response_body), replace('b', 'y', in: response_body)", "", ""},
		{"var v = 'a'\na.example -> replace(\"$v\", 'x', in: response_body), replace('b', 'x', in: response_body)", "ab", "xx"},
	} {
		d, errs := Compile(x.rules, nil)
		if (len(errs) > 0) != (x.want == "") {
			t.Errorf("%s\n%v", x.rules, errs)
			continue
		}
		if x.want == "" {
			continue
		}
		if got := last(body(x.in).run(t, d.For(Conn{Site: "a.example"}))); got != x.want {
			t.Errorf("%s\n%q, not %q", x.rules, got, x.want)
		}
	}
}

// What is taken does the same in whichever order the lines stand.
func TestChangesAnyOrder(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 7))
	one := func(s ...string) string { return s[r.IntN(len(s))] }
	line := func() string {
		word := func() string { return one("'a'", "'b'", "'ab'", "'ba'", "'c'", "'abc'", "'B'", "/a+/", "/[bc]/") }
		to := one("x", "a", "b", "xy")
		in := one("response_body", "response_body", "request_body", "messages", "messages_sent", "response_headers", "request_url")
		act := one("replace("+word()+", '"+to+"', in: "+in+")", "remove("+word()+", in: "+in+")", "append('"+to+"', in: "+one("response_body", "messages")+")",
			"set_header('X-"+one("A", "B", "a")+"', '"+to+"', in: response)", "add_header('X-"+one("A", "B")+"', '"+to+"', in: response)", "remove_header('X-"+one("A", "B")+"', in: response)")
		return one("a.example", "~exam", "a.example and method == GET", "a.example and status == 200", "not b.example", "a.example, ~exam", "a.example and method == POST") + " -> " + act + one("", "", ", prioritize(1)", ", prioritize(-1)")
	}
	e := exchange{method: "GET", url: "https://a.example/abcab", sent: "bca ab", status: 200, got: "abc ba aab", answer: map[string][]string{"X-A": {"abc"}}, msgSent: "cab", msgGot: "bab"}
	taken := 0
	for range 20000 {
		lines := []string{line(), line(), line()}
		d, errs := Compile(strings.Join(lines, "\n"), nil)
		mixed := strings.Join([]string{lines[2], lines[0], lines[1]}, "\n")
		o, errs2 := Compile(mixed, nil)
		if (len(errs) == 0) != (len(errs2) == 0) {
			t.Fatalf("only one is taken: %v %v\n%s", errs, errs2, mixed)
		}
		if len(errs) > 0 {
			continue
		}
		taken++
		c := Conn{Site: "a.example"}
		if x, y := e.run(t, d.For(c)), e.run(t, o.For(c)); x != y {
			t.Fatalf("%s\n%s\n%s", mixed, x, y)
		}
	}
	if taken < 3000 {
		t.Error(taken)
	}
}

// Of lists the one that does not go with the policy is told of, and blocks.
func TestChangesOfLists(t *testing.T) {
	get := exchange{method: "GET", url: "https://a.example/", status: 200, got: "ab"}
	for _, x := range []struct {
		texts []string
		want  string
		clash bool
	}{
		{[]string{"a.example -> replace('a', 'x', in: response_body)", "a.example -> replace('b', 'a', in: response_body)"}, "xa", false},
		{[]string{"a.example -> replace('a', 'x', in: response_body)", "a.example -> replace('a', 'y', in: response_body), prioritize(5)"}, "drop request", true},
		{[]string{"a.example -> replace('a', 'x', in: response_body), prioritize(1)", "a.example -> replace('a', 'y', in: response_body)"}, "xb", false},
		{[]string{"a.example -> replace('a', 'b', in: response_body)", "@rules 2\na.example -> replace('b', 'c', in: response_body)"}, "bc", false},
		{[]string{"a.example -> replace('z', 'b', in: response_body)", "@rules 2\na.example -> replace('b', 'c', in: response_body)\na.example -> replace('c', 'd', in: response_body)"}, "drop request", true},
		{[]string{"b.example", "@rules 2\na.example -> replace('b', 'c', in: response_body)\na.example -> replace('c', 'd', in: response_body)"}, "ad", false},
		{[]string{"b.example", "@rules 2\na.example -> replace('b', 'c', in: response_body)\na.example and response_body contains 'c' -> drop"}, "drop got", false},
		{[]string{"@rules 2\na.example -> replace('a', 'b', in: response_body)", "a.example -> replace('b', 'c', in: response_body)"}, "cc", false},
	} {
		d, errs := CompileAll(x.texts, nil)
		if len(errs) > 0 {
			t.Fatal(x.texts, errs)
		}
		if list, _ := d.Set().Clashes(); len(list) > 0 != x.clash {
			t.Errorf("%q: %v", x.texts, list)
		}
		got := get.run(t, d.For(Conn{Site: "a.example"}))
		if got = got[strings.LastIndex(got, ";")+1:]; got != x.want {
			t.Errorf("%q: %q, not %q", x.texts, got, x.want)
		}
	}
}

func TestSequence(t *testing.T) {
	for _, x := range [][2]string{
		{"@rules 2\nsequence {\na.example\n}", "@rules 2.1"},
		{"sequence {\nsequence {\na.example\n}\n}", "already"},
		{"sequence {\nif method == GET {\nsequence {\na.example\n}\n}\n}", "already"},
		{"sequence {\nconst x = a.example\n}", "outside"},
		{"sequence {\na.example", "missing"},
		{"sequence {\na.example -> nothing\n}", "nothing"},
	} {
		if _, errs := hiss.Compile(x[0], hiss.Interception); len(errs) == 0 || !strings.Contains(errs[0].Error(), x[1]) {
			t.Errorf("%s\n%v", x[0], errs)
		}
	}
	for _, x := range []string{"(sequence|b).example -> inspect", "if method == GET {\nsequence {\na.example\n}\n}", "@rules 2.1\n@place mitm {\nsequence {\na.example\nif method == GET {\nb.example\n}\n}\n}"} {
		if _, errs := hiss.Compile(x, hiss.Interception); len(errs) > 0 {
			t.Errorf("%s\n%v", x, errs)
		}
	}
	if s, _ := hiss.Compile("sequence {\n!a.example -> drop -> }\n!b.example", hiss.Interception); !s.Lost {
		t.Error("what is left out is lost")
	}
	s, errs := hiss.Compile("var v = 0\nsequence {\na.example -> set($v, 1)\n~a -> set($v, 2)\nb.example -> set($v, 3)\n}", hiss.Connections)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	d := s.Decide(&hiss.Case{Names: []string{"a.example"}})
	if steps := s.Steps(&d); len(steps) != 1 || steps[0].Do.String() != "set($v, 2)" {
		t.Error(steps)
	}
}
