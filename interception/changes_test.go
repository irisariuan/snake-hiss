package interception_test

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	. "github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/ruleset"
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
		{"var v = 'a'\na.example -> replace(\"$v\", 'x', in: response_body), replace('b', 'y', in: response_body)", "a b", "x y"},
		// What one line of a sequence says has no order, and doubles are one.
		{"sequence {\na.example, ~exam -> append('x', in: response_body)\n}", "a", "ax"},
		{"sequence {\na.example -> replace('a', 'b', in: response_body), replace('b', 'c', in: response_body)\na.example -> replace('c', 'd', in: response_body)\n}", "a b", "b d"},
		{"sequence {\na.example -> replace('b', 'c', in: response_body), replace('a', 'b', in: response_body), append('c', in: response_body)\na.example -> replace('c', 'd', in: response_body)\n}", "a b", "b dd"},
		{"sequence {\na.example, ~exam -> replace('a', 'b', in: response_body)\n}\na.example -> replace('z', 'q', in: response_body)", "az", "bq"},
		{"sequence {\na.example -> replace('a', 'x', in: response_body), replace('a', 'y', in: response_body)\n}", "", ""},
		{"a.example -> set_field('x', 1)\na.example -> set_field('x', 1, in: response)", `{"x":0}`, `{"x":1}`},
		{"sequence {\na.example -> append('a', in: response_body)\na.example -> append('c', in: response_body)\n}\na.example -> replace('a', 'X', in: response_body)", "", ""},
		// A sequence keeps its order, or it is refused.
		{"sequence {\na.example -> set_header('X', '1', in: request)\na.example -> run('x')\n}", "", ""},
		{"sequence {\na.example -> run('x')\na.example -> set_header('X', '1', in: request)\n}", "a", "a"},
		{"sequence {\na.example -> slow(delay: 1s)\na.example -> replace('a', 'x', in: request_body)\n}", "", ""},
		{"sequence {\na.example -> replace('a', 'x', in: messages_received)\na.example -> replace('a', 'x', in: messages_sent)\n}", "a", "a"},
		{"sequence {\na.example -> replace('a', 'x', in: messages_sent)\na.example -> replace('a', 'x', in: messages_received)\n}", "a", "a"},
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
	for range 5000 {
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
	if taken < 700 {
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

// What a review found.
func TestChangesFound(t *testing.T) {
	get := exchange{method: "GET", url: "https://a.example/shop?q=secret", head: map[string][]string{"X-Foo": {"secret foo"}}, status: 200, got: "a b ads"}
	for _, x := range []struct {
		texts     []string
		has, not_ string
	}{
		// A block counts also if it is not known whether it is for this one.
		{[]string{"a.example and app('curl') -> run('guard', on_fail: drop)\na.example, ~exam -> append('x', in: response_body)"}, "guard", ""},
		// A drop of a list never sees what another text made.
		{[]string{"a.example/shop -> replace('ads', 'x', in: response_body)", "@rules 2\na.example/other -> replace('q', 'r', in: response_body)\na.example and response_body contains 'ads' -> drop"}, "drop got", ""},
		{[]string{"a.example/shop -> replace('ads', 'x', in: response_body), prioritize(1)", "@rules 2\na.example -> replace('q', 'r', in: response_body)\na.example and response_body contains 'ads' -> drop"}, "drop got", ""},
		{[]string{"b.example", "@rules 2\na.example -> replace('ads', 'r', in: response_body)", "@rules 2\na.example/other -> replace('q', 'r', in: response_body)\na.example and response_body contains 'ads' -> drop"}, "drop got", ""},
		{[]string{"b.example", "@rules 2\na.example -> replace('ads', 'r', in: response_body)\na.example and response_body contains 'ads' -> drop"}, ";a b r", "drop"},
		// Of two that rewrite one counts.
		{[]string{"a.example -> rewrite('/n')\na.example/shop -> rewrite('/m')"}, "/m", ""},
		{[]string{"a.example/shop -> rewrite('/m')\na.example -> rewrite('/n')"}, "/m", ""},
		{[]string{"a.example -> rewrite('/x')\n~exam -> rewrite('/x'), prioritize(1)"}, "/x", ""},
		{[]string{"~exam -> rewrite('/x'), prioritize(1)\na.example -> rewrite('/x')"}, "/x", ""},
		{[]string{"a.example -> rewrite('/n')\na.example/shop -> rewrite('/n')"}, "/n?q", ""},
		{[]string{"a.example/shop -> rewrite('/n')\na.example -> rewrite('/n')"}, "/n?q", ""},
		{[]string{"(a.example/shop|b.example/shop) -> rewrite('/n')", "(a.example/shop|c.example/shop|d.example/shop) -> rewrite('/n')"}, "/n?q", "drop"},
		{[]string{"a.example and status == 200 -> replace('a', 'x', in: response_body)", "a.example -> replace('a', 'y', in: response_body)"}, "drop answer", ""},
		{[]string{"b.example", "@rules 2\nvar v = '0'\na.example -> set($v, '1')\na.example -> set($v, '2')\na.example -> set_header('X-V', \"$v\", in: response)"}, "x-v: 2", ""},
		{[]string{"b.example", "@rules 2\nvar v = '0'\na.example -> set($v, '1')\na.example and request_header('X-Foo') -> set($v, '2')\na.example -> set_header('X-V', \"$v\", in: response)"}, "x-v: 2", ""},
		// What is added is not searched, also if it stands in a list.
		{[]string{"a.example -> replace('zz', 'X', in: response_body)", "@rules 2\na.example -> append('zz', in: response_body)"}, "adszz", ""},
		// What cannot be made takes nothing else away.
		{[]string{"a.example -> replace('secret', '***', in: request_headers)\na.example -> replace('foo', 'bar', in: request_headers)"}, "x-foo: *** bar", ""},
		{[]string{"a.example -> replace('secret', 'zz', in: request_url)\na.example -> replace('a.example', 'b c', in: request_url)"}, "q=zz", ""},
		{[]string{"a.example -> replace('secret', 'zz', in: request_url)\na.example -> replace('sho', '%z', in: request_url)"}, "/shop?q=zz", ""},
		{[]string{"a.example -> replace(/secret|foo/, '*', in: request_headers)"}, "x-foo: * *", ""},
		{[]string{"a.example -> replace(/^x-foo: secret/, 'x-foo: *', in: request_headers)"}, "x-foo: * foo", ""},
		// A record is made also if the request is blocked.
		{[]string{"a.example -> drop\na.example -> record"}, "record", ""},
	} {
		d, errs := CompileAll(x.texts, nil)
		if len(errs) > 0 {
			t.Errorf("%q: %v", x.texts, errs)
			continue
		}
		if got := get.run(t, d.For(Conn{Site: "a.example", Sessions: ruleset.NewSessions()})); !strings.Contains(got, x.has) || x.not_ != "" && strings.Contains(got, x.not_) {
			t.Errorf("%q: %s", x.texts, got)
		}
	}
}

// Of several that answer, the same one does in whichever order the lines stand.
func TestFakesAnyOrder(t *testing.T) {
	for _, x := range []struct{ a, b, want string }{
		{"a.example -> fake('1'), prioritize(-1)", "a.example and anywhere contains 'b' -> fake('2')", "2"},
		{"a.example -> fake('1')", "a.example and request_body contains 'b' -> fake('2'), prioritize(1)", "2"},
		{"a.example -> fake('1'), prioritize(1)", "a.example and request_body contains 'b' -> fake('2')", "1"},
		{"a.example -> fake('1')", "a.example and request_body contains 'z' -> fake('2'), prioritize(1)", "1"},
		{"a.example and request_body contains 'b' -> fake('1')", "a.example/shop and request_body contains 'b' -> fake('2')", "2"},
		{"a.example and request_body contains 'b' -> fake('1')", "~exam and request_body contains 'b' -> fake('2'), prioritize(1)", "2"},
		{"a.example -> fake('1')", "a.example/shop and request_body contains 'b' -> fake('2')", "2"},
		{"a.example/shop -> fake('1')", "a.example and request_body contains 'b' -> fake('2')", "1"},
	} {
		for _, text := range []string{x.a + "\n" + x.b, x.b + "\n" + x.a} {
			e := exchange{method: "POST", url: "https://a.example/shop", sent: "b", head: map[string][]string{"Content-Type": {"text/plain"}}, status: 200}
			if got := e.run(t, compiled(t, text).For(Conn{Site: "a.example"})); !strings.HasSuffix(got, "\n"+x.want) {
				t.Errorf("%s\n%s", text, got)
			}
		}
	}
}

// Of several that give a variable a value once a text is found, it does not count which one
// is found first.
func TestSetsFound(t *testing.T) {
	for _, x := range []struct{ rules, want string }{
		{"sequence {\na.example and response_body contains 'a' -> set($v, '1')\na.example and request_body contains 'a' -> set($v, '2')\n}", "2"},
		{"sequence {\na.example and request_body contains 'a' -> set($v, '2')\na.example and response_body contains 'a' -> set($v, '1')\n}", "1"},
		{"sequence {\na.example and response_body contains 'z' -> set($v, '1')\na.example and request_body contains 'a' -> set($v, '2')\n}", "2"},
		{"a.example and response_body contains 'a' -> set($v, '1'), prioritize(1)\na.example and response_body contains 'a' -> set($v, '2')", "1"},
		{"a.example and response_body contains 'a' -> set($v, '2')\na.example and response_body contains 'a' -> set($v, '1'), prioritize(1)", "1"},
		{"a.example and anywhere contains 'a' -> set($v, '1'), prioritize(1)\na.example -> set($v, '2')", "1"},
		{"a.example -> set($v, '2')\na.example and anywhere contains 'a' -> set($v, '1'), prioritize(1)", "1"},
		{"a.example -> set($v, '2')\na.example and response_body contains 'a' -> set($v, '1')", ""},
		{"sequence {\na.example and anywhere contains 'a' -> set($v, '2', for: renewed 1m), prioritize(1)\na.example and anywhere contains 'a' -> set($v, '2', for: renewed 9m), prioritize(-1)\n}\na.example and anywhere contains 'a' -> set($v, '1')", "1"},
		{"a.example and anywhere contains 'a' -> set($v, '1')\nsequence {\na.example and anywhere contains 'a' -> set($v, '2', for: renewed 1m), prioritize(1)\na.example and anywhere contains 'a' -> set($v, '2', for: renewed 9m), prioritize(-1)\n}", "1"},
	} {
		d, errs := Compile("var v = ''\n"+x.rules+"\na.example -> set_header('X-V', \"$v\", in: response), set_header('X-Q', \"$v\", in: request)", nil)
		if (len(errs) > 0) != (x.want == "") {
			t.Errorf("%s: %v", x.rules, errs)
			continue
		}
		c := Conn{Site: "a.example", Sessions: ruleset.NewSessions()}
		e := exchange{method: "POST", url: "https://a.example/", sent: "a", got: "a", status: 200, head: map[string][]string{"Content-Type": {"text/plain"}}}
		e.run(t, d.For(c))
		if got := e.run(t, d.For(c)); x.want != "" && !strings.Contains(got, "x-q: "+x.want) {
			t.Errorf("%s: %s", x.rules, got)
		}
	}
}

// Many changes stay cheap, when they are saved and for each message.
func TestChangesFast(t *testing.T) {
	long := strings.Repeat("a", 1000)
	for _, line := range []string{
		"a.example and param('x') == '%d' -> replace('" + long + "%[1]d', 'x', in: messages), prioritize(%[1]d)",
		"a.example -> " + strings.Repeat("replace('a%[1]d', 'x', in: messages), ", 7) + "replace('a', 'y', in: messages), prioritize(%[1]d)",
	} {
		var b strings.Builder
		for i := range 255 {
			fmt.Fprintf(&b, line+"\n", i)
		}
		b.WriteString("a.example, ~exam -> append('x', in: messages)\n")
		at := time.Now()
		d, errs := Compile(b.String(), nil)
		if len(errs) > 0 {
			t.Log(errs[0])
		}
		saved := time.Since(at)
		at = time.Now()
		e := exchange{method: "GET", url: "https://a.example/?x=1", status: 101, msgSent: "aa", msgGot: "bb"}
		e.run(t, d.For(Conn{Site: "a.example"}))
		if ran := time.Since(at); saved > 30*time.Second || ran > time.Second {
			t.Error(saved, ran)
		} else {
			t.Log(saved, ran)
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

// Which changes of a message are made goes by the variables as they are then.
func TestChangesOfMessages(t *testing.T) {
	head := "var v = 0\na.example and messages_sent contains 'start' -> set($v, 1)\n"
	for _, x := range []struct{ policy, list, want string }{
		{head + "a.example and $v == 1 -> replace('a', 'x', in: messages_received), prioritize(1)\na.example -> replace('a', 'y', in: messages_received)", "b.example", ";x"},
		{head + "a.example and $v == 1 -> replace('a', 'x', in: messages_received)", "a.example -> replace('a', 'y', in: messages_received)", "dropped"},
		{"b.example", "@rules 2\nvar w = 0\na.example -> replace('a', 'x', in: messages_sent)\na.example and messages_sent contains 'a' -> set($w, 2)\na.example and $w == 2 -> replace('a', 'z', in: messages_received)", ";z"},
	} {
		d, errs := CompileAll([]string{x.policy, x.list}, nil)
		if len(errs) > 0 {
			t.Fatal(errs)
		}
		e := exchange{method: "GET", url: "https://a.example/", status: 101, msgSent: "start a", msgGot: "a"}
		if got := e.run(t, d.For(Conn{Site: "a.example", Sessions: ruleset.NewSessions()})); !strings.HasSuffix(got, x.want) {
			t.Errorf("%q: %s", x, got)
		}
	}
}

// What an extension answers says which changes are made, too.
func TestChangesAndExtensions(t *testing.T) {
	// What clashes only once the answer or a message comes is blocked then.
	{
		n := 0
		d, errs := CompileWith([]string{"@rules 2.1\n@place mitm\nuse good from extension \"Kids\"\na.example and good() -> replace('a', 'x', in: messages)\na.example -> replace('a', 'y', in: messages)"}, nil, declared(t))
		if len(errs) > 0 {
			t.Fatal(errs)
		}
		c := Conn{Site: "a.example", Call: func(*hiss.Call) ruleset.Told { n++; return ruleset.Told{Value: hiss.Yes(n > 1)} }}
		e := exchange{method: "GET", url: "https://a.example/", status: 101, msgSent: "a", msgGot: "a"}
		if got := e.run(t, d.For(c)); strings.Count(got, "dropped") != 2 {
			t.Error(got)
		}
	}
	yes, no, failed := ruleset.Told{Value: hiss.Yes(true)}, ruleset.Told{Value: hiss.Yes(false)}, ruleset.Told{Failed: true}
	for _, x := range []struct {
		rules string
		good  ruleset.Told
		want  string
		wrong bool // on saving
	}{
		{"a.example and good() -> replace('a', 'x', in: response_body), prioritize(1)\na.example -> replace('a', 'y', in: response_body)", yes, ";x", false},
		{"a.example and good() -> replace('a', 'x', in: response_body), prioritize(1)\na.example -> replace('a', 'y', in: response_body)", no, ";y", false},
		{"a.example and good() -> replace('a', 'x', in: response_body), prioritize(1)\na.example -> replace('a', 'y', in: response_body)", failed, ";y", false},
		{"a.example and good() -> replace('a', 'x', in: response_body)\na.example -> replace('a', 'y', in: response_body)", yes, "drop request", true},
		{"a.example and good() -> replace('a', 'x', in: response_body)\na.example -> replace('a', 'y', in: response_body)", no, ";y", true},
		{"a.example and good(on_fail: drop) -> run('guard', on_fail: drop)\na.example, ~exam -> append('x', in: response_body)", failed, "drop request", false},
		{"a.example and status == 200 and good() -> replace('a', 'x', in: response_body)\na.example -> replace('a', 'y', in: response_body)", yes, "drop answer", true},
		{"a.example and good(on_fail: drop) -> drop\na.example -> rewrite('/m'), prioritize(1)", failed, "drop request", false},
		{"sequence {\na.example and good() -> replace('a', 'b', in: response_body)\na.example -> replace('b', 'c', in: response_body)\n}", yes, ";c", false},
	} {
		d, errs := CompileWith([]string{"@rules 2.1\n@place mitm\nuse good from extension \"Kids\"\n" + x.rules}, nil, declared(t))
		if len(errs) > 0 || (len(d.Set().OnSave) > 0) != x.wrong {
			t.Fatal(x.rules, errs, d.Set().OnSave)
		}
		e := exchange{method: "GET", url: "https://a.example/", status: 200, got: "a"}
		if got := e.run(t, d.For(Conn{Site: "a.example", Call: func(*hiss.Call) ruleset.Told { return x.good }})); !strings.HasSuffix(got, x.want) {
			t.Errorf("%s with %+v: %s", x.rules, x.good, got)
		}
	}
}
