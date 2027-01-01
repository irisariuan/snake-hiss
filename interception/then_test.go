package interception_test

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/content"
	. "github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/ruleset"
)

func TestThen(t *testing.T) {
	e := exchange{method: "GET", url: "https://a.example/abc", sent: "a b", status: 200, got: "b a b a", answer: map[string][]string{"X-A": {"1"}}, msgSent: "a", msgGot: "b", fails: "bad"}
	for _, x := range []struct{ rules, want string }{ // want: what stands in what comes of it; "!" in front: it does not
		{"a.example -> replace('a', 'x', in: response_body) then replace('b', 'y', in: response_body)", "b x y x;"},
		{"a.example -> replace('z', 'x', in: response_body) then replace('b', 'y', in: response_body)", "b a b a;"},
		{"a.example -> replace('a', 'b', in: response_body) then replace('b', 'c', in: response_body)", "b c c c;"},
		{"a.example -> replace(/a/, 'x', in: response_body) then replace(/[bx]/, 'y', in: response_body)", "b y y y;"},
		{"a.example -> replace('a', 'x', in: response_body) then append('!', in: response_body)", "b x b x!;"},
		{"a.example -> replace('a', 'x', in: response_body)\n  then append('!', in: response_body)", "b x b x!;"},
		{"a.example -> replace('z', 'x', in: response_body) then append('!', in: response_body)", "b a b a;"},
		{"a.example -> append('a!', in: response_body) then replace('a', 'x', in: response_body)", "b a b ax!;"},
		{"a.example -> replace('a', 'x', in: response_body) then replace('b', 'a', in: response_body) then replace('a', 'z', in: response_body)", "b x z x;"},
		{"a.example -> replace('a', 'x', in: request_url) then set_header('X-B', '1', in: request)", "/xbc x-b: 1;"},
		{"a.example -> replace('z', 'x', in: request_url) then set_header('X-B', '1', in: request)", "/abc ;"},
		{"a.example -> replace('z', 'x', in: request_url) then set_header('X-B', '1', in: request), set_header('X-C', '1', in: request)", "/abc x-c: 1;"},
		{"a.example -> remove_header('X-A', in: response) then add_header('X-A', '2', in: response)", "200 x-a: 2;"},
		{"a.example -> remove_header('X-Z', in: response) then add_header('X-A', '2', in: response)", "200 x-a: 1;"},
		{"a.example -> remove_header('X-A', in: response) then replace('a', 'x', in: response_body)", "b x b x;"},
		{"a.example -> run('ok', in: request) then run('ok2', in: request) then record", "run up ok2 false;record upload whole;"},
		{"a.example -> run('bad', in: request) then run('ok2', in: request) then record", "!ok2"},
		{"a.example -> run('bad', in: request) then run('ok2', in: request) then record", "!record"},
		{"a.example -> run('bad', in: request) then set_header('X-B', '1', in: request), record", ";record upload url;/abc ;"},
		{"a.example -> run('ok', in: request) then set_header('X-B', '1', in: request) then replace('a', 'x', in: response_body)", "b x b x;"},
		{"a.example -> run('ok', in: request) then slow(delay: 1s, in: request)", "slow up 1s"},
		{"a.example -> run('bad', in: request) then slow(delay: 1s, in: request)", "!slow"},
		{"a.example -> run('ok', in: request) then replace('a', 'x', in: messages)", ";x;b"},
		{"a.example -> run('bad', in: request) then replace('a', 'x', in: messages)", ";a;b"},
		{"a.example -> replace('a', 'x', in: messages) then append('!', in: messages)", ";x!;b"},
		{"a.example -> replace('b', 'x', in: messages) then append('!', in: messages_received)", ";a;x!"},
		{"a.example -> replace('a', 'x', in: messages_sent) then record", "record upload message;;x;b"},
		{"a.example and status == 200 -> replace('a', 'x', in: response_body) then record", "record download body;"},
		{"a.example and status == 404 -> replace('a', 'x', in: response_body) then record", "!record"},
		{"a.example -> replace('a', 'x') then record", "record download body"},
		// What a function does goes on behind the one in front.
		{"fn more() = -> set_header('X-B', '1', in: request), set_header('X-C', '2', in: request)\na.example -> run('ok', in: request) then more()", "x-b: 1|x-c: 2"},
		{"fn more() = -> set_header('X-B', '1', in: request), set_header('X-C', '2', in: request)\na.example -> run('bad', in: request) then more()", "/abc ;"},
		{"fn more() = -> run('ok', in: request) then set_header('X-B', '1', in: request)\na.example -> more()", "x-b: 1"},
		{"fn more() = -> run('bad', in: request) then set_header('X-B', '1', in: request)\na.example -> more()", "/abc ;"},
		{"fn more() = -> replace('b', 'y', in: response_body), replace('x', 'z', in: response_body)\na.example -> replace('a', 'x', in: response_body) then more()", "b z y z;"},
		// One is done for all that do the same.
		{"a.example -> append('x', in: response_body)\na.example -> append('x') then record", "record download body;"},
		{"a.example -> append('x') then record\na.example -> append('x', in: response_body)", "record download body;"},
		{"a.example -> remove_header('x-a', in: response)\na.example -> remove_header('X-A', in: response) then replace('a', 'x')", "b x b x;"},
		{"a.example -> remove_header('X-A', in: response) then replace('a', 'x')\na.example -> remove_header('x-a', in: response)", "b x b x;"},
		{"a.example -> replace('a', 'x', in: messages_sent)\na.example -> replace('a', 'x', in: messages) then record", "record upload message;"},
		{"a.example -> run('ok', in: request) then replace('a', '!')\na.example -> replace('b', '!')", ";! ! ! !;"},
		// In an order each line goes by what it did itself.
		{"sequence {\na.example -> replace('a', 'x')\na.example -> replace('a', 'x') then append('!')\n}", "b x b x;"},
		{"sequence {\na.example -> remove_header('X-A', in: response)\na.example -> remove_header('X-A', in: response) then set_header('X-B', '1', in: response)\n}", "200 ;"},
		// The same in two lines is done once, and each line goes on.
		{"a.example -> run('ok', in: request) then set_header('X-B', '1', in: request)\n~exam -> run('ok', in: request) then set_header('X-C', '1', in: request)", "run up ok false;/abc x-b: 1|x-c: 1;"},
		{"a.example, ~exam -> replace('a', 'b', in: response_body) then replace('b', 'c', in: response_body)", "b c c c;"},
		{"sequence {\na.example -> replace('a', 'x', in: response_body) then replace('b', 'y', in: response_body)\na.example -> replace('y', 'z', in: response_body)\n}", "b x z x;"},
		{"a.example -> replace('a', 'x', in: response_body) then\n  replace('b', 'y', in: response_body)", "b x y x;"},
	} {
		got := e.run(t, compiled(t, x.rules).For(Conn{Site: "a.example", Sessions: ruleset.NewSessions()}))
		if want, not := strings.CutPrefix(x.want, "!"); strings.Contains(got+";", want) == not {
			t.Errorf("%s\n%s\nwant %s", x.rules, got, x.want)
		}
	}
	j := exchange{method: "GET", url: "https://a.example/", status: 200, got: `{"a":1} {"a":1,"b":2}`}
	for rules, want := range map[string]string{
		"a.example -> set_field('b', 3, in: response) then remove_field('a', in: response)":         `{"a":1} {"b":3}`,
		"a.example -> remove_field('b', in: response) then set_field('a', 'x', in: response)":       `{"a":1} {"a":"x"}`,
		"a.example -> remove_field('zz', in: response) then set_field('a', 'x', in: response)":      `{"a":1} {"a":1,"b":2}`,
		"a.example -> append_field('b', 1, in: response) then set_field('zz.b', 'x', in: response)": ``,
	} {
		got := j.run(t, compiled(t, rules).For(Conn{Site: "a.example"}))
		if got = got[strings.LastIndex(got, ";")+1:]; want != "" && got != want {
			t.Errorf("%s: %s", rules, got)
		}
	}
}

func TestThenRefuses(t *testing.T) {
	for rules, want := range map[string]string{
		"a.example -> record then replace('a', 'x')":                                                                                           "record cannot fail",
		"a.example -> set_header('X', '1') then record":                                                                                        "set_header cannot fail",
		"a.example -> replace('a', 'x') then drop":                                                                                             "drop does not go with then",
		"a.example -> drop then record":                                                                                                        "drop does not go with then",
		"a.example -> replace('a', 'x') then fake('x')":                                                                                        "fake does not go with then",
		"a.example -> replace('a', 'x') then inspect":                                                                                          "inspect does not wait",
		"a.example -> replace('a', 'x') then prioritize(1)":                                                                                    "prioritize does not wait",
		"a.example -> run('x') then record":                                                                                                    "say in: request or in: response",
		"a.example -> replace('a', 'x', in: response_body) then set_header('X', '1', in: response)":                                            "this is passed on before",
		"a.example -> replace('a', 'x', in: request_body) then slow(delay: 1s, in: request)":                                                   "this is passed on before",
		"a.example -> replace('a', 'x', in: messages_sent) then replace('a', 'x', in: messages)":                                               "this is passed on before",
		"a.example -> replace('a', 'x', in: messages) then replace('a', 'x', in: response_body)":                                               "this is passed on before",
		"a.example -> replace('a', 'x', in: response_body) then set_field('a', 1, in: response)":                                               "do not wait for each other",
		"var v = 0\na.example -> replace('a', 'x', in: request_body) then set($v, status)":                                                     "is not there yet",
		"a.example -> replace('a', 'x', in: response_body) then replace('b', 'y', in: response_body), replace('c', 'd', in: response_body)":    "which one is made first",
		"a.example -> replace('a', 'x', in: response_body) then replace('b', 'y', in: response_body)\n~exam -> append('c', in: response_body)": "which one is made first",
		"a.example -> replace('ab', 'x') then record\na.example -> replace('abc', 'x')":                                                        "which one is made first",
		"fn two() = -> replace('a', 'x'), replace('b', 'x')\na.example -> two() then record":                                                   "two does several things",
		"@rules 2\na.example -> replace('a', 'x') then record":                                                                                 "version 2.1",
		"a.example -> replace('a', 'x') then":                                                                                                  "an action goes behind",
		"a.example -> run('a', in: request)" + strings.Repeat(" then run('a', in: request)", 20):                                               "more than 16",
	} {
		_, errs := Compile(rules, nil)
		if len(errs) == 0 || !strings.Contains(errs[0].Error(), want) {
			t.Errorf("%s: %v", rules, errs)
		}
	}
	if _, errs := hiss.Compile("a.example -> route then route", hiss.Connections); len(errs) == 0 || !strings.Contains(errs[0].Error(), "cannot fail") {
		t.Error(errs)
	}
	// It is a word like any other elsewhere.
	if _, errs := hiss.Compile("fn then() = -> drop\na.example -> then()\nb.example -> then\nc.example", hiss.Connections); len(errs) > 0 {
		t.Error(errs)
	}
}

// A variable is set only if the action in front has succeeded, and once.
func TestThenSets(t *testing.T) {
	for _, x := range []struct{ rules, want string }{
		{"a.example/abc -> run('ok', in: request) then set($v, $v + 1)", ""},
		{"a.example/abc -> run('ok', in: request) then set($v, 'yes')", "yes"},
		{"a.example/abc -> run('bad', in: request) then set($v, 'yes')", "no"},
		{"a.example/abc -> replace('a', 'x', in: response_body) then set($v, 'yes')", "yes"},
		{"a.example/abc -> replace('zz', 'x', in: response_body) then set($v, 'yes')", "no"},
		{"a.example/abc -> replace('a', 'x', in: messages_sent) then set($v, 'yes')", "yes"},
		{"a.example/abc and $v == 'no' -> run('ok', in: request) then set($v, 'yes')\na.example/abc and $v == 'yes' -> run('ok', in: request) then set($v, 'more')", "yes"},
		{"a.example/abc -> run('ok', in: request) then set($v, 'yes'), prioritize(1)\na.example/abc -> set($v, 'other')", "yes"},
		{"a.example/abc -> replace('a', 'x', in: response_body) then set($v, response_header('X-A'))", "1"},
		{"sequence {\na.example/abc -> set($v, 'one')\na.example/abc -> run('bad', in: request) then set($v, 'two')\n}", "one"},
		{"sequence {\na.example/abc -> set($v, 'one')\na.example/abc -> run('ok', in: request) then set($v, 'two')\n}", "two"},
		{"sequence {\na.example/abc -> run('ok', in: request) then set($v, 'one')\na.example/abc -> run('bad', in: request) then set($v, 'two')\n}", "one"},
		{"sequence {\na.example/abc -> run('ok', in: request) then set($v, 'one')\na.example/abc -> set($v, 'two')\n}", "two"},
		{"a.example/abc -> run('bad', in: request) then set($v, 'yes'), prioritize(1)\na.example/abc -> set($v, 'other')", "other"},
		{"a.example/abc -> run('ok', in: request) then set($v, 'yes'), set($w, 1)\na.example/abc -> set($w, 1)", "yes"},
	} {
		if x.want == "" {
			continue
		}
		d := compiled(t, "var v = 'no'\nvar w = 0\n"+x.rules+"\na.example/see -> set_header('X-See', \"$v\", in: request)")
		c := Conn{Site: "a.example", Sessions: ruleset.NewSessions()}
		e := exchange{method: "GET", url: "https://a.example/abc", status: 200, got: "a a a", answer: map[string][]string{"X-A": {"1"}}, msgSent: "a", fails: "bad"}
		e.run(t, d.For(c))
		if got := (exchange{method: "GET", url: "https://a.example/see", status: 200}).run(t, d.For(c)); !strings.Contains(got, "x-see: "+x.want+";") {
			t.Errorf("%s: %s", x.rules, got)
		}
	}
}

// However a body comes in pieces, and in whichever order the lines stand, the same comes of it.
func TestThenAnyOrder(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 3))
	one := func(s ...string) string { return s[r.IntN(len(s))] }
	act := func() string {
		w, to, in := one("'a'", "'b'", "'ab'", "'c'", "/a+/", "'x'"), one("'x'", "'a'", "'b'"), one(", in: response_body", "", ", in: messages", ", in: messages_sent", ", in: response_headers")
		return one("replace("+w+", "+to+in+")", "remove("+w+in+")", "append("+to+one("", ", in: response_body")+")", "remove_header('"+one("X-A", "x-a")+"', in: response)", "run('"+one("ok", "bad")+"', in: "+one("request", "response")+")")
	}
	line := func() string {
		s := one("a.example", "~exam", "a.example and status == 200", "a.example and method == POST") + " -> " + act()
		for range r.IntN(3) {
			s += one(" then ", " then ", ", ") + act()
		}
		return s + one("", " then record", ", prioritize(1)")
	}
	e := exchange{method: "GET", url: "https://a.example/", status: 200, got: "abc ba aab", answer: map[string][]string{"X-A": {"abc"}}, msgSent: "cab", msgGot: "bab", fails: "bad"}
	taken := 0
	for range 3000 {
		a, b := line(), line()
		d, errs := Compile(a+"\n"+b, nil)
		o, errs2 := Compile(b+"\n"+a, nil)
		if (len(errs) == 0) != (len(errs2) == 0) {
			t.Fatalf("only one is taken: %v %v\n%s\n%s", errs, errs2, a, b)
		}
		if len(errs) > 0 {
			continue
		}
		taken++
		c := Conn{Site: "a.example"}
		if x, y := parts(e.run(t, d.For(c))), parts(e.run(t, o.For(c))); x != y {
			t.Fatalf("%s\n%s\n%s\n%s", a, b, x, y)
		}
	}
	if taken < 200 {
		t.Error(taken)
	}
}

var noted = regexp.MustCompile(`record \w+ \w+;`)

// parts are what an exchange says with what was noted behind it, whose order means nothing.
func parts(s string) string {
	var out []string
	notes := noted.FindAllString(s, -1)
	slices.Sort(notes)
	s = noted.ReplaceAllString(s, "")
	for _, p := range strings.Split(s, ";") {
		if !strings.HasPrefix(p, "run") {
			out = append(out, p)
		}
	}
	return strings.Join(append(out, notes...), ";")
}

// Many lines that do the same cost no more for each match.
func TestThenFast(t *testing.T) {
	d := compiled(t, strings.Repeat("a.example -> replace('a', 'b')\na.example -> replace('a', 'b', in: response_body) then record\n", 100))
	e := exchange{method: "GET", url: "https://a.example/", status: 200, got: strings.Repeat("a", 1<<20)}
	rules := d.For(Conn{Site: "a.example"})
	began := time.Now()
	e.run(t, rules)
	if took := time.Since(began); took > 10*time.Second {
		t.Error(took)
	} else {
		t.Log(took)
	}
}

// A set goes by what the variables were before, in whichever order the lines stand.
func TestSetSeesNoOther(t *testing.T) {
	const body = "a.example/%s -> replace('q', 'z', in: response_body) then set(%s)\n"
	see := "b.example -> set_header('X-See', \"$m$n\", in: request)\n"
	for _, x := range []struct{ one, two, path, want string }{
		{fmt.Sprintf(body, "2", "$m, not $m"), fmt.Sprintf(body, "*", "$m, true"), "/2", "truex"},
		{fmt.Sprintf(body, "2", "$m, not $m"), fmt.Sprintf(body, "*", "$m, false"), "/2", "truex"},
		{"a.example/2 -> set($n, \"<$n>\")\n", "a.example -> set($n, 'y')\n", "/2", "false<x>"},
		{"a.example/2 -> set($n, \"<$m>\")\n", "a.example -> set($m, true)\n", "/2", "true<false>"},
		{"sequence {\na.example/2 -> set($n, 'y')\na.example -> set($n, \"<$n>\")\n}\n", "", "/2", "false<x>"},
	} {
		for _, rules := range []string{x.one + x.two, x.two + x.one} {
			c := Conn{Site: "a.example", Sessions: ruleset.NewSessions()}
			r := compiled(t, "var m = false\nvar n = 'x'\n"+rules+see)
			(exchange{method: "GET", url: "https://a.example" + x.path, status: 200, got: "a q"}).run(t, r.For(c))
			c.Site = "b.example"
			got := (exchange{method: "GET", url: "https://b.example/", status: 200}).run(t, r.For(c))
			if !strings.Contains(got, "x-see: "+x.want+";") {
				t.Errorf("%s\n%s\nwant %s", rules, got, x.want)
			}
		}
	}
}

// What another request sets in between makes no difference for the order of the lines.
func TestSetWithAnotherBetween(t *testing.T) {
	for _, x := range []struct{ one, two, want string }{
		{"a.example/1 -> set($m, false)\n", "a.example/1 -> set($k, not $m)\n", "falsetrue"},
		{"a.example/1 -> set($m, not $m)\n", "a.example/1 -> set($k, true)\n", "falsetrue"}, // turned twice
	} {
		for _, rules := range []string{x.one + x.two, x.two + x.one} {
			c := Conn{Site: "a.example", Sessions: ruleset.NewSessions()}
			r := compiled(t, "var m = false\nvar k = false\n"+rules+"a.example/other -> set($m, true)\nb.example -> set_header('X-See', \"$m$k\", in: request)")
			q := content.Request{Host: "a.example", Path: "/1", Method: "GET", URL: &url.URL{Path: "/1"}, Header: http.Header{}, Done: &content.Done{}}
			made := content.Pick(r.For(c), q, content.Upload, content.URL)
			if len(made) != 2 {
				t.Fatal(len(made))
			}
			(exchange{method: "GET", url: "https://a.example/other", status: 200}).run(t, r.For(c))
			for _, w := range made {
				w.Did()
			}
			c.Site = "b.example"
			if got := (exchange{method: "GET", url: "https://b.example/", status: 200}).run(t, r.For(c)); !strings.Contains(got, "x-see: "+x.want+";") {
				t.Errorf("%s\n%s\nwant %s", rules, got, x.want)
			}
		}
	}
}
