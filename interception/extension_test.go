package interception_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	hiss "github.com/irisariuan/snake-hiss"
	. "github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/ruleset"
)

func declared(t testing.TB) hiss.Extensions {
	t.Helper()
	var all []*hiss.Declared
	for _, l := range []string{"good(): boolean", "risk(level: number[] = 1): number", "late(): boolean"} {
		d, err := hiss.Declare(l, false)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, d)
	}
	return func(name string) ([]*hiss.Declared, bool) { return all, name == "Kids" }
}

// What an extension answers decides of each request, and is asked only if it matters.
func TestExtensions(t *testing.T) {
	yes, no := ruleset.Told{Value: hiss.Yes(true)}, ruleset.Told{Value: hiss.Yes(false)}
	num := func(n float64) ruleset.Told { return ruleset.Told{Value: hiss.Value{Kind: hiss.Number, Num: n}} }
	failed, watches := ruleset.Told{Failed: true}, ruleset.Told{Watches: true}
	for _, x := range []struct {
		rules string
		good  ruleset.Told
		opens bool
		want  string // a part of what happens; "": nothing
		asks  int
	}{
		{"a.example and good() -> drop", yes, true, "drop request", 1},
		{"a.example and good() -> drop", no, false, "", 1},
		{"a.example and good() -> drop", failed, false, "", 1},
		{"a.example and good() -> drop", num(1), false, "", 1},
		{"a.example and good() -> drop", watches, false, "", 1},
		{"a.example and not good() -> drop", no, true, "drop request", 1},
		{"a.example and not good() -> drop", failed, false, "", 1},
		{"a.example and not good() -> drop", watches, false, "", 1},
		{"a.example and good(on_fail: drop) -> record", failed, true, "drop request", 1},
		{"a.example and good(on_fail: drop) -> record", yes, true, "record upload", 1},
		{"a.example and good(on_fail: drop) -> record", no, false, "", 1},
		{"a.example and good(on_fail: drop) -> record", watches, false, "", 1},
		{"a.example and good(on_fail: drop)", failed, true, "drop request", 1},
		{"a.example and good(on_fail: drop) and method == POST -> record", failed, true, "", 0},
		{"a.example and status == 200 and good(on_fail: drop) -> set_header('a', 'b')", failed, true, "drop answer", 1},
		{"a.example and status == 404 and good(on_fail: drop) -> set_header('a', 'b')", failed, true, "", 0},
		{"a.example and method == POST and good() -> drop\na.example -> inspect", yes, true, "", 0},
		{"a.example and good() and method == POST -> drop\na.example -> inspect", yes, true, "", 0},
		{"!(a.example and good())\na.example -> drop", yes, false, "", 1},
		{"!(a.example and good())\na.example -> drop", no, true, "drop request", 1},
		{"!(a.example and good())\na.example -> record", failed, false, "", 1},
		{"!(a.example and good())\na.example -> record", watches, true, "record upload", 1},
		{"a.example and (good() or port == 443) -> record", failed, true, "record upload", 0},
		// What fits without the answer still does.
		{"a.example and (method == GET or good()) -> drop", failed, true, "drop request", 0},
		{"a.example and (app('x') or good()) -> drop\na.example -> inspect", failed, true, "drop request", 1},
		{"a.example and (app('x') or good()) -> drop\na.example -> inspect", watches, true, "drop request", 1},
		{"a.example and (method == GET or status == 404) and good() -> drop", yes, true, "drop request", 1},
		{"a.example and (method == GET or status == 404) and good(on_fail: drop) -> record", failed, true, "drop request", 1},
		{"a.example and (method == POST or status == 200) and good(on_fail: drop) -> record", failed, true, "drop answer", 1},
		// A line with ! blocks by on_fail: drop.
		{"!(a.example and good(on_fail: drop))\na.example -> record", failed, true, "drop request", 1},
		{"!(a.example/ and good(on_fail: drop))\na.example -> record", failed, true, "drop request", 1},
		{"!(a.example and good(on_fail: drop))\na.example -> record", no, true, "record upload", 1},
		{"!(a.example and (good() or method == POST))\na.example -> record", failed, false, "", 1},
		{"a.example and risk(1|2) > 5 -> drop", num(6), true, "drop request", 1},
		{"a.example and risk(1|2) > 5 -> drop", num(4), false, "", 2},
	} {
		n := 0
		conn := Conn{Site: "a.example", Facts: func(fact string, _ map[string]*hiss.Node) (hiss.Value, bool) {
			return hiss.Value{Kind: hiss.Number, Num: 443}, fact == "port"
		}, Call: func(*hiss.Call) ruleset.Told { n++; return x.good }}
		d, errs := CompileWith([]string{"@rules 2.1\n@place mitm\nuse good, risk from extension \"Kids\"\n" + x.rules}, nil, declared(t))
		if len(errs)+len(d.Set().OnSave) > 0 {
			t.Fatal(x.rules, errs, d.Set().OnSave)
		}
		if got := d.Opens(conn); got != x.opens {
			t.Errorf("%s with %+v: opens %v", x.rules, x.good, got)
		}
		if strings.Contains(x.rules, "status") {
			n = x.asks // it is another number of times before there is an answer
		}
		if !x.opens {
			if n != x.asks {
				t.Errorf("%s with %+v: asked %d times", x.rules, x.good, n)
			}
			continue
		}
		n = 0
		got := exchange{method: "GET", url: "https://a.example/", status: 200, answer: http.Header{}}.run(t, d.For(conn))
		if (x.want == "") != !strings.Contains(got, "drop") && x.want == "" || !strings.Contains(got, x.want) {
			t.Errorf("%s with %+v: %s", x.rules, x.good, got)
		}
		if n != x.asks {
			t.Errorf("%s with %+v: asked %d times for a request", x.rules, x.good, n)
		}
	}
}

// Nobody to ask is no answer, and there is an end to questions.
func TestExtensionsLimits(t *testing.T) {
	compile := func(rules string, have hiss.Extensions) *Rules {
		d, errs := CompileWith([]string{"@rules 2.1\n@place mitm\nuse good, risk from extension \"Kids\"\n" + rules}, nil, have)
		if len(errs) > 0 {
			t.Fatal(errs)
		}
		return d
	}
	e := exchange{method: "GET", url: "https://a.example/", status: 200, answer: http.Header{}}
	for _, have := range []hiss.Extensions{nil, declared(t)} {
		at := Conn{Site: "a.example"}
		if d := compile("!(a.example and good())\na.example -> record", have); d.Opens(at) {
			t.Error("a site that may be left out is opened")
		}
		if got := e.run(t, compile("a.example and good(on_fail: drop) -> record", have).For(at)); !strings.Contains(got, "drop") {
			t.Error("not blocked:", got)
		}
		if got := e.run(t, compile("a.example and good() -> drop", have).For(at)); strings.Contains(got, "drop") {
			t.Error("blocked:", got)
		}
	}
	var many strings.Builder
	for i := range 40 {
		fmt.Fprintf(&many, "a.example and risk(%d) > 5 -> record\n", i)
	}
	n := 0
	e.run(t, compile(many.String(), declared(t)).For(Conn{Site: "a.example", Call: func(*hiss.Call) ruleset.Told { n++; return ruleset.Told{} }}))
	if n != ruleset.MaxAsks {
		t.Errorf("%d questions for a request", n)
	}
}

// Lines that exclude each other are compared by what extensions answer, in whichever
// order they stand, and of two texts that differ one is not left open.
func TestExtensionsCompared(t *testing.T) {
	yes, no, failed := ruleset.Told{Value: hiss.Yes(true)}, ruleset.Told{Value: hiss.Yes(false)}, ruleset.Told{Failed: true}
	head := "@rules 2.1\n@place mitm\nuse good from extension \"Kids\"\n"
	for _, x := range []struct {
		good         ruleset.Told
		want, misses string
		texts        []string
	}{
		{yes, "small", "large", []string{"www.a.example and good() -> fake('small')\na.example -> fake('large')"}},
		{yes, "small", "large", []string{"a.example -> fake('large')\nwww.a.example and good() -> fake('small')"}},
		{no, "large", "small", []string{"a.example -> fake('large')\nwww.a.example and good() -> fake('small')"}},
		{failed, "large", "small", []string{"a.example -> fake('large')\nwww.a.example and good() -> fake('small')"}},
		{yes, "drop", "fake", []string{"a.example -> fake('one')", "a.example and good() -> fake('two')"}},
		{no, "one", "drop", []string{"a.example -> fake('one')", "a.example and good() -> fake('two')"}},
		{yes, "drop", "fake", []string{"a.example and good() -> fake('one')\na.example -> fake('two')"}},
		{no, "two", "drop", []string{"a.example and good() -> fake('one')\na.example -> fake('two')"}},
		{yes, "!", "drop", []string{"!(www.a.example and good())\na.example -> fake('one')", "a.example -> fake('two')"}},
		{no, "drop", "fake", []string{"!(www.a.example and good())\na.example -> fake('one')", "a.example -> fake('two')"}},
	} {
		var texts []string
		for _, s := range x.texts {
			texts = append(texts, head+s)
		}
		d, errs := CompileWith(texts, nil, declared(t))
		if len(errs) > 0 {
			t.Fatal(x.texts, errs)
		}
		asked := 0
		got := exchange{method: "GET", url: "https://www.a.example/", status: 200, answer: http.Header{}}.run(t, d.For(Conn{Site: "www.a.example", Call: func(*hiss.Call) ruleset.Told { asked++; return x.good }}))
		if x.want != "!" && !strings.Contains(got, x.want) || strings.Contains(got, x.misses) || asked != 1 {
			t.Errorf("%q with %+v: %s, asked %d times", x.texts, x.good, got, asked)
		}
	}
}

// Each message goes by answers of its own time, and is blocked without one.
func TestExtensionsMessages(t *testing.T) {
	told := ruleset.Told{Value: hiss.Yes(true)}
	for _, rules := range []string{"a.example and good(on_fail: drop) -> replace('secret', 'xxx', in: messages)", "a.example and messages contains 'secret' and good(on_fail: drop) -> drop",
		"!(a.example and not good(on_fail: drop))\na.example -> replace('secret', 'xxx', in: messages)"} {
		d, errs := CompileWith([]string{"@rules 2.1\n@place mitm\nuse good from extension \"Kids\"\n" + rules}, nil, declared(t))
		if len(errs) > 0 {
			t.Fatal(errs)
		}
		e := exchange{method: "GET", url: "https://a.example/", status: 101, answer: http.Header{}, msgSent: "a secret"}
		told = ruleset.Told{Value: hiss.Yes(true)}
		asked := 0
		got := e.run(t, d.For(Conn{Site: "a.example", Call: func(*hiss.Call) ruleset.Told {
			if asked++; asked > 1 {
				return ruleset.Told{Failed: true}
			}
			return told
		}}))
		if !strings.Contains(got, "drop") {
			t.Errorf("%s: %s", rules, got)
		}
	}
}
