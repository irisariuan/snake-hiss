package interception_test

import (
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	. "github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// Two changes that look for a variable go together only if it is proven that it makes no
// difference which one comes first.
func TestProofs(t *testing.T) {
	two := "a.example -> replace(\"$v\", 'x'), replace(\"$w\", 'y')"
	for _, x := range []struct{ rules, want string }{ // want: what the refusal says, "": it is taken
		{"var v = 'a'\nvar w = 'b'\n" + two, ""},
		{"var v = 'a'\nvar w = 'a'\n" + two, "which one is made first"},
		{"var v = 'a'\nvar w = 'bab'\n" + two, "which one is made first"},
		{"var v = 'a'\nvar w = 'b'\na.example/x -> set($w, 'A')\n" + two, "which one is made first"},
		{"var v = 'a'\nvar w = 'b'\na.example/x -> set($w, 'c')\n" + two, ""},
		{"var v = 'a'\nvar w = 'b'\na.example/x -> set($w, 'c'), set($v, 'd')\n" + two, ""},
		{"var v = 'a'\nvar w = ''\n" + two, ""}, // an empty one finds nothing
		// From outside.
		{"var v = 'a'\nvar w = 'b'\na.example/x -> set($w, \"$path\")\n" + two, "$w is, and line 3 gives it"},
		{"var v = 'a'\nvar w = 'b'\na.example/x -> set($w, param('q'))\n" + two, "$w is, and line 3 gives it"},
		{"var v = 'a'\nvar w = 'b'\nvar u = 'c'\na.example/x -> set($u, param('q'))\na.example/y -> set($w, $u)\n" + two, "$w is, and line 4 gives it"},
		{"a.example -> replace(\"$path\", 'x'), replace('b', 'y')", "$path is, and it can be anything"},
		{"a.example -> replace(\"$path\", 'x')\n~exam -> replace('b', 'y')", "$path is, and it can be anything"},
		{"a.example -> replace(\"$path\", 'x'), replace('b', 'x')", ""},
		// A then waits for one of them.
		{"var v = 'b'\na.example -> replace('b', 'x', in: response_body) then record\n~exam -> replace(\"$v\", 'x', in: response_body)", "which one is made first"},
		{"var v = 'c'\na.example -> replace('b', 'x', in: response_body) then record\n~exam -> replace(\"$v\", 'x', in: response_body)", ""},
		{"a.example -> replace('b', 'x', in: response_body) then record\n~exam -> replace(\"$path\", 'x', in: response_body)", "$path is, and it can be anything"},
		{"a.example -> remove('b', in: response_body) then record\n~exam -> remove(\"$path\", in: response_body)", "$path is, and it can be anything"},
		// Capital letters are other ones in a variable.
		{"var v = 'a'\nvar w = 'c'\na.example and ($v == 'a' or $w == 'b') -> replace('q', 'x')\na.example and $v == 'A' -> replace('q', 'y')", ""},
		{"var v = 'a'\nvar w = 'c'\na.example and $v == 'A' -> replace('q', 'y')\na.example and ($v == 'a' or $w == 'b') -> replace('q', 'x')", ""},
		// From another variable.
		{"var v = 'a'\nvar w = 'b'\nvar u = 'c'\na.example/y -> set($w, $u)\n" + two, ""},
		{"var v = 'a'\nvar w = 'b'\nvar u = 'c'\na.example/x -> set($u, 'a')\na.example/y -> set($w, $u)\n" + two, "which one is made first"},
		// The same one in both.
		{"var v = 'a'\na.example/x -> set($v, 'b')\na.example -> replace(\"1$v\", 'x'), replace(\"2$v\", 'y')", ""},
		{"var v = 'a'\na.example/x -> set($v, '1')\na.example -> replace(\"1$v\", 'x'), replace(\"2$v\", 'y')", "which one is made first"},
		// A condition rules it out.
		{"var v = 'a'\nvar w = 'b'\na.example/x -> set($w, 'a')\na.example and $w != 'a' -> replace(\"$v\", 'x'), replace(\"$w\", 'y')", ""},
		{"var v = 'a'\nvar w = 'b'\na.example/x -> set($w, 'a')\na.example and $w != 'a' -> replace(\"$v\", 'x')\n~exam -> replace(\"$w\", 'y')", ""},
		{"var v = 'a'\nvar w = 'b'\na.example/x -> set($w, 'a')\nif $w == 'b' {\na.example -> replace(\"$v\", 'x'), replace(\"$w\", 'y')\n}", ""},
		{"var v = 'a'\nvar w = 'b'\na.example/x -> set($w, 'a'), set($v, 'b')\na.example and (($v == 'a' and $w == 'b') or ($v == 'b' and $w == 'a')) -> replace(\"$v\", 'x'), replace(\"$w\", 'y')", ""},
		{"var v = 'a'\nvar w = 'b'\na.example/x -> set($w, 'a'), set($v, 'b')\na.example and ($v == 'a' or $w == 'a') -> replace(\"$v\", 'x'), replace(\"$w\", 'y')", "which one is made first"},
		// A set that never counts.
		{"var v = 'a'\nvar w = 'b'\nvar m = 'off'\na.example and $m == 'on' -> set($w, 'a')\n" + two, ""},
		{"var v = 'a'\nvar w = 'b'\nvar m = 'off'\na.example and $m == 'on' -> set($w, 'a')\na.example/x -> set($m, 'on')\n" + two, "which one is made first"},
		{"var v = 'a'\nvar w = 'b'\nvar m = 'off'\na.example and $m == 'on' -> set($w, 'a'), set($m, 'on')\n" + two, ""},
		{"var v = 'a'\nvar w = 'b'\nvar m = false\na.example and $m -> set($w, 'a')\n" + two, ""},
		{"var v = 'a'\nvar w = 'b'\nvar m = false\na.example and not $m -> set($w, 'a')\n" + two, "which one is made first"},
		{"var v = 'a'\nvar w = 'b'\nvar m = false\na.example and $m -> set($w, 'a')\na.example/x -> set($m, not $m)\n" + two, "which one is made first"},
		{"var v = 'a'\nvar w = 'b'\nvar m = 1\na.example and $m > 3 -> set($w, 'a')\na.example/x -> set($m, 3)\n" + two, ""},
		{"var v = 'a'\nvar w = 'b'\nvar m = 1\na.example and $m > 3 -> set($w, 'a')\na.example/x -> set($m, 4)\n" + two, "which one is made first"},
		// A variable keeps its value for other connections.
		{"var v = 'a'\nvar w = 'b'\na.example and port == 443 -> set($w, 'a')\na.example and port == 80 -> replace(\"$v\", 'x'), replace(\"$w\", 'y')", "which one is made first"},
		// Lines that never meet, also because of it.
		{"var m = 'off'\na.example and $m == 'on' -> replace('a', 'x')\na.example -> replace('a', 'y')", ""},
		{"var m = 'off'\na.example/x -> set($m, 'on')\na.example and $m == 'on' -> replace('a', 'x')\na.example -> replace('a', 'y')", "which one is made first"},
		{"var m = false\na.example/x -> set($m, true)\na.example and $m -> replace('a', 'x')\na.example and not $m -> replace('a', 'y')", ""},
		{"var m = 'off'\na.example and $m == 'on' -> fake('1')\na.example -> fake('2')", ""},
		{"var m = 'off'\na.example/x -> set($m, 'on')\na.example and $m == 'on' -> fake('1')\na.example -> fake('2')", "say different things"},
		// Fields.
		{"var f = 'a.b'\na.example -> set_field(\"$f\", 1, in: response), set_field('c', 2, in: response)", ""},
		{"var f = 'a.b'\na.example -> set_field(\"$f\", 1, in: response), set_field('a', 2, in: response)", "which one is made first"},
		{"a.example -> append(\"$path\"), replace('a', 'x')", ""},
	} {
		_, errs := Compile(x.rules, nil)
		switch {
		case len(errs) > 0 != (x.want != ""):
			t.Errorf("%s\n%v", x.rules, errs)
		case x.want != "" && !strings.Contains(errs[0].Error(), x.want):
			t.Errorf("%s\n%v\nwant %s", x.rules, errs[0], x.want)
		}
	}
	// What the rules of the policy do with it counts too.
	for set, taken := range map[string]bool{"set($w, 'c')": true, "set($w, 'a')": false, "two()": false, "to('c')": false} {
		src := "@rules 2.1\nvar v = 'a'\nvar w = 'b'\nfn two() = -> set($w, 'a')\nfn to(x: text) = -> set($w, $x)\nb.example -> " + set + "\n@place mitm {\n" + two + "\n}"
		if _, errs := Compile(src, nil); (len(errs) == 0) != taken {
			t.Errorf("%s: %v", set, errs)
		}
	}
}

// What a variable was set to before a change of the rules counts only if they can still give it.
func TestProofsKept(t *testing.T) {
	c := Conn{Site: "a.example", Sessions: ruleset.NewSessions()}
	see := "\na.example/see -> set_header('X-See', \"$v\", in: request)"
	at := func(rules, path string) string {
		return (exchange{method: "GET", url: "https://a.example" + path, status: 200}).run(t, compiled(t, "var v = 'one'\n"+rules+see).For(c))
	}
	at("a.example/x -> set($v, 'two')", "/x")
	for _, x := range [][2]string{{"a.example/x -> set($v, 'two')", "two"}, {"a.example/x -> set($v, 'three')", "one"}, {"a.example/x -> set($v, param('q'))", "two"}} {
		if got := at(x[0], "/see"); !strings.Contains(got, "x-see: "+x[1]+";") {
			t.Errorf("%s: %s", x[0], got)
		}
	}
}

var raced bool // by go test -race

// There are limits, they are reached soon, and the message says so.
func TestProofsLimits(t *testing.T) {
	lines := func(n int, f string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(strings.ReplaceAll(strings.ReplaceAll(f, "#+", fmt.Sprint(i+1)), "#", fmt.Sprint(i)) + "\n")
		}
		return b.String()
	}
	const much, taken, any = "there is too much", "", "-"
	for name, x := range map[string]struct{ rules, want string }{
		"values":  {"var v = 'q'\n" + lines(255, "a.example/# -> set($v, '<#>')") + "a.example -> replace(\"$v\", 'x'), replace('b', 'y')", taken},
		"values2": {"@rules 2.1\nvar v = 'q'\n" + lines(200, "a.example/# -> set($v, '<#>')") + "@place mitm {\n" + lines(100, "a.example/# -> set($v, '>#<')") + "a.example -> replace(\"$v\", 'x'), replace('b', 'y')\n}", much},
		"ways": {lines(3, "var v# = 'q'") + lines(20, "a.example/# -> set($v0, '#'), set($v1, '#'), set($v2, '#')") +
			"a.example -> replace(\"$v0$v1$v2\", 'x'), replace('b', 'y')", much},
		"lines":      {"var v = 'q'\na.example/0 -> set($v, 'q0')\n" + lines(200, "a.example -> replace(\"=#z$v;\", 'r#')"), taken},
		"conditions": {"var v = 'q'\na.example/0 -> set($v, 'q0')\n" + lines(200, "a.example and $v != 'x#' -> replace(\"=#z$v;\", 'r#')"), taken},
		"letters":    {"var v = '" + strings.Repeat("v", 2000) + "'\n" + lines(80, "a.example -> replace(\"<#z"+strings.Repeat("$v", 200)+"\", 'r#')"), much},
		"value":      {"var v = '" + strings.Repeat("v", 100_000) + "'\na.example -> replace(\"1$v$v\", 'x'), replace(\"2$v$v\", 'y')", much},
		"longer":     {"var u = 0\nvar v = '" + strings.Repeat("v", 900_000) + "'\n" + lines(250, "a.example and $u != #+ -> replace(\"=#z$v;\", 'r#')"), much},
		"many":       {"var v = 'q'\n" + lines(50, "a.example/# -> set($v, 'q#')") + lines(200, "a.example -> "+strings.TrimSuffix(strings.Repeat("replace(\"=#z$v;\", 'r#'), ", 9), ", ")), any},
		"path":       {lines(200, "a.example -> "+strings.TrimSuffix(strings.Repeat("replace(\"=#z$path;\", 'r#'), ", 9), ", ")), any},
		"chain":      {lines(2001, "var v# = 'q#'") + "a.example -> " + strings.ReplaceAll(strings.TrimSuffix(lines(2000, "set($v#, $v#+),"), ",\n"), "\n", " ") + "\na.example -> replace(\"$v0\", 'x'), replace('b', 'y')", any},
	} {
		if raced && slices.Contains([]string{"letters", "many", "chain"}, name) {
			continue // these take 20 times as long then
		}
		began := time.Now()
		_, errs := Compile(x.rules, nil)
		if took := time.Since(began); took > 10*time.Second {
			t.Error(name, took)
		}
		if x.want != any && len(errs) > 0 != (x.want != taken) || x.want == much && !strings.Contains(errs[0].Error(), much) {
			t.Error(name, len(errs), fmt.Sprintf("%.300v", errs))
		}
	}
}

// What the documents show is taken.
func TestExamples(t *testing.T) {
	src, err := os.ReadFile("../LANGUAGE.md")
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Split(string(src), "```\n@rules 2.1\n")[1:]
	if len(all) < 5 {
		t.Error(len(all))
	}
	for _, x := range all {
		x, _, _ = strings.Cut(x, "```")
		if _, errs := Compile("@rules 2.1\n"+x, nil); len(errs) > 0 {
			t.Errorf("%s\n%v", x, errs)
		}
	}
}

// What was proven is so: whatever comes, in whichever order the lines stand, the same is made.
func TestProofsHold(t *testing.T) {
	r := rand.New(rand.NewPCG(11, 4))
	one := func(s ...string) string { return s[r.IntN(len(s))] }
	cond := func() string {
		return one("", "", " and $v == 'a'", " and $w != 'b'", " and $m", " and not $m", " and ($v == 'a' or $w == 'b')", " and method == POST", " and $v in ['a', 'c']")
	}
	setter := func() string {
		return "a.example" + one("/1", "/2", "") + cond() + " -> set(" + one("$v, 'a'", "$v, 'b'", "$v, 'c'", "$w, 'b'", "$w, 'ab'", "$w, 'd'", "$w, $v", "$v, $w", "$m, true", "$m, not $m", "$w, param('q')") + ")"
	}
	change := func() string {
		return one("a.example", "~exam") + cond() + " -> replace(" + one(`"$v"`, `"$w"`, `"$v"`, "'a'", "'b'", `"$v$w"`) + ", '" + one("x", "b", "y") + "')"
	}
	paths := []string{"/1", "/2", "/3?q=a", "/1?q=b"}
	taken := 0
	for range 1500 {
		head := "var v = 'a'\nvar w = 'b'\nvar m = false\n"
		lines := []string{setter(), setter(), change(), change(), change()}
		mixed := []string{lines[4], lines[1], lines[3], lines[0], lines[2]}
		d, errs := Compile(head+strings.Join(lines, "\n"), nil)
		o, errs2 := Compile(head+strings.Join(mixed, "\n"), nil)
		if (len(errs) == 0) != (len(errs2) == 0) {
			t.Fatalf("only one is taken: %v %v\n%s", errs, errs2, strings.Join(lines, "\n"))
		}
		if len(errs) > 0 {
			continue
		}
		taken++
		x, y := Conn{Site: "a.example", Sessions: ruleset.NewSessions()}, Conn{Site: "a.example", Sessions: ruleset.NewSessions()}
		for range 6 {
			e := exchange{method: one("GET", "POST"), url: "https://a.example" + one(paths...), status: 200, got: "a b ab c d abd"}
			if a, b := e.run(t, d.For(x)), e.run(t, o.For(y)); a != b {
				t.Fatalf("%s\n%s\n%s", strings.Join(lines, "\n"), a, b)
			}
		}
	}
	if taken < 300 {
		t.Error(taken)
	}
}
