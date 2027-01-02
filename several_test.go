package hiss

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

func TestSeveralSigns(t *testing.T) {
	for in, want := range map[string]string{
		"a.example|b.example -> drop":                                                 "connect: a.example|b.example -> drop",
		"a.example|b.example and port == 443 -> drop":                                 "connect: (a.example|b.example) and port == 443 -> drop",
		"not a.example|=nas and port == 443 -> drop":                                  "connect: not (a.example|=nas) and port == 443 -> drop",
		"(a.example|10.0.0.0/8|AS1|~ads) -> drop":                                     "connect: a.example|10.0.0.0/8|AS1|~ads -> drop",
		"(www|api).a.example|b.example -> drop":                                       "connect: www.a.example|api.a.example|b.example -> drop",
		"const s = (a.example|b.example)\n($s|c.example) -> drop":                     "connect: a.example|b.example|c.example -> drop",
		"const p = (80|443)\na.example and port == $p|8080 -> drop":                   "connect: a.example and port in (80|443|8080) -> drop",
		"const d = sat|sun\na.example and weekday == $d -> drop":                      "connect: a.example and weekday in (sat|sun) -> drop",
		"a.example and port != (80|443) -> drop":                                      "connect: a.example and not port in (80|443) -> drop",
		"a.example and port in (80|(8000..9000|443)) -> drop":                         "connect: a.example and port in (80|8000..9000|443) -> drop",
		"const p = 80\na.example and port in $p -> drop":                              "connect: a.example and port == 80 -> drop",
		"fn f(n: number) = a.example and $n in (1|2)\nf(1) -> drop":                   "connect: a.example and () -> drop",
		"fn f(s: site) = $s|b.example\nf(a.example) -> drop":                          "connect: a.example|b.example -> drop",
		"fn f(n: number[]) = port == $n and $n != 80\na.example and f(443) -> drop":   "connect: a.example and (port == 443 and ()) -> drop",
		"a.example or app('x') -> drop":                                               `connect: a.example or app("x") -> drop`,
		"fn f(a: condition, b: condition) = $a or $b\nf(a.example,b.example) -> drop": "connect: a.example or b.example -> drop",
		"var m = a\na.example and $m == (b|port) -> drop":                             "connect: a.example and $m in (b|port) -> drop",
		"a.example |\nb.example\n|c.example -> drop":                                  "connect: a.example|b.example|c.example -> drop",
	} {
		s := must(t, in, Connections)
		if got := ruleText(s.Rules[0]); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	for in, want := range map[string]string{
		"a.example or b.example -> drop":                                                          "between sites goes |",
		"a.example or app('x') or 10.0.0.1 -> drop":                                               "between sites goes |",
		"const s = a.example\n$s or b.example -> drop":                                            "between sites goes |",
		"fn f(s: site) = $s or b.example":                                                         "between sites goes |",
		"fn g() = a.example\ng or b.example -> drop":                                              "between sites goes |",
		"on lookup(a.example or b.example) -> drop(for: 1m)":                                      "between sites goes |",
		"if a.example or b.example {\nport == 1 -> drop\n}":                                       "between sites goes |",
		"(a.example|app('x')) -> drop":                                                            "| joins sites",
		"a.example and port in [80, 443] -> drop":                                                 "[ ] is all of these",
		"const p = [80, 443]\na.example and port in $p -> drop":                                   "[ ] is all of these",
		"a.example and port == (80|90..99) -> drop":                                               "a range goes with in",
		"a.example and port > (80|90) -> drop":                                                    "one value goes here",
		"a.example and port in 80 -> drop":                                                        "several values or a range",
		"a.example and port == (80|*a) -> drop":                                                   "quotation marks",
		"const p = (80|443)\n$p -> drop":                                                          "a site or a condition",
		"a.example, b.example and port == 443 -> drop":                                            "read in two ways",
		"a.example and port == 443, b.example -> drop":                                            "read in two ways",
		"on time(08:00), on time(09:00) and weekday == fri -> turn_on('x')":                       "on time(08:00), (on time(22:00)",
		"a.example" + strings.Repeat("|b.example", maxSome) + " -> drop":                          "more than 1000",
		"fn f(n: number[]) = port != $n\na.example and f(80|443) -> drop":                         "write == here",
		"var v = 'x'\nfn f(n: text[]) = $v != \"x$n\"\na.example and f('a'|'b') -> drop": "write == here",
		"a.example b.example":                                                                     "have | between them",
		"(on time(08:00) and weekday == fri -> turn_on('x')":                                      "a ) is missing",
	} {
		if _, errs := Compile(in, Connections); len(errs) == 0 || !strings.Contains(errs[0].Error(), want) {
			t.Errorf("%q: %v", in, errs)
		}
	}
	s := must(t, "a.example|b.example|c.example, (on lookup(a.example) and time > 08:00) -> drop(for: 1m)", Connections)
	if len(s.Rules) != 2 || s.Rules[1].Trigger != "lookup" {
		t.Error(s.Rules)
	}
	must(t, "a.example"+strings.Repeat("|b.example", maxSome-1)+" -> drop", Connections)
	m := must(t, "@place mitm\na.example and param('q') contains ('x'|'y') and param('r') matches ('1*'|/2+/) -> fake('x', header: ['A: 1', 'B: 2'])", Interception)
	if got := ruleText(m.Rules[0]); !strings.Contains(got, `(param("q") contains "x" or param("q") contains "y")`) || !strings.Contains(got, "or param(\"r\") matches /2+/") {
		t.Error(got)
	}
	// In 2.1 all of it stays as it was.
	for _, in := range []string{"a.example or b.example -> drop", "a.example and port in [80, 443] -> drop", "a.example, b.example and port == 443 -> drop"} {
		must(t, "@rules 2.1\n"+in, Connections)
	}
}

func TestSeveralTyped(t *testing.T) {
	for src, want := range map[string]string{
		"a.example and weekday == (":     "mon tue wed thu fri sat sun",
		"a.example and weekday in (sat|": "mon tue wed thu fri sat sun",
		"a.example and weekday == sat|s": "sat sun",
	} {
		var got []string
		for _, i := range Complete(src, len(src), Connections, Known{}).Items {
			got = append(got, i.Text)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %s", src, got)
		}
	}
	src := "const p = (x|y)\na.example|b.example and port in (80|1..2) and (c.example|d.example) -> drop"
	of := map[string]string{}
	for _, s := range Spans(src, Connections) {
		of[src[s.Start:s.End]] = s.Kind
	}
	for text, kind := range map[string]string{"x": SpanValue, "y": SpanValue, "b.example": SpanSite, "80": SpanValue, "1..2": SpanValue, "c.example": SpanSite, "d.example": SpanSite} {
		if of[text] != kind {
			t.Errorf("%s: %s", text, of[text])
		}
	}
}

func TestUpgradeSeveral(t *testing.T) {
	for in, want := range map[string]string{
		"a.example and port in [80, 443] -> drop":                                                                           "a.example and port in (80|443) -> drop",
		"a.example and port in [80] and port in [1..99] -> drop":                                                            "a.example and port == 80 and port in 1..99 -> drop",
		"const p = [80, 443,]\nconst q = [80]\na.example and port in $p and port in $q -> drop":                             "const p = (80|443)\nconst q = 80\na.example and port in $p and port in $q -> drop",
		"const p = 80\nconst q = [$p, 443]\na.example and port in [$p] and port in $q -> drop":                              "const p = 80\nconst q = ($p|443)\na.example and port in $p and port in $q -> drop",
		"@place mitm\na.example and status in [1, 2] -> fake('x', header: ['A: 1', 'B: 2'])":                                "@place mitm\na.example and status in (1|2) -> fake('x', header: ['A: 1', 'B: 2'])",
		"(a.example or b.example) and port == 1 -> drop":                                                                    "(a.example|b.example) and port == 1 -> drop",
		"a.example or app('X') or b.example or ~c -> drop":                                                                  "a.example|b.example|~c or app('X') -> drop",
		"a.example # one\n or b.example # two\n -> drop":                                                                    "a.example  # one\n  |b.example  # two\n  -> drop",
		"a.example or # one\n app('X') or # two\n b.example -> drop":                                                        "a.example|  # two\n  b.example or  # one\n  app('X') -> drop",
		"a.example and port == 1, b.example -> drop":                                                                        "(a.example and port == 1), b.example -> drop",
		"a.example, (b.example and port == 1) -> drop":                                                                      "a.example, (b.example and port == 1) -> drop",
		"on time(08:00), on time(09:00) and weekday in [sat, sun] -> turn_on('X')":                                          "on time(08:00), (on time(09:00) and weekday in (sat|sun)) -> turn_on('X')",
		"fn length(a: site, b: condition) = $a or $b or c.example\nlength(a.example, app('x'))":                             "fn my_length(a: site, b: condition) = $a|c.example or $b\nmy_length(a.example, app('x'))",
		"if a.example or b.example {\n  port in [1, 2] -> drop\n} else {\n  c.example or d.example\n}":                      "if a.example|b.example {\n  port in (1|2) -> drop\n} else {\n  c.example|d.example\n}",
		"!a.example or app('x') or b.example\nc.example -> route, prioritize(3)":                                            "a.example|b.example or app('x') -> exclude, prioritize(3)\nc.example                       -> route, prioritize(3)",
		"a.example and port in [ # only\n80,\n] -> drop":                                                                    "a.example and port == (  # only\n  80\n) -> drop",
		"a.example and port in [\n80..90 # only\n] -> drop":                                                                 "a.example and port in (\n  80..90  # only\n) -> drop",
		"if a.example or # c\napp('x') or b.example {\nport == 1 -> drop\n}":                                                "if a.example|b.example or  # c\n  app('x') {\n  port == 1 -> drop\n}",
		"a.example or app('x') # c\n or b.example, c.example -> drop":                                                       "(a.example|b.example or app('x')  # c\n), c.example -> drop",
		"a.example or app('x'| # c\n'y') or b.example, c.example -> drop":                                                   "a.example|b.example or app('x'|  # c\n  'y'), c.example -> drop",
		"@place mitm {\n  local var n = '1'\n  a.example -> set($n, '2')\n  b.example or $n == '2' or c.example -> drop\n}": "@place mitm {\n  local var n = '1'\n  a.example                        -> set($n, '2')\n  b.example|c.example or $n == '2' -> drop\n}",
		"const w = a.example or app('x')\n$w or c.example -> drop":                                                          "const w = a.example or app('x')\n$w or c.example -> drop",
		"var port_ = 1\nvar n = 1\nb.example and $n in [1, 2] -> set($n, 3)":                                                "var port_ = 1\nvar n = 1\nb.example and $n in (1|2) -> set($n, 3)",
	} {
		u := Upgrade22("@rules 2.1\n" + in)
		if got := strings.TrimSpace(strings.TrimPrefix(u.Text, "@rules 2.2\n")); got != want || slices.ContainsFunc(u.Notes, func(n UpgradeNote) bool { return n.Lost }) {
			t.Errorf("%s:\n%s\n%v", in, got, u.Notes)
		}
	}
	u := Upgrade22("@rules 2.1\na.example and port in [1" + strings.Repeat(", 2", maxSome) + "] -> drop")
	if len(u.Notes) == 0 || !u.Notes[0].Lost {
		t.Error("a list that is too long")
	}
}

// Any text of 2.1 has a form in 2.2, and decides the same there.
func TestUpgradeSeveralTried(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 9))
	one := func(list ...string) string { return list[r.IntN(len(list))] }
	var cond func(deep int) string
	cond = func(deep int) string {
		if deep == 0 || r.IntN(3) == 0 {
			return one("a.example", "b.example", "(a|www).b.example", "$s", "$t", "f(a.example)", "10.0.0.1", "port == 443", "port in [80, 443]", "port in [443]", "port in $p", "port in [$n, 80..90]", "app('x'|'y')", "connected(a.example or b.example)", "$v in ['a', 'b']", "true == $w")
		}
		if r.IntN(5) == 0 {
			return "not (" + cond(deep-1) + ")"
		}
		op, parts := one(" and ", " or ", " or "), []string{}
		for range 2 + r.IntN(3) {
			parts = append(parts, "("+cond(deep-1)+")")
			if k := len(parts) - 1; r.IntN(2) == 0 && !strings.Contains(parts[k], " ") {
				parts[k] = strings.Trim(parts[k], "()")
			}
		}
		return strings.Join(parts, op)
	}
	tried := 0
	for range 3000 {
		src := "@rules 2.1\nconst s = a.example or c.example\nconst t = $s or port == 22\nconst n = 80\nconst p = [$n, 443]\nvar v = 'a'\nvar w = true\nfn f(x: site) = $x or d.example\n"
		for range 1 + r.IntN(3) {
			src += cond(2)
			for range r.IntN(3) {
				src += ", " + cond(1)
			}
			src += " -> " + one("drop", "route", "redirect(x.example)") + "\n"
		}
		old, errs := Compile(src, Connections)
		if len(errs) > 0 {
			continue
		}
		u := Upgrade22(src)
		if strings.Contains(fmt.Sprint(u.Notes), "says something else about the same") {
			continue // port in [443] is port == 443 now, and another line has that
		}
		if slices.ContainsFunc(u.Notes, func(n UpgradeNote) bool { return n.Lost }) {
			t.Fatalf("%s\n%s\n%v", src, u.Text, u.Notes)
		}
		now := must(t, u.Text, Connections)
		tried++
		for range 20 {
			c := &Case{Names: []string{one("a.example", "x.b.example", "c.example", "d.example", "e.test")}, Var: func(name string) (Value, bool) {
				if name == "w" {
					return Yes(true), true
				}
				return Value{Kind: Text, Text: one("a", "c")}, false
			}}
			port := []float64{22, 80, 85, 443, 1, -1}[r.IntN(6)]
			app := r.IntN(3)
			c.Ask = func(name string, _ map[string]*Node) (Value, bool) {
				if name == "port" {
					return Value{Kind: Number, Num: port}, port > 0
				}
				return Yes(app == 1), app < 2
			}
			a, b := old.Decide(c), now.Decide(c)
			if x, y := fmt.Sprint(says(a), a.Sure()), fmt.Sprint(says(b), b.Sure()); x != y {
				t.Fatalf("%s\n%s\n%v port %v: %s and %s", src, u.Text, c.Names, port, x, y)
			}
		}
	}
	if tried < 500 {
		t.Error(tried)
	}
}
