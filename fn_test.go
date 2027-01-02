package hiss

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFunctionHeads(t *testing.T) {
	const head = "@rules 2.2\n"
	for _, in := range []string{
		"fn quiet(time: duration = 10m) => drop(reply: pretend, for: renewed $time)\na.example -> quiet(1h)\nb.example -> quiet",
		"fn long(t: text) = length($t) > 3\na.example and long(protocol) -> drop", "fn big(n: number): condition = $n * 2 > 6\na.example and big(port) -> drop",
		"var v = true\nfn f(): condition = $v\na.example and f() -> drop",
		"fn quiet() =>\n  drop(reply: pretend)\na.example -> quiet",
		"fn below(name: site): site = **.$name\nbelow(a.example) -> drop",
		"fn shops(): site = (a.example|b.example)\nshops() -> drop",
		"fn home():site = a.example\nhome -> drop",
		"fn nap(): duration = 10m\na.example -> drop(for: renewed nap())",
		"fn word(): text = \"Home\"\na.example and network(word()) -> drop",
		"fn two(n: number): number = $n * 2\na.example and port == two(4) -> drop",
		"fn same(n: number): number = $n\na.example and port == same(4) -> drop",
		"fn at(n: number): address = 192.0.2.1\nat(1) -> drop",
		"fn open(p: number): condition = port == $p\na.example and open(80) -> drop",
		"fn one_of<T: text|number>(x: T, a: T, b: T): condition = $x == $a or $x == $b\nvar n = 1\na.example and one_of($n, 1, 2) -> drop",
		"fn one_of<T: text|number>(x: T, a: T, b: T): condition = $x == $a or $x == $b\na.example and one_of(1, 1, 2) -> drop",
		"fn first<T>(a: T, b: T): T = $a\nfirst(a.example, b.example) -> drop\na.example and port == first(1, 2) -> drop",
		"fn hide(a: text|number, b: site) = $b and network(\"A\")\nhide(1, a.example) -> drop\nhide(\"x\", a.example) -> drop",
		"fn f(s: site = a.example) = $s\nf() -> drop", "fn f(s: site[] = (a.example|b.example)) = $s\nf() -> drop",
		"fn to(s: site<>) => redirect($s)\na.example -> to(b.example else c.example)",
		"fn all<T: site|address>(a: T[]) = $a\nall(a.example|b.example) -> drop",
		"fn yes(): boolean = true\nvar n = false\na.example -> set($n, yes())",
	} {
		must(t, head+in, Connections)
		if in, want := strings.Replace(head, "2.2", "2.1", 1)+in, "came with version 2.2"; !strings.Contains(in, "fn f(s: site = ") && !strings.Contains(in, "fn f(s: site[]") {
			if _, errs := Compile(in, Connections); len(errs) == 0 || !strings.Contains(errs[0].Error(), want) {
				t.Errorf("%s: %v", in, errs)
			}
		}
		if once := Format(head + in); Format(once) != once || len(Check(once, Connections)) > 0 {
			t.Errorf("%s", once)
		}
	}
	for in, want := range map[string]string{
		"fn quiet() = -> drop\na.example -> quiet":                                       "write => in front",
		"fn f(): site = a.example|10.0.0.1\na.example":                                   "gives a site, and this is a address",
		"fn f(): address = 10.0.0.1|a.example\na.example":                                "gives a address, and this is a site",
		"fn f(): address = AS1\na.example":                                               "gives a address",
		"fn f(a: text) = $a == none\na.example":                                          "this is a word",
		"a.example => drop":                                                              "=> goes in a fn",
		"a.example and port => 443":                                                      "=> goes in a fn",
		"const a => drop":                                                                "actions go in a fn",
		"fn f(): text = a.example\na.example":                                            "says that it gives a text, and this is a site",
		"fn f(): site = 1\na.example":                                                    "goes here, not a value",
		"fn f(): site = port == 1\na.example":                                            "says that it gives a site, and this is a condition",
		"fn f(): number = 10m\na.example":                                                "says that it gives a number, and this is a duration",
		"fn f(): condition = 1\na.example":                                               "condition",
		"fn f(): text => drop\na.example":                                                "nothing comes out",
		"fn f(): text[] = \"a\"\na.example":                                              "one type goes here",
		"fn f(): foo = \"a\"\na.example":                                                 "say what",
		"fn f<T>(): site = a.example\na.example":                                         "no parameter is a T",
		"fn f<T, T>(a: T) = $a\na.example":                                               "already something called T",
		"fn f<t>(a: t) = $a\na.example":                                                  "capital letter",
		"fn f<T: foo>(a: T) = $a\na.example":                                             "there is no type",
		"fn f(a: T) = $a\na.example":                                                     "say that T is a type",
		"fn f<T>(a: T|text) = $a\na.example":                                             "T stands by itself",
		"fn f<T>(a: T) = $a\nf(a.example)":                                               "goes here, not a value",
		"fn f<T: text|number>(a: T, b: T) = $a == $b\na.example and f(1, \"b\") -> drop": "T is a number here",
		"fn f<T>(a: T, b: T): text = $a\na.example":                                      "says that it gives a text, and this is a",
		"fn f<T: text|number>(a: T) = $a == 1\na.example":                                "this is a number",
		"fn f<A, B, C>(a: A, b: B, c: C) = port == 1\na.example":                         "more than 100 ways",
		"fn f(a: text|number) = a.example\nf(a.example) -> drop":                         "a text or number goes here",
		"fn f(a: text|text) = a.example\nf(1) -> drop":                                   "text stands there twice",
		"fn f<T: text|number>(a: T) = port == 1\na.example and f<text>(\"a\") -> drop":   "",
		"fn f(a: number, b: number) = $a == $b\na.example and f(1, 2) -> drop":           "can never be",
	} {
		_, errs := Compile(head+in, Connections)
		if len(errs) == 0 || !strings.Contains(errs[0].Error(), want) {
			t.Errorf("%s: %v, not %s", in, errs, want)
		}
	}
}

// Functions that call each other many times with many types are refused in little time.
func TestFunctionsTried(t *testing.T) {
	var b strings.Builder
	b.WriteString("@rules 2.2\nfn f0<A, B>(a: A, b: B): A = $a\n")
	for i := 1; i < 8; i++ {
		f, g := "f"+strconv.Itoa(i), "f"+strconv.Itoa(i-1)
		b.WriteString("fn " + f + "<A, B>(a: A, b: B): A = " + g + "(" + g + "($a, $b), " + g + "($a, $b))\n")
	}
	for i := range 50 {
		b.WriteString("fn g" + strconv.Itoa(i) + "<A, B>(a: A, b: B): A = f6($a, $b)\n")
	}
	refused := func(src string) {
		t.Helper()
		at := time.Now()
		_, errs := Compile(src, Connections)
		if len(errs) != 1 || !strings.Contains(errs[0].Error(), "too often") || time.Since(at) > 5*time.Second {
			t.Error(len(errs), errs, time.Since(at))
		}
		t.Log(time.Since(at))
	}
	refused(b.String())
	// The same in the rules,
	b.Reset()
	b.WriteString("@rules 2.2\nfn f0(a: number, b: number, c: number, d: number, e: number): number = $a\n")
	for i := 1; i < 6; i++ {
		one := "f" + strconv.Itoa(i-1) + "($a, $b, $c, $d, $e)"
		b.WriteString("fn f" + strconv.Itoa(i) + "(a: number, b: number, c: number, d: number, e: number): number = f" + strconv.Itoa(i-1) + "(" + strings.Repeat(one+", ", 4) + one + ")\n")
	}
	chain := strings.TrimPrefix(b.String(), "@rules 2.2\n")
	for i := range 500 {
		b.WriteString("a" + strconv.Itoa(i) + ".example and port == f5(1, 1, 1, 1, 1) -> drop\n")
	}
	refused(b.String())
	// told of once where they are of the other place,
	b.Reset()
	b.WriteString("@rules 2.2\n" + chain)
	for i := range 50 {
		b.WriteString("const c" + strconv.Itoa(i) + " = f5(1, 1, 1, 1, 1)\n")
	}
	refused(b.String())
	if _, errs := Compile(b.String(), Interception); len(errs) != 1 {
		t.Error(len(errs), errs)
	}
	// and with a long list.
	b.Reset()
	b.WriteString("@rules 2.2\nconst l = (0" + strings.Repeat("|7", 999) + ")\n")
	for i := range 600 {
		b.WriteString("fn g" + strconv.Itoa(i) + "<A, B>(a: A, b: B) = port in $l\n")
	}
	refused(b.String())
	// What was good in an older version stays so.
	b.Reset()
	b.WriteString("@rules 2\nfn f0(a: number) = port == $a\n")
	for i := 1; i < 15; i++ {
		b.WriteString("fn f" + strconv.Itoa(i) + "(a: number) = f" + strconv.Itoa(i-1) + "($a) or f" + strconv.Itoa(i-1) + "($a)\n")
	}
	if _, errs := Compile(b.String(), Connections); len(errs) > 0 {
		t.Error(errs)
	}
}
