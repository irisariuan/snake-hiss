package hiss

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLoops(t *testing.T) {
	for src, want := range map[string]string{
		"fn a() = a()\na() -> drop": "a -> a",
		"fn a(s: site) = b($s)\nfn b(s: site) = a($s)\na(x.example) -> drop\nb(y.example) -> drop":        "a -> b -> a",
		"fn a() = b or x.example\nfn b() = a\na -> drop":                                                  "a -> b -> a",
		"const a = $b\nconst b = $c\nconst c = $a\nconst d = $a\n$d -> drop":                              "a -> b -> c -> a",
		"const a = \"x$b\"\nconst b = \"y${a}\"\napp($a) -> drop":                                         "a -> b -> a",
		"const a = x$a.example\n$a -> drop":                                                               "a -> a",
		"fn a() = -> b()\nfn b() = -> a()\nx.example -> a()":                                              "a -> b -> a",
		"const a = (x.example|f($a))\nfn f(s: site) = $s\n$a -> drop":                                     "",
		"fn a() = app(a)\na() -> drop":                                                                    "",
		"const a = a\napp($a) -> drop":                                                                    "",
		"const a = x.example\nfn f(s: site = $a) = $s\nf() -> drop\nf($a) -> drop":                        "",
		"fn a() = b() or b()\nfn b() = c() or c()\nfn c() = x.example\na() -> drop":                       "",
		"@place policy {\nlocal const a = y.example\n}\n@place mitm {\nlocal const a = $a\n$a -> drop\n}": "a -> a",
	} {
		_, errs := Compile("@rules 2.1\n"+src, Connections)
		n := 0
		for _, e := range errs {
			if strings.Contains(e.Error(), "leads back to itself: "+want) && want != "" {
				n++
			} else {
				t.Logf("%s: %v", src, e)
			}
		}
		if want != "" && (n != 1 || len(errs) != 1) || want == "" && n != 0 {
			t.Errorf("%s: %v", src, errs)
		}
	}
	// A default that leads to its own parameter, in version 2.
	for _, src := range []string{
		"@rules 2\nfn b(p: text = $p) = app($p)\nb() -> drop",
		"@rules 2\nfn b(a: text = $c, c: text = $a) = app($a)\nb() -> drop",
	} {
		if _, errs := Compile(src, Connections); len(errs) == 0 {
			t.Error(src)
		}
	}
	// A word that is compared or given, with the name of the function around it.
	for _, src := range []string{"$m == a()", "$m in [b, a()]"} {
		if _, errs := Compile("@rules 2.1\nvar m = play\nfn a() = x.example and "+src+"\na() -> drop", Connections); len(errs) != 0 {
			t.Error(src, errs)
		}
	}
	// Many names that lead to each other are told of once, in little time.
	var b strings.Builder
	b.WriteString("@rules 2.1\n")
	const names = 20000
	for i := range names {
		n := strconv.Itoa
		b.WriteString("fn f" + n(i) + "() = f0() or f" + n((i+1)%names) + "()\n")
	}
	at := time.Now()
	_, errs := Compile(b.String(), Connections)
	if len(errs) != 1 || len(errs[0].Error()) > 200 || time.Since(at) > 5*time.Second {
		t.Error(len(errs), errs[0], time.Since(at))
	}
	t.Log(time.Since(at))
	b.Reset()
	b.WriteString("@rules 2.1\n")
	for i := range names {
		b.WriteString("fn f" + strconv.Itoa(i) + "() = f" + strconv.Itoa((i+1)%names) + "()\n")
	}
	_, errs = Compile(b.String(), Connections)
	if len(errs) != 1 || len(errs[0].Error()) > 200 {
		t.Error(len(errs), errs[0])
	}
	t.Log(errs[0])
	// Consts that are no loop, but too deep.
	b.Reset()
	b.WriteString("@rules 2.1\n")
	for i := 20000; i > 0; i-- {
		b.WriteString("const c" + strconv.Itoa(i) + " = $c" + strconv.Itoa(i-1) + "\n")
	}
	b.WriteString("const c0 = x.example\n$c20000 -> drop")
	if _, errs := Compile(b.String(), Connections); len(errs) == 0 {
		t.Error("too deep, and nothing is told")
	}
}
