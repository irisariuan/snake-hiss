package hiss

import (
	"strconv"
	"strings"
	"testing"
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
	// As many names as fit: each is looked at once.
	var b strings.Builder
	b.WriteString("@rules 2.1\nfn f0() = x.example\n")
	for i := 1; i < 5000; i++ {
		b.WriteString("fn f" + strconv.Itoa(i) + "() = f" + strconv.Itoa(i-1) + "() or f" + strconv.Itoa(i-1) + "()\n")
	}
	Compile(b.String(), Connections)
}
