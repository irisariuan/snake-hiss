package hiss

import (
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-hiss/suggest"
)

func TestLifetimes(t *testing.T) {
	for in, want := range map[string]string{ // "" is right
		"a.example -> route(for: idle 10m)":                                                         "",
		"a.example -> route(for: renewed 10m), set($v, true, for: fixed 1h)":                        "",
		"a.example -> drop(for: forever)":                                                           "",
		"a.example -> drop(for: none)":                                                              "",
		"on lookup(a.example) -> route(for: idle 10m)":                                              "",
		"const t = fixed 10m\na.example -> drop(for: $t)":                                           "",
		"const t = 10m\na.example -> drop(for: fixed $t)":                                           "",
		"fn q(t: lifetime = fixed 1m) => drop(for: $t)\na.example -> q\nb.example -> q(renewed 2m)": "",
		"fn q(t: lifetime? = none) => route(for: $t)\na.example -> q\nb.example -> q(idle 2m)":      "",
		"fn q(t: lifetime) => route(for: $t)\na.example -> q(forever)":                              "",
		"fn q(t: duration) => route(for: fixed $t)\na.example -> q(forever)":                        "",
		"fn nap(n: duration): duration = $n\na.example -> drop(for: renewed nap(5m))":               "",
		"a.example -> route(for: fixed 0s)":                                                         "0 is no time",
		"fn t(): lifetime = fixed 1m\na.example":                                                    "gives no lifetime",
		"fn t<T: duration|lifetime>(x: T) => drop(for: $x)\na.example":                              "by itself",
		"@rules 2.1\nfn t(a: textt) = a.example\na.example":                                         "boolean)",
		"a.example -> route(for: 10m)":                                                              "idle 10m (once",
		"a.example -> drop(for: 10m)":                                                               "renewed 10m (again",
		"const t = 10m\na.example -> drop(for: $t)":                                                 "renewed $t (again",
		"fn q(t: duration) => drop(for: $t)\na.example":                                             "renewed $t (again",
		"fn q(t: lifetime) => drop(for: $t)\na.example -> q(2m)":                                    "t: say when",
		"fn q(t: lifetime) => drop(for: $t)\na.example -> q(idle 2m)":                               "blocked never is",
		"fn q(t: lifetime) => drop(for: renewed $t)\na.example":                                     "goes a length of time",
		"a.example -> set($v, true, for: idle 1m)":                                                  "a variable has none",
		"a.example -> set($v, renewed 1m)":                                                          "only behind for:",
		"a.example -> route(for: renewed forever)":                                                  "write it alone",
		"a.example -> route(for: renewed)":                                                          "say how long",
		"a.example -> route(for: work)":                                                             "takes a lifetime",
		"a.example -> route(for: renewed 1m|renewed 2m)":                                            "one value goes here",
		"renewed 10m -> drop":                                                                       "only behind for:",
		"const t = renewed 1m\n$t -> drop":                                                          "only behind for:",
		"on lookup(a.example) -> route":                                                             "route(for: renewed 10m)",
		"@rules 2.1\na.example -> route(for: idle 10m)":                                             "version 2.2",
		"@rules 2.1\nfn q(t: lifetime) = -> drop(for: $t)\na.example":                               "version 2.2",
		"@rules 2.1\non lookup(a.example) -> route":                                                 "route(for: 10m)",
		"@rules 2.1\na.example -> route(for: 10m)":                                                  "",
		"fn same<T>(a: T): T = $a\nsame(a.example) -> drop\nb.example and port == same(1) -> drop":  "",
	} {
		if !strings.HasPrefix(in, "@") {
			in = "var v = false\n" + in
		}
		_, errs := Compile(in, Connections)
		if len(errs) == 0 != (want == "") || want != "" && !strings.Contains(errs[0].Error(), want) {
			t.Errorf("%s\n%v, not %q", in, errs, want)
		}
	}
}

// The change from 2.1 writes what a time without a word meant.
func TestLifetimesUpgrade(t *testing.T) {
	for in, want := range map[string]string{
		"a.example -> route(for: 10m, share: global)":                                                            "a.example -> route(for: idle 10m, share: global)",
		"on lookup(a.example) -> route(for: 10m)":                                                                "on lookup(a.example) -> route(for: renewed 10m)",
		"a.example -> drop(for:10m)":                                                                             "a.example -> drop(for:renewed 10m)",
		"a.example -> drop(for: forever)":                                                                        "a.example -> drop(for: forever)",
		"a.example -> route(for: none)":                                                                          "a.example -> route(for: none)",
		"var v = 1\na.example -> set($v, 2, for: 1h)":                                                            "var v = 1\na.example -> set($v, 2, for: renewed 1h)",
		"const t = 1h\na.example -> route(for: $t)":                                                              "const t = 1h\na.example -> route(for: idle $t)",
		"const t = forever\na.example -> route(for: $t)":                                                         "const t = forever\na.example -> route(for: idle $t)",
		"fn q(t: duration? = none) = -> route(for: $t)\na.example -> q(1h)\nb.example -> q":                      "fn q(t: duration? = none) => route(for: idle $t)\na.example -> q(1h)\nb.example -> q",
		"fn q(t: duration) = -> route(for: $t)\non lookup(a.example) -> q(1h)":                                   "fn q(t: duration) => route(for: renewed $t)\non lookup(a.example) -> q(1h)",
		"fn q(t: duration) = -> route(for: $t)\non lookup(a.example) -> q(1h)\nb.example -> q(1h)":               "",
		"a.example, on lookup(b.example) -> route(for: 10m)":                                                     "",
		"a.example, on lookup(b.example) -> drop(for: 10m)":                                                      "a.example, on lookup(b.example) -> drop(for: renewed 10m)",
		"fn p() = -> route(for: 10m)\nfn q() = -> route(for: 1h)\non lookup(a.example) -> p()\nb.example -> q()": "fn p() => route(for: renewed 10m)\nfn q() => route(for: idle 1h)\non lookup(a.example) -> p()\nb.example            -> q()",
		"if a.example {\n  on lookup(b.a.example) -> drop(for: 1m)\n} else {\n  c.example -> route(for: 1m)\n}":  "if a.example {\n  on lookup(b.a.example) -> drop(for: renewed 1m)\n} else {\n  c.example -> route(for: idle 1m)\n}",
	} {
		u := Upgrade22("@rules 2.1\n" + in)
		lost := slices.ContainsFunc(u.Notes, func(n UpgradeNote) bool { return n.Lost })
		if lost != (want == "") || want != "" && u.Text != "@rules 2.2\n"+want+"\n" {
			t.Errorf("%s\n%s%v", in, u.Text, u.Notes)
		}
		if lost {
			continue
		}
		a, _ := Compile("@rules 2.1\n"+in, Connections)
		b, _ := Compile(u.Text, Connections)
		for i, r := range a.Rules {
			for k, d := range r.Do {
				w, n, ok := r.Lifetime(d)
				if w2, n2, ok2 := b.Rules[i].Lifetime(b.Rules[i].Do[k]); w != w2 || n != n2 || ok != ok2 {
					t.Errorf("%s: %s %v, %s %v", in, w, n, w2, n2)
				}
			}
		}
	}
}

func TestLifetimesSuggested(t *testing.T) {
	for src, want := range map[string]bool{"fn p(x: ": true, "fn p(x: text, y: ": true, "fn p(): ": false, "fn p<T: ": false, "@rules 2.1\nfn p(x: ": false} {
		if got := slices.ContainsFunc(Complete(src, len(src), Connections, Known{}).Items, func(x suggest.Item) bool { return x.Text == string(Life) }); got != want {
			t.Errorf("%s: %v", src, got)
		}
	}
	for src, want := range map[string]string{
		"a.example -> route(for: ": "idle 10m, renewed 10m, fixed 10m, forever",
		"a.example -> drop(for: ":  "renewed 10m, fixed 10m, forever",
	} {
		if got := join(Complete(src, len(src), Connections, Known{}).Items, func(x suggest.Item) string { return x.Text }); got != want {
			t.Errorf("%s: %s", src, got)
		}
	}
}
