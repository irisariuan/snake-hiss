package hiss

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-hiss/suggest"
)

func TestRedirect(t *testing.T) {
	const new, one, where = "came with version 2.1", "one value goes here", "goes only where redirect leads"
	nine := "redirect(a0.test" + strings.Repeat(" else b.test", 8) + ")"
	for i := range 8 {
		nine = strings.Replace(nine, " b.test", fmt.Sprintf(" a%d.test", i+1), 1)
	}
	for _, x := range []struct{ rules, want string }{ // want: where it leads, or what is wrong
		{"a.example -> redirect(x.example)", "[x.example] 0"},
		{"a.example -> redirect(=x.example, port: 8443)", "[x.example] 8443"},
		{"a.example -> redirect(x.example else 192.0.2.1 else 2001:db8::1, port: 1)", "[x.example 192.0.2.1 2001:db8::1] 1"},
		{"const x = x.example\nconst p = 80\na.example -> redirect($x else y.$x, port: $p)", "[x.example y.x.example] 80"},
		{"fn away(to: site<>, p: number) = -> redirect($to else z.example, port: $p)\na.example -> away(x.example else 192.0.2.1, 80)", "[x.example 192.0.2.1 z.example] 80"},
		{"fn away(to: site<>) = -> redirect($to)\na.example -> away(x.example)", "[x.example] 0"},
		{"if b.example {\nx.b.example -> redirect(x.example else y.example)\n} else {\na.example -> drop\n}", "[x.example y.example] 0"},
		{"a.example -> " + strings.Replace(nine, " else a8.test", "", 1), "[a0.test a1.test a2.test a3.test a4.test a5.test a6.test a7.test] 0"},
		{"a.example -> " + nine, "up to 8"},
		{"a.example -> redirect(x.example else x.example)", "stands there twice"},
		{"a.example -> redirect(x.example else =X.example.)", "stands there twice"},
		{"a.example -> redirect(2001:db8::1 else 2001:DB8:0::1)", "stands there twice"},
		{"a.example -> redirect(192.0.2.1/32 else 2001:DB8:0::1)", "[192.0.2.1 2001:db8::1] 0"},
		// What a function gets is known only where it is called.
		{"fn f(a: site, b: site) = -> redirect($a else $b)\na.example -> f(x.example, y.example)", "[x.example y.example] 0"},
		{"fn f(a: site, b: site) = -> redirect($a else $b)\na.example -> f(x.example, x.example)", "stands there twice"},
		{"fn f(a: address) = -> redirect($a else 192.0.2.1)\na.example -> f(192.0.2.2)", "[192.0.2.2 192.0.2.1] 0"},
		{"fn f(a: site<>, b: site<>) = -> redirect($a else $b)\na.example -> f(x.example else y.example, z.example)", "[x.example y.example z.example] 0"},
		{"fn f(a: site<>) = -> redirect($a else c1.test else c2.test else c3.test else c4.test else c5.test else c6.test else c7.test)\na.example -> f(x.example)", "[x.example c1.test c2.test c3.test c4.test c5.test c6.test c7.test] 0"},
		{"fn f(a: site<>) = -> redirect($a else c1.test else c2.test else c3.test else c4.test else c5.test else c6.test else c7.test)\na.example -> f(x.example else y.example)", "up to 8"},
		{"a.example -> redirect(x.example|y.example)", one},
		{"a.example -> redirect(x.example else (y.example|z.example))", one},
		{"a.example -> redirect(x.example else y.example|z.example)", one},
		{"a.example -> redirect(x.example else **.y.example)", "one site or address goes here"},
		{"a.example -> redirect(x.example else y.example/a)", "does not see the path"},
		{"a.example -> redirect(x.example else none)", "none is no site"},
		{"a.example -> redirect(x.example else)", "unexpected"},
		{"a.example -> redirect(x.example, port: 0)", "from 1 to 65535"},
		{"a.example -> redirect(x.example, port: 65536)", "from 1 to 65535"},
		{"a.example -> redirect(x.example, port: https)", "a number goes here"},
		{"a.example -> redirect(x.example, 443)", "no more than that"},
		{"var p = 80\na.example -> redirect(x.example, port: $p)", "a number goes here"},
		{"a.example and app('A' else 'B') -> drop", where},
		{"a.example -> drop(reply: refuse else pretend)", where},
		{"fn f(to: site<>) = $to\na.example -> drop", where},
		{"fn f(to: site) = -> redirect($to)\na.example -> f(x.example else y.example)", where},
		{"fn f(to: text<>) = app($to)\na.example -> drop", "only site goes with <>"},
		{"fn f(to: site<>) = -> redirect($to)\na.example -> f(none)", "a site goes here"},
		{"a.example -> redirect(x.example, port: 80)\na.example -> redirect(x.example, port: 81)", "different things"},
		{"a.example -> redirect(x.example else y.example)\na.example -> redirect(y.example else x.example)", "different things"},
		{"@rules 2\na.example -> redirect(x.example, port: 80)", new},
		{"@rules 2\na.example -> redirect(x.example else y.example)", new},
		{"@rules 2\nfn f(to: site<>) = -> redirect($to)\na.example -> f(x.example)", new},
	} {
		s, errs := Compile(x.rules, Connections)
		if len(errs) > 0 {
			if !strings.Contains(errs[0].Error(), x.want) {
				t.Errorf("%s\n%v\nwant %s", x.rules, errs, x.want)
			}
			continue
		}
		to, port := s.Rules[0].Does("redirect").Leads()
		if got := fmt.Sprint(to, " ", port); got != x.want {
			t.Errorf("%s\n%s\nwant %s", x.rules, got, x.want)
		}
	}
}

func TestRedirectTools(t *testing.T) {
	want := "fn away(to: site<>) = -> redirect($to)\na.example -> redirect(x.example else y.example, port: 80)\n"
	if got := Format("fn away(to: site<>)=  -> redirect($to)\na.example  -> redirect( x.example   else y.example ,port: 80 )"); got != want {
		t.Error(got)
	}
	if got := Format(want); got != want {
		t.Error(got)
	}
	for src, want := range map[string]string{
		"a.example -> redirect(x.example ":                        "else",
		"a.example -> redirect(x.example, ":                       "port:",
		"a.example -> redirect(x.example else ":                   "x.example",
		"@rules 2\na.example -> redirect(x.example ":              "-else",
		"@rules 2\na.example -> redirect(x.example, ":             "-port:",
		"a.example -> redirect(port: 80, to: x.example ":          "else",
		"a.example -> drop(reply: refuse ":                        "-else",
		"a.example -> redirect(x.example else y.example, port: 1": "-else",
	} {
		name, not := strings.CutPrefix(want, "-")
		got := slices.ContainsFunc(Complete(src, len(src), Connections, Known{Sites: []string{"x.example"}}).Items, func(x suggest.Item) bool { return x.Text == name })
		if got == not {
			t.Errorf("%q: %s %v", src, name, got)
		}
	}
	src := "a.example -> redirect(x.example)"
	if i := At(src, strings.Index(src, "redirect"), Connections); i == nil || i.Text != "redirect(to: site<>, port: number?, sites: site[]?, for: lifetime?)" {
		t.Errorf("%+v", i)
	}
}
