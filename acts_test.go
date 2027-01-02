package hiss

import (
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-hiss/suggest"
)

func TestSitesOfActions(t *testing.T) {
	for in, want := range map[string]string{ // "" is right
		"a.example -> route(b.example, for: renewed 10m)":                                "",
		"a.example -> route(^)":                                                          "",
		"a.example -> route(^|^, for: idle 10m)":                                         "",
		"a.example -> route((^|b.example), for: fixed 10m)":                              "",
		"app('Slack') -> drop(^|b.example, for: forever), prioritize(3)":                 "",
		"(a.example|c.example) and port == 443 -> route(^^, for: renewed 1h)":            "",
		"~ads and not ok.example -> drop(^^, for: renewed 1h)":                           "",
		"a.example -> redirect(c.example, sites: b.example, for: renewed 5m)":            "",
		"a.example -> exclude(sites: b.example|^, for: renewed 5m)":                      "",
		"a.example -> exclude(route, sites: b.example, for: renewed 5m)":                 "",
		"a.example -> route(b.example, for: renewed 1m), drop(c.example, for: fixed 2m)": "",
		"a.example -> drop, route(b.example, for: renewed 1m)":                           "",
		"on lookup(a.example) -> drop(b.example|^, for: renewed 1m)":                     "",
		"fn f(s: site) => drop($s|^, for: renewed 1m)\na.example -> f(b.example)":        "",
		"fn f() => drop(^^|x.example, for: renewed 1m)\na.example -> f":                  "",
		"const g = (b.example|192.0.2.0/24)\na.example -> route($g|**, for: renewed 1m)": "",
		"@place app {\napp('x') and a.example -> drop(^)\n}":                             "",
		"a.example -> drop(b.example)":                                                   "say how long",
		"(a.example|c.example) -> drop(^^)":                                              "say how long",
		"a.example -> drop(b.example, for: none)":                                        "say how long",
		"a.example -> drop(b.example, for: 5m)":                                          "renewed 5m (again",
		"a.example -> route(b.example, for: idle 5m)":                                    "write renewed or fixed",
		"a.example -> route(b.example, for: renewed 1m, share: global)":                  "share: goes with",
		"a.example -> redirect(c.example, for: renewed 5m)":                              "goes with other sites",
		"a.example -> exclude(for: renewed 5m)":                                          "goes with other sites",
		"a.example -> exclude(sites: ^, for: renewed 5m)":                                "goes with other sites",
		"a.example -> redirect(c.example, sites: ^|^, for: 5m)":                          "goes with other sites",
		"a.example -> exclude(sites: ^|b.example, for: renewed 5m), route":               "only prioritize goes with it",
		"a.example -> drop(none, for: renewed 5m)":                                       "",
		"fn f() => exclude(sites: ^^, for: renewed 5m)\na.example|b.example -> f":        "",
		"fn f() => exclude(sites: ^^, for: idle 5m)\na.example":                          "write renewed or fixed",
		"a.example -> exclude(b.example, for: renewed 5m)":                               "behind sites:",
		"app('Slack') -> drop(^^, for: renewed 1h)":                                      "names no site",
		"not a.example -> drop(^^, for: renewed 1h)":                                     "names no site",
		"on time(22:00) -> drop(b.example, for: renewed 1m)":                             "nothing to drop",
		"on lookup(a.example) -> route(^)":                                               "no connection yet",
		"a.example -> route(port == 1, for: renewed 1m)":                                 "here go the sites",
		"a.example -> route('b.example', for: renewed 1m)":                               "a site or a condition",
		"a.example -> cut, route(b.example, for: fixed 1m)":                              "",
		"on time(22:00) -> cut(a.example), turn_off('x')":                                "",
		"on time(22:00) -> cut":                                                          "on time there is no site that started the rule",
		"on join('x') -> cut(^|a.example)":                                               "on join there is no site",
		"on leave -> cut(none)":                                                          "on leave there is no site",
		"on time(22:00) -> cut(^^)":                                                      "the trigger names no site",
		"port == 443 -> cut(^^)":                                                         "the trigger names no site",
		"a.example -> cut(b.example, for: fixed 1m)":                                     "cut takes no for: (sites)",
		"a.example -> cut(443)":                                                          "not a value",
		"a.example -> cut then drop":                                                     "cannot fail",
		"@rules 2.1\na.example -> cut":                                                   "nothing that can be done here",
		"@place app {\napp('x') -> cut(b.example)\n}":                                    "only rules for an app",
		"^ -> drop":                "only for the sites of an action",
		"a.example and ^^ -> drop": "only for the sites of an action",
		"const x = ^\na.example":   "only for the sites of an action",
		"a.example -> redirect(^)": "only for the sites of an action",
		"fn f(s: site) => drop($s, for: renewed 1m)\na.example -> f(^)":          "only for the sites of an action",
		"a.example and port == ^ -> drop":                                        "quotation marks",
		"@place app {\napp('x') -> drop(b.example, for: renewed 1m)\n}":          "only rules for an app",
		"fn f(d: lifetime) => drop(b.example, for: $d)\na.example -> f(idle 1m)": "write renewed or fixed",
		"@rules 2.1\na.example -> route(b.example, for: 1m)":                     "route takes no more than that (reverse_dns, for, share)",
		"@rules 2.1\na.example -> redirect(c.example, sites: b.example)":         "redirect takes no sites: (to, port)",
		"@rules 2.1\na.example -> route(^)":                                      "version 2.2",
	} {
		if strings.HasPrefix(in, "@place") {
			in = "@rules 2.2\n" + in
		}
		_, errs := Compile(in, Connections)
		if len(errs) == 0 != (want == "") || want != "" && !strings.Contains(errs[0].Error(), want) {
			t.Errorf("%s\n%v, not %q", in, errs, want)
		}
	}
}

// ^^ is never less than what the trigger names.
func TestTriggerSites(t *testing.T) {
	for on, want := range map[string]string{
		"(a.example|b.example) and (b.example or port == 443)":         "a.example|b.example",
		"(a.example|b.example) and (b.example|c.example)":              "(a.example|b.example) and (b.example|c.example)",
		"~ads and (x.example or port == 80)":                           "~ads",
		"~ads and not x.example":                                       "~ads and not x.example",
		"~ads and (not x.example or port == 80)":                       "~ads",
		"~a and (app('x') or (b.example and port == 80))":              "~a",
		"(a.example or port == 443) and app('x')":                      "a.example",
		"(a.example and port == 80) or (b.example and not port == 80)": "a.example|b.example",
		"a.example or app('x')":                                        "a.example",
		"connected(c.example) and a.example":                           "a.example",
	} {
		s := must(t, "@rules 2.2\n"+on+" -> drop(^^, for: renewed 1m)", Connections)
		of := must(t, "@rules 2.2\n"+want, Connections).Rules[0].Target
		if got := s.Rules[len(s.Rules)-1].Target.Kids[0]; key(got) != key(of) && got.String() != of.String() {
			t.Errorf("%s: %s, not %s", on, got, of)
		}
	}
}

func TestTriggerSitesLeftOut(t *testing.T) {
	for on, want := range map[string]string{
		"~a.example and not (b.a.example or port == 80)":                         "~a.example and not b.a.example",
		"~a.example and not (b.a.example and port == 80)":                        "~a.example",
		"(~a.example or app('x')) and not b.a.example":                           "~a.example and not b.a.example",
		"(a.example or app('x')) and (b.example or port == 1) and not c.example": "(a.example|b.example) and not c.example",
		"((a.example and not w.a.example) or app('x')) and not c.a.example":      "(a.example and not w.a.example) and not c.a.example",
	} {
		n := must(t, "@rules 2.2\n"+on+" -> drop", Connections).Rules[0].Target
		if got := triggered(n); len(got) != 1 || got[0].String() != must(t, "@rules 2.2\n"+want, Connections).Rules[0].Target.String() {
			t.Errorf("%s: %s", on, got)
		}
	}
}

func TestSitesNotInMITM(t *testing.T) {
	_, _, errs := CompileBoth("@rules 2.2\n@place mitm {\na.example -> drop(b.example)\n}")
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "drop takes no") {
		t.Error(errs)
	}
}

// Each is the same rules as the longer text. Only the name of the variable is another.
func TestSitesOfActionsAre(t *testing.T) {
	for short, long := range map[string]string{
		"a.example -> route(^)":                                          "a.example",
		"a.example -> route(b.example, for: renewed 10m)":                "var v = false\na.example -> set($v, true, for: renewed 10m)\nb.example and $v -> route",
		"a.example -> route(^|b.example, for: fixed 10m), prioritize(4)": "var v = false\na.example -> set($v, true, for: fixed 10m), route(for: fixed 10m), prioritize(4)\nb.example and $v -> route, prioritize(4)",
		"a.example -> exclude(sites: ^|b.example, for: renewed 10m)":     "var v = false\na.example -> set($v, true, for: renewed 10m)\nb.example and $v -> exclude\na.example -> exclude",
		"on lookup(a.example) -> drop(b.example, for: renewed 10m)":      "var v = false\non lookup(a.example) -> set($v, true, for: renewed 10m)\nb.example and $v -> drop",
		"(a.example|c.example) and port == 443 -> drop(^^, for: renewed 10m)": "var v = false\n(a.example|c.example) and port == 443 -> set($v, true, for: renewed 10m), drop\n" +
			"(a.example|c.example) and $v -> drop",
		"if network('Home') {\na.example -> redirect(c.example, port: 80, sites: b.example, for: renewed 10m)\n}": "var v = false\nif network('Home') {\na.example -> set($v, true, for: renewed 10m)\n}\nb.example and $v -> redirect(c.example, port: 80)",
	} {
		text := func(src string) string {
			set, errs := Compile(src, Connections)
			if len(errs) > 0 {
				t.Fatalf("%s: %v", src, errs)
			}
			var out []string
			for _, r := range set.Rules {
				s := r.Target.String()
				for _, d := range r.Do {
					s += " " + d.String()
				}
				if r.Out {
					s += " out"
				}
				for name := range set.Vars {
					s = strings.ReplaceAll(s, name, "v")
				}
				out = append(out, r.Trigger+" "+strings.ReplaceAll(s, "$started", "$v")+" "+string(rune('0'+r.priority)))
			}
			slices.Sort(out)
			return strings.Join(out, "\n")
		}
		if a, b := text(short), text(long); a != b {
			t.Errorf("%s\n%s\nnot\n%s", short, a, b)
		}
	}
}

// What is remembered is kept by what the line says, not by where it stands, and two texts can
// have the same line.
func TestSitesOfActionsKept(t *testing.T) {
	const line = "a.example -> route(b.example, for: renewed 10m)"
	names := func(s *Set) (out []string) {
		for name := range s.Vars {
			out = append(out, name)
		}
		slices.Sort(out)
		return out
	}
	one, two := must(t, line, Connections), must(t, "x.example -> drop\n"+line+"\na.example -> route(c.example, for: renewed 10m)", Connections)
	if a, b := names(one), names(two); len(a) != 1 || len(b) != 2 || !slices.Contains(b, a[0]) || Shown(a[0]) != "started" {
		t.Errorf("%q %q", a, b)
	}
	if _, err := Join(one, must(t, line, Connections)); err != nil {
		t.Error(err)
	}
}

func TestSitesSuggested(t *testing.T) {
	for src, want := range map[string]string{
		"a.example -> route(":                         "^ ^^ k.example ** * reverse_dns: for: share:",
		"a.example -> drop(^|":                        "^ ^^ k.example ** *",
		"a.example -> exclude(sites: ":                "^ ^^ k.example ** *",
		"a.example -> route(^, for: ":                 "idle 10m renewed 10m fixed 10m forever",
		"a.example -> route(reverse_dns: true, for: ": "idle 10m renewed 10m fixed 10m forever",
		"a.example -> route(b.example, for: ":         "renewed 10m fixed 10m forever",
		"a.example -> route(sites: ^^, for: ":         "renewed 10m fixed 10m forever",
		"@rules 2.1\na.example -> route(":             "reverse_dns: for: share:",
		"fn f(x: text|":                               strings.ReplaceAll(strings.ReplaceAll(typeNames, "text, ", ""), ",", ""),
	} {
		got := strings.ReplaceAll(join(Complete(src, len(src), Connections, Known{Sites: []string{"k.example"}}).Items, func(x suggest.Item) string { return x.Text }), ", ", " ")
		if strings.Contains(src, "text|") {
			got = strings.Replace(got, "text ", "", 1)
		}
		if got != want {
			t.Errorf("%s: %s", src, got)
		}
	}
	src := "a.example -> route(^^, for: renewed 1m)"
	if i := At(src, 20, Connections); i == nil || i.Text != "^^" || i.Doc == "" {
		t.Errorf("%+v", i)
	}
	if got := Format("a.example->route( ^ |b.example,for:renewed 1m)\n"); got != "a.example -> route(^|b.example, for:renewed 1m)\n" && got != "a.example -> route(^|b.example, for: renewed 1m)\n" {
		t.Errorf("%q", got)
	}
}
