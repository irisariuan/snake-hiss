package convert

import (
	"strings"
	"testing"

	hiss "github.com/irisariuan/snake-hiss"
)

func TestRouterCut(t *testing.T) {
	for rules, want := range map[string]string{ // "" is right
		"a.example -> cut":                                               "",
		"a.example -> route, cut(b.example)":                             "",
		"on lookup(a.example) -> cut(**)":                                "",
		"on time(22:00) -> cut(a.example)":                               "",
		"192.0.2.1 -> cut":                                               "a router cut(...) counts when a device looks a site up",
		"extension('x') == 'yes' and a.example -> cut":                   "a line with cut(...) cannot ask",
		"a.example and port == 443 -> cut":                               "router",
		"var v = false\na.example -> cut, set($v, connected(b.example))": "router",
	} {
		s, errs := hiss.Compile("@rules 2.2\n"+rules, hiss.Connections)
		if len(errs) > 0 {
			t.Fatal(rules, errs)
		}
		lines, _, wrong := ForRouterAll(s)
		if len(wrong) == 0 != (want == "") || want != "" && !strings.Contains(wrong[0].Text, want) {
			t.Errorf("%s: %v, %v, want %q", rules, lines, wrong, want)
		}
		for _, l := range lines {
			if want == "" && (len(lines) > 1 || l.Line != "a.example") {
				t.Errorf("%s: %+v", rules, lines)
			}
		}
	}
}
