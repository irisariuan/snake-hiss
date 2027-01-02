package ruleset

import (
	"net/netip"
	"testing"

	hiss "github.com/irisariuan/snake-hiss"
)

// What a policy with All Traffic does for Slack, Safari and who is not known.
func TestAllTraffic(t *testing.T) {
	answers := func(d *Rules) (out string) {
		for _, who := range []string{"app=Slack", "app=Safari", "app=none device=tv", "device=tv"} {
			f := Flow{Names: []string{"a.example"}, Dst: netip.MustParseAddr("192.0.2.1"), Facts: know(who)}
			a := Match(1, []*Rules{d}, f).What
			sure, named := d.TakesAll(f)
			switch {
			case a == Drop:
				out += "d"
			case a == Route:
				out += "r"
			case a == Leave || sure == hiss.No:
				out += "-"
			case sure == hiss.Maybe:
				out += "?"
			case named:
				out += "N"
			default:
				out += "a"
			}
		}
		return out
	}
	for text, want := range map[string][2]string{ // with the other rules, and without them
		"b.example":                                               {"aaaa", "aaaa"},
		"a.example":                                               {"rrrr", "aaaa"},
		"app('Slack')":                                            {"N--?", "N--?"},
		"@place app {\napp('Slack')\n}":                           {"N--?", "N--?"},
		"app('Slack')\na.example -> drop":                         {"dddd", "N--?"},
		"!app('Safari')":                                          {"a-aa", "a-aa"},
		"app('Slack')\n!app('Safari')":                            {"N--?", "N--?"},
		"app('Slack') and b.example":                              {"----", "----"},
		"app('Slack') and a.example":                              {"r---", "----"},
		"app('Slack') and a.example\napp('Safari')":               {"rN-?", "-N-?"},
		"device('tv')":                                            {"??NN", "??NN"},
		"app('Slack') -> drop":                                    {"daad", "aaaa"},
		"not app('Safari') -> route":                              {"N-N?", "N-N?"},
		"var x = false\napp('Slack') -> route, set($x, true)":     {"N--?", "N--?"},
		"app('Slack') -> route, prioritize(3)\na.example -> drop": {"rddd", "r--?"},
		"!app('Slack')\napp('Slack') -> route, prioritize(1)":     {"r--?", "r--?"},
		"!app('Slack')\napp('Slack')":                             {"---?", "---?"},
		"app('Slack') and b.example -> redirect(c.example)":       {"----", "----"},
		"app('Slack') -> redirect(c.example)":                     {"r---", "----"},
		"app('Slack') -> exclude, prioritize(-1)\napp('Slack')":   {"r--?", "r--?"},
		"b.example -> redirect(c.example)":                        {"aaaa", "aaaa"},
		"a.example -> exclude":                                    {"----", "aaaa"},
		"a.example and app('Safari') -> exclude":                  {"a-aa", "aaaa"},
	} {
		d := inHiss(t, "@rules 2.2\n"+text)
		if got := [2]string{answers(d.AllTraffic(true)), answers(d.AllTraffic(false))}; got != want {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
	for list, want := range map[string][2]string{ // what a list says is no matter of whose traffic
		"app('Slack') and b.example": {"aaaa", "aaaa"},
		"app('Slack')":               {"raaa", "aaaa"},
		"!app('Slack')":              {"-aaa", "aaaa"},
	} {
		d, errs := CompileHissLists([]string{"@rules 2.2\nb.example\nuse list \"L\"", "@rules 2.2\n" + list}, [][]string{nil, {"L"}}, nil, nil)
		if len(errs) > 0 {
			t.Fatal(errs)
		}
		if got := [2]string{answers(d.AllTraffic(true)), answers(d.AllTraffic(false))}; got != want {
			t.Errorf("list %s: %q, want %q", list, got, want)
		}
	}
	all := func(text string) string {
		_, a := inHiss(t, "@rules 2.2\n"+text).Set().AllTraffic(false, "app", "device")
		return a.Key()
	}
	if a := all("app('B')\napp('A')\nb.example\n!app('C')"); a != all("@place app {\n!app('C')\napp('A')\napp('B')\n}") || a == all("app('A')\n!app('C')") || a == all("app('A')\napp('B')\napp('C')") {
		t.Errorf("%q", a)
	}
	// What else such a line does counts.
	s := NewSessions()
	d := inHiss(t, "var x = false\napp('Slack') -> route, set($x, true)\n$x and b.example -> drop").AllTraffic(true)
	f := Flow{Names: []string{"a.example"}, Dst: netip.MustParseAddr("192.0.2.1"), Opening: true, Sessions: s, Facts: know("app=Slack")}
	Match(1, []*Rules{d}, f)
	f.Names = []string{"b.example"}
	if got := Match(1, []*Rules{d}, f); got.What != Drop {
		t.Errorf("nothing is set: %+v", got)
	}
}
