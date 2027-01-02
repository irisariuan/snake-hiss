package ruleset

import (
	"net/netip"
	"testing"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
)

func TestDropCuts(t *testing.T) {
	for rules, want := range map[string]bool{
		"a.example -> drop":                                                 true,
		"a.example -> drop(cut: true)":                                      true,
		"a.example -> drop(cut: false)":                                     false,
		"a.example -> drop(for: renewed 1h)":                                true,
		"a.example -> drop(cut: false, for: renewed 1h)":                    false,
		"~a.ex -> drop\na.example -> drop(cut: false)":                      false,
		"app('x') and a.example -> drop":                                    true, // what is not known blocks
		"app('x') and a.example -> drop(cut: false)":                        false,
		"@rules 2.1\na.example -> drop":                                     false,
		"@rules 2\na.example -> drop":                                       false,
		"var v = true\na.example and $v -> drop(reply: pretend, dns: true)": true,
	} {
		d := inHiss(t, rules)
		now := time.Unix(1e9, 0)
		s := NewSessions()
		s.Now = func() time.Time { return now }
		f := Flow{Names: []string{"a.example"}, Dst: netip.MustParseAddr("192.0.2.1"), Opening: true, Sessions: s}
		first := Match(1, []*Rules{d}, f)
		now = now.Add(time.Minute)
		f.Opening = false
		if again := Match(1, []*Rules{d}, f); first.What != Drop || again.What != Drop || first.Cuts != want || again.Cuts != want || d.Cuts() != want && rules[0] != '~' {
			t.Errorf("%s: %+v, %+v, %v", rules, first, again, d.Cuts())
		}
	}
	if d := inHiss(t, "a.example\nb.example -> exclude"); d.Cuts() {
		t.Error("nothing is blocked there")
	}
	// What was decided before still holds, and its rule says whether it cuts.
	for rule, want := range map[string]bool{"a.example and port == 443 -> drop(for: renewed 1h)": true, "a.example and port == 443 -> drop(for: renewed 1h, cut: false)": false} {
		d, s := inHiss(t, rule), NewSessions()
		f := onPort(443)
		f.Sessions, f.Opening = s, true
		Match(1, []*Rules{d}, f)
		f = onPort(80)
		f.Sessions = s
		if got := Match(1, []*Rules{d}, f); got.What != Drop || got.Cuts != want {
			t.Errorf("%s: %+v", rule, got)
		}
	}
}

func onPort(n float64) Flow {
	return Flow{Names: []string{"a.example"}, Dst: netip.MustParseAddr("192.0.2.1"), Facts: func(fact string, _ map[string]*hiss.Node) (hiss.Value, bool) {
		return hiss.Value{Kind: hiss.Number, Num: n}, fact == "port"
	}}
}
