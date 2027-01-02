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
		"app('x') and a.example -> drop":                                    false, // what is not known blocks, and ends nothing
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
		if again := Match(1, []*Rules{d}, f); first.What != Drop || again.What != Drop || first.Cuts != want || again.Cuts != want || want && !d.Cuts() {
			t.Errorf("%s: %+v, %+v, %v", rules, first, again, d.Cuts())
		}
	}
	if d := inHiss(t, "a.example\nb.example -> exclude"); d.Cuts() {
		t.Error("nothing is blocked there")
	}
	// What is not known can be a reason to leave it open.
	for _, rules := range []string{
		"a.example -> drop\na.example and port == 443 -> exclude",
		"a.example -> drop\nif port == 443 {\n!a.example\n}",
		"a.example -> drop\na.example and port == 443 -> route, prioritize(3)",
		"a.example -> drop\nextension('x') == 'yes' and a.example -> drop(cut: false)",
		"a.example -> drop\nextension('x') == 'yes' and a.example -> route, prioritize(3)",
		"a.example -> drop\n!AS64500",
	} {
		if got := Match(1, []*Rules{inHiss(t, rules)}, Flow{Names: []string{"a.example"}, Dst: netip.MustParseAddr("192.0.2.1")}); got.What != Drop || got.Cuts {
			t.Errorf("%s: %+v", rules, got)
		}
	}
	for _, rules := range []string{"a.example -> drop\nport == 443 and ** -> route", "a.example -> drop\na.example and port == 443 -> drop"} {
		if got := Match(1, []*Rules{inHiss(t, rules)}, Flow{Names: []string{"a.example"}, Dst: netip.MustParseAddr("192.0.2.1")}); !got.Cuts {
			t.Errorf("%s: %+v", rules, got)
		}
	}
	for rules, want := range map[string]bool{
		"on lookup(a.example) -> drop(for: renewed 1h)":                                                                                     true,
		"if network('Home') {\non lookup(a.example) -> drop(for: renewed 1h)\n}":                                                            false,
		"on lookup(a.example) -> drop(for: renewed 1h)\nif network('Home') {\non lookup(a.example) -> drop(cut: false, for: renewed 1h)\n}": false,
	} {
		d, s, at := inHiss(t, rules), NewSessions(), netip.MustParseAddr("192.0.2.1")
		f := Flow{Names: []string{"a.example"}, Sessions: s}
		d.Looked(1, f, []netip.Addr{at})
		f.Dst = at
		f.Facts = func(fact string, _ map[string]*hiss.Node) (hiss.Value, bool) {
			return hiss.Value{Kind: hiss.Text, Text: "Home"}, true
		}
		if got := Match(1, []*Rules{d}, f); got.What != Drop || got.Cuts != want {
			t.Errorf("%s: %+v", rules, got)
		}
	}
	// Two lines that say different things, as a list can: only what both say ends it.
	for list, want := range map[string]bool{"drop(reply: pretend)": true, "drop(reply: pretend, cut: false)": false, "redirect(d.example)": false} {
		texts := []string{"@rules 2.2\na.example -> drop(reply: refuse)", "@rules 2.2\na.example -> " + list}
		if list[0] == 'r' {
			texts[0] = "@rules 2.2\na.example -> redirect(c.example)"
		}
		one, _ := hiss.Compile(texts[0], hiss.Connections)
		two, _ := hiss.Compile(texts[1], hiss.Connections)
		both, err := hiss.Join(one, two)
		if err != nil {
			t.Fatal(err)
		}
		if got := Match(1, []*Rules{compiled(both, texts, nil)}, onPort(80)); got.What != Drop || got.Against == "" || got.Cuts != want {
			t.Errorf("%s: %+v", list, got)
		}
	}
	// What was decided before still holds, and its rule says whether it cuts.
	for rule, want := range map[string]bool{"a.example and port == 443 -> drop(for: renewed 1h)": true, "a.example and port == 443 -> drop(for: renewed 1h, cut: false)": false, "a.example and port == 443 -> drop(for: renewed 1h)\na.example and port == 443 -> drop(cut: false)": false} {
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
