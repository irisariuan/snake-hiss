package ruleset

import (
	"net/netip"
	"strings"
	"testing"

	hiss "github.com/irisariuan/snake-hiss"
)

// An exclusion is compared with the rules also where a part is not known yet: at a lookup
// nobody knows the port.
func TestExclude(t *testing.T) {
	for i, x := range []struct {
		text   string
		port   float64
		lookup bool
		want   string
	}{
		{"!a.example\na.example -> drop", 443, false, "leave"},
		{"a.example -> exclude\na.example -> route, prioritize(1)", 443, false, "route"},
		{"a.example -> exclude\na.example and port == 443 -> route, prioritize(1)", 443, false, "route"},
		{"a.example -> exclude\na.example and port == 443 -> route, prioritize(1)\na.example", 80, false, "leave"},
		{"a.example -> exclude\na.example and port == 443 -> route, prioritize(1)", 0, true, "route"},
		{"a.example -> exclude\na.example and port == 443 -> route\na.example", 0, true, "leave"},
		{"a.example -> exclude\na.example and port == 443 -> drop, prioritize(1)", 443, false, "drop"},
		{"a.example -> exclude(route)\na.example", 443, false, "leave"},
		{"a.example -> exclude(route)\na.example\n** -> drop", 443, false, "drop"},
		{"a.example -> exclude(route)\na.example and port == 443 -> drop\na.example", 80, false, "leave"},
		{"!10.0.0.1\na.example", 443, false, "leave"},
		{"!10.0.0.1\na.example -> route, prioritize(1)", 443, false, "route"},
	} {
		d, errs := CompileHissAll([]string{"@rules 2.2\n" + x.text}, nil)
		if len(errs) > 0 {
			t.Fatal(x.text, errs)
		}
		f := Flow{Names: []string{"a.example"}, Lookup: x.lookup, Facts: func(fact string, _ map[string]*hiss.Node) (hiss.Value, bool) {
			return hiss.Value{Kind: hiss.Number, Num: x.port}, x.port > 0
		}}
		if !x.lookup {
			f.Dst = netip.MustParseAddr("10.0.0.1")
		}
		if got := Match(1, []*Rules{d}, f); got.short() != x.want {
			t.Errorf("%d %s: %+v", i, x.text, got)
		}
	}
}

func TestExcludeBesideWhatFailed(t *testing.T) {
	unknown := "a.example -> route\na.example and port == 443 -> exclude(route), prioritize(1)\na.example -> drop, prioritize(-1)"
	several := "a.example -> exclude(route)\na.example -> exclude(route), prioritize(5)\na.example and port == 443 -> route, prioritize(1)"
	failed := &Said{}
	failed.Set("x", Says{Failed: true})
	for _, x := range []struct {
		text, want string
		f          Flow
	}{
		{unknown, "drop", Flow{}},
		{strings.Replace(unknown, "port == 443", "extension('x') == 'yes'", 1), "route", Flow{}},
		{several, "leave", Flow{}},
		{strings.Replace(unknown, "a.example -> drop", "a.example and port == 443 -> drop", 1), "drop", Flow{}},
		{strings.Replace(unknown, "a.example -> drop", "b.example and port == 443 -> drop", 1), "route", Flow{}},
		{"a.example -> redirect(z.example)\na.example and port == 443 -> exclude(route), prioritize(2)\n10.9.0.0/16 -> route, prioritize(1)\n10.9.0.0/16 -> drop", "route to z.example", Flow{Lead: netip.MustParseAddr("10.9.0.1")}},
		{"!a.example\na.example -> exclude(route), prioritize(5)\na.example and port == 443 -> route, prioritize(1)", "leave", Flow{}},
		{"!a.example\na.example and extension('x') == 'yes' -> route, prioritize(1)", "none unsure", Flow{}},
		{"!a.example\na.example and extension('x', on_fail: drop) == 'yes' -> route\nz.example -> route, prioritize(1)", "leave", Flow{}},
		{"!a.example\na.example and extension('x', on_fail: drop) == 'yes' -> route, prioritize(1)", "drop", Flow{}},
		{"!a.example\n10.9.0.0/16 -> drop\nz.example -> route, prioritize(1)", "leave", Flow{Lead: netip.MustParseAddr("10.9.0.1")}},
		{"a.example -> exclude\na.example -> route(reverse_dns: true), prioritize(1)", "route", Flow{Names: []string{}, Reverse: []string{"a.example"}}},
		{"a.example -> exclude\na.example -> route(reverse_dns: true)\nz.example -> route, prioritize(1)", "none", Flow{Names: []string{}, Reverse: []string{"a.example"}}},
	} {
		f := x.f
		if f.Names == nil {
			f.Names = []string{"a.example"}
		}
		f.Dst, f.Extensions = netip.MustParseAddr("192.0.2.1"), failed
		if got := Match(1, []*Rules{inHiss(t, "@rules 2.2\n"+x.text)}, f); got.short() != x.want {
			t.Errorf("%s: %s, not %s", x.text, got.short(), x.want)
		}
	}
}
