package ruleset

import (
	"net/netip"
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
