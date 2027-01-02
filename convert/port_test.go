package convert

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	hiss "github.com/irisariuan/snake-hiss"
)

func TestRouterPort(t *testing.T) {
	for _, x := range []struct {
		src  string
		want []string // line and port
		err  string
	}{
		{"a.example, 203.0.113.7 -> redirect(192.0.2.10, port: 8443)", []string{"redirect:a.example;to:192.0.2.10 8443", "redirect:cidr:203.0.113.7;to:192.0.2.10 8443"}, ""},
		{"a.example -> redirect(x.example, port: 8443)\nb.example -> redirect(y.example)", []string{"redirect:a.example;to:x.example 8443", "redirect:b.example;to:y.example 0"}, ""},
		{"a.example -> redirect(x.example, port: 8443)\nb.example -> redirect(X.example, port: 8444)", nil, "the same port"},
		{"a.example -> redirect(x.example, port: 8443)\nb.example -> redirect(x.example)", nil, "the same port"},
		{"a.example -> redirect(2001:db8::1, port: 1)\nb.example -> redirect(2001:db8:0::1, port: 2)", nil, "the same port"},
	} {
		s, errs := hiss.Compile("@rules 2.1\n"+x.src, hiss.Connections)
		if len(errs) > 0 {
			t.Fatal(x.src, errs)
		}
		rules, bad := ForRouter(s)
		if x.err != "" {
			if len(bad) != 1 || !strings.Contains(bad[0].Text, x.err) {
				t.Errorf("%q: %v", x.src, bad)
			}
			continue
		}
		var got []string
		for _, r := range rules {
			got = append(got, fmt.Sprintf("%s %d", r.Line, r.Port))
		}
		slices.Sort(got)
		if len(bad) > 0 || !slices.Equal(got, x.want) {
			t.Errorf("%q: %q %v", x.src, got, bad)
		}
	}
}

func TestRouterKeepsOpen(t *testing.T) {
	s, errs := hiss.Compile("@rules 2.2\na.example -> drop(cut: false)\nb.example -> drop\nc.example -> drop(cut: true, for: renewed 1h)\na.example -> drop(dns: true)\na.example -> drop", hiss.Connections)
	rules, bad := ForRouter(s)
	if len(errs)+len(bad) > 0 || len(rules) != 5 {
		t.Fatal(errs, bad, rules)
	}
	for _, r := range rules {
		if r.Keeps != (r.Line == "drop:a.example") {
			t.Errorf("%+v", r)
		}
	}
}
