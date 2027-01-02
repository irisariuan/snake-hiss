package ruleset

import (
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
)

// An action on other sites is what a variable and a second rule do: both texts say the same of
// every connection, whatever came before.
func TestSitesOfActions(t *testing.T) {
	addrs := map[string]netip.Addr{"a.example": netip.MustParseAddr("192.0.2.1"), "b.example": netip.MustParseAddr("192.0.2.2"), "c.example": netip.MustParseAddr("192.0.2.3")}
	names := []string{"a.example", "b.example", "c.example"}
	r := rand.New(rand.NewPCG(1, 2))
	for short, long := range map[string]string{
		"a.example -> route(b.example, for: renewed 10m)":                                      "var v = false\na.example -> set($v, true, for: renewed 10m)\nb.example and $v -> route",
		"a.example -> drop(b.example, for: fixed 10m)":                                         "var v = false\na.example -> set($v, true, for: fixed 10m)\nb.example and $v -> drop",
		"a.example -> route(^|b.example, for: renewed 10m)\nc.example -> drop":                 "var v = false\na.example -> route(for: renewed 10m), set($v, true, for: renewed 10m)\nb.example and $v -> route\nc.example -> drop",
		"(a.example|b.example) and port == 443 -> route(^^, for: renewed 10m)":                 "var v = false\n(a.example|b.example) and port == 443 -> set($v, true, for: renewed 10m)\n(a.example|b.example) and ($v or port == 443) -> route",
		"c.example\na.example -> exclude(sites: c.example, for: renewed 10m)\nb.example":       "var v = false\nc.example\na.example -> set($v, true, for: renewed 10m)\nc.example and $v -> exclude\nb.example",
		"on lookup(a.example) -> route(b.example, for: renewed 10m)":                           "var v = false\non lookup(a.example) -> set($v, true, for: renewed 10m)\nb.example and $v -> route",
		"a.example -> redirect(x.example, sites: b.example, for: forever)\nb.example -> route": "var v = false\na.example -> set($v, true)\nb.example and $v -> redirect(x.example)\nb.example -> route",
		"a.example, c.example -> drop(b.example, for: renewed 10m), route\nb.example -> route": "var v = false\na.example|c.example -> route, set($v, true, for: renewed 10m)\nb.example and $v -> drop\nb.example -> route",
	} {
		x, y := inHiss(t, short), inHiss(t, long)
		one, two, did := NewSessions(), NewSessions(), 0
		now := time.Unix(1e9, 0)
		one.Now = func() time.Time { return now }
		two.Now = one.Now
		for range 3000 {
			now = now.Add(time.Duration(r.IntN(8)) * time.Minute)
			name := names[r.IntN(3)]
			f := Flow{Names: []string{name}, Dst: addrs[name], Opening: true, Device: []string{"", "tv"}[r.IntN(2)]}
			port := hiss.Value{Kind: hiss.Number, Num: float64(80 + 363*r.IntN(2))}
			f.Facts = func(fact string, _ map[string]*hiss.Node) (hiss.Value, bool) { return port, fact == "port" }
			if r.IntN(3) == 0 {
				f.Opening = false
				g := f
				f.Sessions, g.Sessions = one, two
				x.Looked(1, f, []netip.Addr{f.Dst})
				y.Looked(1, g, []netip.Addr{f.Dst})
				continue
			}
			g := f
			f.Sessions, g.Sessions = one, two
			p, q := Match(1, []*Rules{x}, f).short(), Match(1, []*Rules{y}, g).short()
			if p != q {
				t.Fatalf("%s\n%s: %s, not %s", short, name, p, q)
			}
			if p != "none" {
				did++
			}
		}
		if did < 50 || did == 3000 {
			t.Errorf("%s: only %d", short, did)
		}
	}
}

// What is left out stops the rest of the policy, but not that others are left out too.
func TestExcludeOthers(t *testing.T) {
	for rule, want := range map[string]string{ // of a.example, then b.example 4, 8 and 11 minutes later
		"a.example -> exclude(sites: b.example, for: renewed 10m)":                                      "route leave leave route",
		"a.example -> exclude(sites: ^|b.example, for: renewed 10m)":                                    "leave leave leave route",
		"(a.example|b.example) and port == 443 -> exclude(sites: ^^, for: fixed 10m)":                   "leave leave leave route",
		"a.example -> exclude(sites: **, for: renewed 10m)":                                             "leave leave leave route",
		"a.example -> exclude(route, sites: ^|b.example, for: renewed 10m)":                             "leave leave leave route",
		"!a.example\na.example -> exclude(sites: b.example, for: renewed 10m)":                          "leave leave leave route",
		"a.example -> exclude(sites: ^|b.example, for: renewed 10m)\nb.example -> route, prioritize(1)": "leave route route route",
	} {
		now := time.Unix(1e9, 0)
		s := NewSessions()
		s.Now = func() time.Time { return now }
		d := inHiss(t, "** -> route\n"+rule)
		ask := func(name string, port float64) string {
			f := Flow{Names: []string{name}, Dst: netip.MustParseAddr("192.0.2.1"), Opening: true, Sessions: s}
			f.Facts = func(fact string, _ map[string]*hiss.Node) (hiss.Value, bool) {
				return hiss.Value{Kind: hiss.Number, Num: port}, fact == "port"
			}
			switch Match(1, []*Rules{d}, f).What {
			case Leave, None:
				return "leave"
			case Route:
				return "route"
			}
			return "?"
		}
		got := ask("a.example", 443)
		for _, m := range []time.Duration{4, 4, 3} {
			now = now.Add(m * time.Minute)
			got += " " + ask("b.example", 80)
		}
		if got != want {
			t.Errorf("%s: %s", rule, got)
		}
	}
}
