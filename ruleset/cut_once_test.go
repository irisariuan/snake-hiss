package ruleset

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
)

// ends are the sites that e is for, of those asked about.
func ends(e Ending) string {
	var out []string
	for _, n := range []string{"a.example", "b.example", "c.example"} {
		if e.Fits([]string{n}, netip.MustParseAddr("192.0.2.9")) {
			out = append(out, n[:1])
		}
	}
	for _, a := range []string{"104.16.0.1", "10.1.1.1"} {
		if e.Fits(nil, netip.MustParseAddr(a)) {
			out = append(out, a)
		}
	}
	return strings.Join(out, " ")
}

func TestCutOnce(t *testing.T) {
	for rules, want := range map[string]string{
		"a.example -> cut":                                        "a",
		"a.example -> cut(none)":                                  "a",
		"a.example -> cut(b.example)":                             "b",
		"a.example -> cut(^|b.example)":                           "a b",
		"a.example|c.example -> cut(^^)":                          "a c",
		"a.example -> cut(**)":                                    "a b c",
		"a.example -> cut(**|0.0.0.0/0|::/0)":                     "a b c 104.16.0.1 10.1.1.1",
		"a.example -> cut(AS13335)":                               "104.16.0.1",
		"a.example -> cut(AS64500|10.0.0.0/8)":                    "10.1.1.1",
		"a.example -> cut(b.example)\na.example -> cut":           "a b",
		"a.example -> cut(b.example), route":                      "b",
		"a.example -> route\na.example -> cut(b.example)":         "b",
		"fn bye(s: site) => cut($s)\na.example -> bye(b.example)": "b",
		"b.example -> cut":                                        "-",
		"a.example -> cut\na.example -> exclude":                  "-",
		"a.example -> cut\na.example -> exclude(route)":           "a",
		"app('x') and a.example -> cut":                           "-", // not known
		"on lookup(a.example) -> cut(b.example)":                  "-",
		"~nothing.example -> cut(b.example)\na.example -> cut":    "a",
	} {
		got := "-"
		s := NewSessions()
		s.Cut = func(e Ending) {
			if e.Policy != 1 || e.Device != "phone" || e.Everyone || strings.Join(e.By, " ") != "a.example" {
				t.Errorf("%s: %+v", rules, e)
			}
			got = ends(e)
		}
		d := inHiss(t, rules)
		f := Flow{Device: "phone", Names: []string{"a.example"}, Dst: netip.MustParseAddr("192.0.2.1"), Sessions: s}
		if Match(1, []*Rules{d}, f); got != "-" {
			t.Errorf("%s: only asked, and it ends %s", rules, got)
		}
		f.Opening, f.Again = true, true
		if Match(1, []*Rules{d}, f); got != "-" {
			t.Errorf("%s: for a connection that is open it ends %s", rules, got)
		}
		f.Again = false
		if Match(1, []*Rules{d}, f); got != want {
			t.Errorf("%s: ends %q, want %q", rules, got, want)
		}
		if !d.Ends() || d.Cuts() {
			t.Errorf("%s: %v, %v", rules, d.Ends(), d.Cuts())
		}
	}
	// A connection without a name is known by its address.
	s, n := NewSessions(), 0
	s.Cut = func(e Ending) {
		if n++; e.Addr != netip.MustParseAddr("192.0.2.1") || !e.Fits(nil, netip.MustParseAddr("192.0.2.1")) || e.Fits(nil, netip.MustParseAddr("192.0.2.2")) {
			t.Error("it ends another address")
		}
	}
	if Match(1, []*Rules{inHiss(t, "192.0.2.0/24 -> cut")}, Flow{Dst: netip.MustParseAddr("192.0.2.1"), Opening: true, Sessions: s}); n != 1 {
		t.Error("an address ends nothing")
	}
}

func TestCutOtherwise(t *testing.T) {
	s := NewSessions()
	now := time.Date(2026, 1, 1, 22, 0, 30, 0, time.UTC)
	s.Now = func() time.Time { return now }
	var got []string
	s.Cut = func(e Ending) {
		who := e.Device
		if e.Everyone {
			who = "all"
		}
		got = append(got, who+": "+ends(e))
	}
	is := func(what, want string) {
		t.Helper()
		if x := strings.Join(got, ", "); x != want {
			t.Errorf("%s: %q, want %q", what, x, want)
		}
		got = nil
	}
	d := inHiss(t, "on time(22:00) -> cut(a.example)\non join('Home') -> cut(b.example)\non leave -> cut(**)")
	at := d.Due(now.Add(-time.Minute), now)
	d.Clock(s, 1, at[0], know(""))
	is("the clock", "all: a")
	now = now.Add(time.Hour)
	d.Clock(s, 1, at[0], know(""))
	is("late", "")
	d.Joined(s, 1, "Work", true)
	is("another network", "")
	d.Joined(s, 1, "Home", true)
	is("home", ": b")
	d.Joined(s, 1, "Home", false)
	is("left", ": a b c")

	look := Flow{Device: "phone", Names: []string{"a.example"}, Sessions: s, Again: true}
	asks := inHiss(t, "var x = false\non lookup(a.example) -> set($x, true), cut(b.example)")
	asks.Looked(1, look, []netip.Addr{netip.MustParseAddr("192.0.2.1")})
	is("asked by the program", "")
	look.Again = false // and the app asks at once
	asks.Looked(1, look, []netip.Addr{netip.MustParseAddr("192.0.2.1")})
	is("asked by an app", "phone: b")
	now = now.Add(time.Minute)

	// A router knows lookups alone.
	text := "on lookup(a.example) -> cut(b.example)\na.example -> cut\nc.example -> cut(b.example)\na.example|c.example -> route"
	set, errs := hiss.Compile("@rules 2.2\n"+text, hiss.Connections)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	r := SettersOf(set, []string{text})
	r.LookedUp(s, 1, "phone", []string{"a.example"}, know(""))
	is("looked up", "phone: b, phone: a")
	r.LookedUp(s, 1, "phone", []string{"a.example"}, know(""))
	is("for the other kind of address", "")
	if r.LookedUp(s, 1, "phone", []string{"b.example"}, know("")) {
		t.Error("nothing is set")
	}
	is("another site", "")
}
