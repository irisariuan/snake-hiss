package ruleset

import (
	"net/netip"
	"testing"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
)

// What for: says of the first, each and the last connection: each minute one of them opens
// (o), is tried while it is blocked (o), closes (c), or is looked up (l). Then the time runs
// without any. want is for how many minutes after the last of them the rule still holds.
func TestLifetimes(t *testing.T) {
	at := netip.MustParseAddr("192.0.2.1")
	for _, x := range []struct {
		rule, does string
		want       int
	}{
		{"a.example -> route(for: fixed 10m)", "oc", 9},
		{"a.example -> route(for: fixed 10m)", "ococo", 6},
		{"a.example -> route(for: fixed 10m)", "o....", 6},
		{"a.example -> route(for: renewed 10m)", "ococo", 10},
		{"a.example -> route(for: renewed 10m)", "o....", 6},
		{"a.example -> route(for: renewed 10m)", "o...c", 6},
		{"a.example -> route(for: idle 10m)", "ococ", 10},
		{"a.example -> route(for: idle 10m)", "o...c", 10},
		{"a.example -> route(for: idle 10m)", "o...............c", 10},
		{"a.example -> route(for: idle 10m)", "o....", 99},
		{"@rules 2.1\na.example -> route(for: 10m)", "o...c", 10},
		{"@rules 2.1\na.example -> route(for: 10m)", "o....", 99},
		{"a.example -> route(for: forever)", "oc", 99},
		{"a.example -> drop(for: fixed 10m)", "ooo", 8},
		{"a.example -> drop(for: renewed 10m)", "ooo", 10},
		{"@rules 2.1\na.example -> drop(for: 10m)", "ooo", 10},
		{"on lookup(a.example) -> route(for: renewed 10m)", "lo...c", 5},
		{"on lookup(a.example) -> route(for: renewed 10m)", "loclo", 9},
		{"on lookup(a.example) -> route(for: fixed 10m)", "loclo", 6},
		{"on lookup(a.example) -> route(for: idle 10m)", "lo...c", 10},
		{"on lookup(a.example) -> route(for: idle 10m)", "lo....", 99},
		{"on lookup(a.example) -> drop(for: renewed 10m)", "looo", 7},
		{"on lookup(a.example) -> drop(for: fixed 10m)", "l.l", 8},
		{"@rules 2.1\non lookup(a.example) -> route(for: 10m)", "lo...c", 5},
		{"@rules 2.1\non lookup(a.example) -> drop(for: 10m)", "l.l", 10},
	} {
		now := time.Unix(1e9, 0)
		s := NewSessions()
		s.Now = func() time.Time { return now }
		d := inHiss(t, x.rule)
		var open []*Conn
		f := Flow{Names: []string{"a.example"}, Dst: at, Sessions: s, Opening: true}
		for i, c := range x.does {
			if i > 0 {
				now = now.Add(time.Minute)
			}
			switch c {
			case 'o':
				if Match(1, []*Rules{d}, f).What == Route {
					open = append(open, s.Opened("", f.Names, at))
				}
			case 'c':
				open[len(open)-1].Close()
				open = open[:len(open)-1]
			case 'l':
				d.Looked(1, Flow{Names: f.Names, Sessions: s}, []netip.Addr{at})
			}
		}
		got := 1
		for got < 99 {
			if now = now.Add(time.Minute); len(s.List()) == 0 {
				break
			}
			got++
		}
		if got != x.want {
			t.Errorf("%s, %s: %d minutes, not %d", x.rule, x.does, got, x.want)
		}
	}
}

func TestLifetimesOfVars(t *testing.T) {
	at := netip.MustParseAddr("192.0.2.1")
	now := time.Unix(1e9, 0)
	s := NewSessions()
	s.Now = func() time.Time { return now }
	d := inHiss(t, "var n = 0\nvar r = 0\na.example -> route, set($n, $n + 1, for: fixed 10m), set($r, $r + 1, for: renewed 10m)\nb.example -> set($n, 7)\nx.example and $n == 0 -> drop(reply: pretend)\ny.example and $r == 0 -> drop")
	open := func(name string) string {
		return Match(1, []*Rules{d}, Flow{Names: []string{name}, Dst: at, Sessions: s, Opening: true}).short()
	}
	for i := range 3 { // at 0, 4 and 8 minutes
		if i > 0 {
			now = now.Add(4 * time.Minute)
		}
		open("a.example")
	}
	if got := s.varsOf(varKey{policy: 1}, d.hiss.set)["n"].Num; got != 3 {
		t.Errorf("counted %v", got)
	}
	now = now.Add(3 * time.Minute) // 11
	if x, y := open("x.example"), open("y.example"); x == "none" || y != "none" {
		t.Errorf("after 11 minutes: %s, %s", x, y)
	}
	open("a.example") // a new time starts
	now = now.Add(9 * time.Minute)
	if x := open("x.example"); x != "none" {
		t.Errorf("the second time: %s", x)
	}
	open("a.example") // a minute before the time of the second is over the clock sets it
	clock := varKey{policy: 1, device: clockSets}
	now = now.Add(20 * time.Second)
	s.setVars(clock, []varSet{{name: "n", v: hiss.Value{Kind: hiss.Number, Num: 50}, long: 10 * time.Second}}, d.hiss.set, now)
	now = now.Add(20 * time.Second)
	open("a.example")
	now = now.Add(9 * time.Minute)
	if got := s.varsOf(varKey{policy: 1}, d.hiss.set)["n"].Num; got != 3 {
		t.Errorf("after the clock: %v", got)
	}
	open("b.example") // it says nothing of how long
	now = now.Add(time.Hour)
	if got := s.varsOf(varKey{policy: 1}, d.hiss.set)["n"].Num; got != 7 {
		t.Errorf("set by another rule: %v", got)
	}
}
