package convert

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/ruleset"
)

func compiled(t *testing.T, text string) *hiss.Set {
	t.Helper()
	s, bad := hiss.Compile(text, hiss.Connections)
	if len(bad) > 0 {
		t.Fatalf("%s: %v", text, bad)
	}
	return s
}

func at(t *testing.T, s *hiss.Set, x *Times, way string) string {
	t.Helper()
	rules, errs := ForRouter(x.Rules(s, way))
	if len(errs) > 0 {
		t.Fatalf("way %q: %v", way, errs)
	}
	var out []string
	for _, r := range rules {
		out = append(out, r.Line)
	}
	return strings.Join(out, "\n")
}

func TestTimes(t *testing.T) {
	// 2027-01-01 is a Friday.
	day := time.Date(2027, 1, 1, 15, 0, 0, 0, time.UTC)
	night := time.Date(2027, 1, 2, 3, 0, 0, 0, time.UTC)
	for _, c := range []struct{ text, day, night, unset string }{
		{"~ads and time in 22:00..07:00 -> drop", "", "drop:~ads", "drop:~ads"},
		{"~ads and not time in 22:00..07:00 -> drop", "drop:~ads", "", "drop:~ads"},
		{"~ads and night_of == fri and time in 22:00..07:00 -> drop", "", "drop:~ads", "drop:~ads"},
		{"(weekday == fri and a.example) or b.example", "a.example\nb.example", "b.example", "a.example\nb.example"},
		{"weekday == fri and a.example, b.example", "a.example\nb.example", "b.example", "a.example\nb.example"},
		{"~shop\nif weekday == fri {\n\ta.shop.example -> drop\n} else {\n\tb.shop.example -> drop\n}", "~shop\ndrop:a.shop.example", "~shop\ndrop:b.shop.example", "~shop\ndrop:a.shop.example\ndrop:b.shop.example"},
		{"a.example and time in 09:00..17:00 -> redirect(b.example)", "redirect:a.example;to:b.example", "", "drop:a.example"},
		{"!a.example\na.example -> drop\n~b", "!a.example\n~b\ndrop:a.example", "!a.example\n~b\ndrop:a.example", "!a.example\n~b\ndrop:a.example"},
		// Until the clock is set nothing opens what another rule blocks.
		{"~a -> drop\na.example and time in 09:00..17:00 -> route, prioritize(1)", "a.example\ndrop:and:(~a, not:a.example)", "drop:~a", "a.example\ndrop:~a"},
		{"c.example\nconnected(c.example) and a.example and time < 12:00 -> drop", "c.example", "c.example\nif:c.example;then:drop:a.example", "c.example\nif:c.example;then:drop:a.example"},
		{"a.example and time in 22:00..07:00 -> route(for: 10m)\non time(22:00) and night_of == fri -> turn_on(\"Night\")", "", "route[ttl=10m]:a.example", "a.example"},
	} {
		s := compiled(t, "@rules 2.1\n"+c.text)
		_, x, errs := ForRouterAll(s)
		if len(errs) > 0 {
			t.Errorf("%s: %v", c.text, errs)
			continue
		}
		for _, w := range []struct{ name, way, want string }{{"day", x.Way(day), c.day}, {"night", x.Way(night), c.night}, {"unset", Unset, c.unset}} {
			if got := sorted(at(t, s, x, w.way)); got != sorted(w.want) {
				t.Errorf("%s\n%s:\n%s\nwant\n%s", c.text, w.name, got, w.want)
			}
		}
	}
}

func sorted(s string) string {
	l := strings.Split(s, "\n")
	slices.Sort(l)
	return strings.Join(l, "\n")
}

func TestTimesRefused(t *testing.T) {
	for text, want := range map[string]string{
		"time in 22:00..07:00 -> drop":                        "names the sites",
		"a.example or time in 22:00..07:00 -> drop":           "names the sites",
		"on time(08:00) and network(\"x\") -> turn_on(\"x\")": "stays on its own network",
		"a.example and port == 443 and time > 08:00 -> drop":  "cannot ask for the port",
		"a.example and time < 12:00 -> redirect(b.example, port: 1)\nc.example and time > 12:00 -> redirect(b.example, port: 2)": "same port",
	} {
		if _, _, errs := ForRouterAll(compiled(t, "@rules 2.1\n"+text)); len(errs) != 1 || !strings.Contains(errs[0].Text, want) {
			t.Errorf("%s: %v, want %s", text, errs, want)
		}
	}
	var b strings.Builder
	b.WriteString("@rules 2.1\n")
	for i := range 1200 {
		fmt.Fprintf(&b, "s%d.example and time == %02d:%02d -> drop\n", i, i/60, i%60)
	}
	if _, _, errs := ForRouterAll(compiled(t, b.String())); len(errs) != 1 || !strings.Contains(errs[0].Text, "too many different times") {
		t.Errorf("%v", errs)
	}
}

// At every minute of two weeks, what the router does is what the apps do.
func TestTimesAsApps(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	conds := []string{"time in 22:00..07:00", "time < 09:30", "time >= 12:00", "weekday in [mon, tue, wed]", "weekday == sun", "night_of in [fri, sat]", "time == 13:37", "time in [08:00..09:00, 20:00]", "not weekday == wed"}
	sites := []string{"a.example", "b.example", "~x", "x.c.example", "c.example"}
	names := []string{"a.example", "www.b.example", "x.example", "x.c.example", "c.example", "other.example"}
	pick := func(list []string) string { return list[r.IntN(len(list))] }
	tried := 0
	for range 400 {
		var lines []string
		for range 1 + r.IntN(4) {
			c := pick(conds)
			switch r.IntN(4) {
			case 0:
				c = "(" + c + " or " + pick(conds) + ")"
			case 1:
				c = "not (" + c + " and " + pick(conds) + ")"
			}
			lines = append(lines, pick(sites)+" and "+c+pick([]string{"", " -> drop"}))
		}
		lines = append(lines, pick(sites))
		text := "@rules 2.1\n" + strings.Join(lines, "\n")
		s, bad := hiss.Compile(text, hiss.Connections)
		if len(bad) > 0 {
			continue // as with a weekday and a time past midnight
		}
		_, x, errs := ForRouterAll(s)
		if len(errs) > 0 || x == nil {
			t.Fatalf("%s: %v", text, errs)
		}
		tried++
		rules, _ := ruleset.CompileHiss(text, nil)
		was := map[string]*match.Set{}
		unset := match.MustCompile(strings.Split(at(t, s, x, Unset), "\n"))
		for range 40 {
			now := time.Date(2027, 1, 1+r.IntN(14), r.IntN(24), r.IntN(60), 0, 0, time.UTC)
			w := x.Way(now)
			if was[w] == nil {
				was[w] = match.MustCompile(strings.Split(at(t, s, x, w), "\n"))
			}
			for _, n := range names {
				m := was[w].MatchAny(n)
				got := ruleset.Answer{}.What
				if m.Drop {
					got = ruleset.Drop
					if !unset.MatchAny(n).Drop {
						t.Fatalf("%s\n%s: not blocked while the clock is not set", text, n)
					}
				} else if m.Matched {
					got = ruleset.Route
				}
				ses := &ruleset.Sessions{Now: func() time.Time { return now }}
				a := ruleset.Match(1, []*ruleset.Rules{rules}, ruleset.Flow{Names: []string{n}, Dst: netip.MustParseAddr("192.0.2.1"), Sessions: ses})
				if a.What != got {
					t.Fatalf("%s\n%s at %s: router %v, apps %v", text, n, now.Format("Mon 15:04"), got, a.What)
				}
			}
		}
	}
	if tried < 200 {
		t.Errorf("only %d texts", tried)
	}
}

// With a rule list, prioritize, lines without a time and what remembers: nothing that is
// blocked at some time is open until the clock is set, and leaving out what the time has
// nothing to do with (near) changes nothing.
func TestTimesWithList(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	conds := []string{"", " and time < 09:30", " and time >= 12:00", " and weekday == sun", " and not time in 08:00..10:00"}
	sites := []string{"a.example", "b.example", "~x", "x.c.example", "c.example", "d.example", "x.d.example", "a.example or e.example", "a.example and not x.a.example", "connected(d.example) and b.example", "192.0.2.0/24", "extension('pick') == 'yes'", "not a.example"}
	does := []string{" -> drop", " -> drop", "", "", " -> route, prioritize(1)", " -> drop, prioritize(-2)", " -> route(for: 1h)", " -> redirect(f.example)", " -> drop(for: 1d)"}
	pick := func(list []string) string { return list[r.IntN(len(list))] }
	tried, listed := 0, 0
	for range 6000 {
		var sets []*hiss.Set
		var texts []string
		for range 1 + r.IntN(2) {
			lines := []string{pick([]string{"@rules 2.1", "@rules 2.1", "@rules 2"})}
			for range 1 + r.IntN(6) {
				lines = append(lines, pick(sites)+pick(conds)+pick(does))
			}
			s, bad := hiss.Compile(strings.Join(lines, "\n"), hiss.Connections)
			if len(bad) == 0 {
				sets, texts = append(sets, s), append(texts, strings.Join(lines, "\n"))
			}
		}
		if len(sets) == 0 {
			continue
		}
		s, err := hiss.Join(sets...)
		if err != nil {
			t.Fatal(err)
		}
		rules, x, errs := ForRouterAll(s)
		if x == nil {
			continue
		}
		ways := x.Ways(1000)
		var all, got []string
		for _, w := range ways {
			list, wrong := ForRouter(x.Rules(s, w))
			for _, e := range wrong {
				all = append(all, e.Text)
			}
			for _, l := range list {
				all = append(all, l.Line)
			}
		}
		unset, wrong := ForRouter(x.Rules(s, Unset))
		if len(wrong) == 0 {
			for _, l := range unset {
				all = append(all, l.Line)
			}
		}
		for _, l := range rules {
			got = append(got, l.Line)
		}
		for _, e := range errs {
			got = append(got, e.Text)
		}
		slices.Sort(all)
		slices.Sort(got)
		if all, got = slices.Compact(all), slices.Compact(got); !slices.Equal(all, got) {
			t.Fatalf("%s\ngot  %q\nwant %q", strings.Join(texts, "\n---\n"), got, all)
		}
		if len(errs) > 0 || len(wrong) > 0 {
			continue
		}
		tried++
		if len(texts) > 1 {
			listed++
		}
		set := match.MustCompile(strings.Split(at(t, s, x, Unset), "\n"))
		for _, w := range ways {
			m := match.MustCompile(strings.Split(at(t, s, x, w), "\n"))
			for _, n := range []string{"a.example", "x.a.example", "b.example", "x.example", "x.c.example", "c.example", "x.d.example", "e.example"} {
				if m.MatchAny(n).Drop && !set.MatchAny(n).Drop {
					t.Fatalf("%s\n%s is blocked in way %s, and open until the clock is set", strings.Join(texts, "\n---\n"), n, w)
				}
			}
		}
	}
	if tried < 300 || listed < 100 {
		t.Errorf("only %d texts, %d with a list", tried, listed)
	}
}

// What takes longest for its length is refused, or done soon.
func TestTimesLong(t *testing.T) {
	lines := func(n int, line func(i int) string) string {
		var b strings.Builder
		b.WriteString("@rules 2.1\n")
		for i := range n {
			b.WriteString(line(i) + "\n")
		}
		return b.String()
	}
	clock := func(i int) string { return fmt.Sprintf("%02d:%02d", i/60%24, i%60) }
	for name, text := range map[string]string{
		"many times":   "@rules 2.1\na.example and (" + strings.Repeat("time == 00:00 or ", 20) + strings.TrimSuffix(strings.ReplaceAll(lines(1440, func(i int) string { return "time == " + clock(i) + " or" })[11:], "\n", " "), " or ") + ") -> drop\n",
		"a large list": lines(20000, func(i int) string { return fmt.Sprintf("s%d.example -> drop", i) }) + lines(25, func(i int) string { return fmt.Sprintf("t%d.example and time == %s -> drop", i, clock(i)) })[11:],
		"many sites":   lines(700, func(i int) string { return fmt.Sprintf("t%d.example and time == %s -> drop", i, clock(i)) }) + "(" + strings.TrimSuffix(strings.ReplaceAll(lines(20000, func(i int) string { return fmt.Sprintf("s%d.example or", i) })[11:], "\n", " "), " or ") + ") and time < 12:00\n",
		"many that lift": lines(800, func(i int) string {
			return fmt.Sprintf([]string{"~a%d and time != %s -> drop", "~b%d and time != %s -> route, prioritize(1)"}[i%2], i, clock(i/2%99))
		}),
		"a long drop": "@rules 2.1\n(" + strings.TrimSuffix(strings.ReplaceAll(lines(10000, func(i int) string { return fmt.Sprintf("s%d.example or", i) })[11:], "\n", " "), " or ") + ") and time in 22:00..07:00 -> drop\n" +
			lines(60, func(i int) string { return fmt.Sprintf("x.s%d.example -> route, prioritize(1)", i) })[11:],
		"long that lift": lines(72, func(i int) string {
			return fmt.Sprintf([]string{"(%s) and time != %s -> drop", "(%s) and time != %s -> route, prioritize(1)"}[i%2], strings.TrimSuffix(strings.ReplaceAll(lines(32, func(j int) string { return fmt.Sprintf("~w%dx%d or", i, j) })[11:], "\n", " "), " or "), clock(i))
		}),
	} {
		s := compiled(t, text)
		start := time.Now()
		_, _, errs := ForRouterAll(s)
		if d := time.Since(start); d > time.Minute { // without -race at most 3 s
			t.Errorf("%s: %v", name, d)
		}
		if refused := len(errs) > 0; refused == (name == "a large list" || name == "a long drop") {
			t.Errorf("%s: %v", name, errs[:min(1, len(errs))])
		}
	}
}
