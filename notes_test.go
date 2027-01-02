package hiss

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNotes(t *testing.T) {
	for _, x := range []struct {
		src  string
		want []string // LINE of the text: what the note has in it
	}{
		// What a comma shares out, and what not.
		{"@rules 2.1\na.example, b.example and port == 443 -> route", []string{"2: only for b.example,"}},
		{"@rules 2.1\na.example, c.example, (b.example|c.example) and port == 443 -> route", []string{"2: only for b.example or c.example,"}},
		{"@rules 2.1\nvar v = ''\non join('Home'), on leave('Work') and weekday == fri -> set($v, '')", []string{`3: only for on leave("Work"),`}},
		{"@rules 2.1\na.example, (b.example and port == 443) -> route", nil},
		{"@rules 2.1\na.example, b.example -> route", nil},
		{"@rules 2.1\na.example and port == 443, b.example and port == 443 -> route", nil},
		{"@rules 2.1\n(a.example|b.example) and port == 443 -> route", nil},
		{"@rules 2.1\na.example, (b.example and port == 1) and weekday == fri -> route", []string{"2: only for b.example and port == 1,"}},
		{"@rules 2.1\na.example, app('x and y') and port == 1 -> route", []string{`2: only for app("x and y"),`}},
		{"@rules 2.1\na.example, b.example and(port == 1) -> route", []string{"2: only for b.example,"}},
		// What never counts, and in a line with commas only if it is so of all.
		{"www.a.example, c.example -> route\na.example -> drop", nil},
		{"www.a.example, c.a.example -> route\na.example -> drop", []string{"1: route never counts here"}},
		{"var m = 'a'\n(a.example and $m == 'x'), b.example -> drop", nil},
		{"www.a.example -> route(reverse_dns: true)\na.example -> drop", []string{"1: line 2 can block a part of this"}},
		{"var mode = 'a'\na.example and $mode == 'x' -> drop\nb.example -> set($mode, 'b')", []string{`2: as $mode == "x" is never so`}},
		{"var mode = 'a'\na.example and $mode == 'x' -> drop\nb.example -> set($mode, 'x')", nil},
		{"www.a.example -> route\na.example -> drop", []string{"1: route never counts here: line 2 is for all of this too, and drop comes before it"}},
		{"www.a.example and port == 1 -> route\na.example -> drop, prioritize(1)", []string{"1: route never counts here: line 2 is for all of this too, and has the higher number"}},
		{"www.a.example -> route\na.example -> redirect(x.example)", nil}, // an alias still goes by the route
		{"www.a.example -> route\na.example -> route", nil},
		// drop wins.
		{"a.example -> route\nads.a.example -> drop", []string{"1: line 2 can block a part of this: ads.a.example"}},
		{"a.example -> redirect(b.example)\nport == 80 -> drop", []string{"1: line 2 can block a part of this: port == 80"}},
		{"a.example -> route\ny.a.example -> drop\nz.a.example -> drop\n\nport == 80 -> drop\nx.a.example -> drop\nb.example -> drop", []string{"1: 4 lines can block a part of this, as y.a.example, z.a.example, port == 80"}},
		{"a.example and port == 80 -> route\na.example and port == 443 -> drop", nil},
		{"a.example -> route\nb.example -> drop\na.example -> set($v, 1)\nvar v = 0", nil},
		{"a.example -> route\non lookup(ads.a.example) -> drop(for: renewed 1m)", nil},
		// And what a higher number lifts.
		{"ads.a.example -> route, prioritize(10)\na.example -> drop", []string{"1: this line can lift the block of line 2: a.example"}},
		{"a.example -> route, prioritize(10)\nads.a.example -> drop\nb.a.example -> drop", []string{"1: this line can lift the blocks of 2 lines, as ads.a.example, b.a.example", "2: has the higher number", "3: has the higher number"}},
		// Nothing of a text in version 2, and nothing of a line with !.
		{"@rules 2\na.example, b.example and port == 443 -> route\nads.a.example -> drop", nil},
		{"!a.example\nb.example", nil},
	} {
		s, errs := Compile(x.src, Connections)
		if len(errs) > 0 {
			t.Errorf("%s\n%v", x.src, errs)
			continue
		}
		got := s.Notes(x.src)
		ok := len(got) == len(x.want)
		for i := 0; ok && i < len(got); i++ {
			n, text, _ := strings.Cut(x.want[i], ": ")
			ok = fmt.Sprint(1+strings.Count(x.src[:got[i].Pos], "\n")) == n && strings.Contains(got[i].Text, text)
		}
		if !ok {
			t.Errorf("%s\n%+v\nwant %q", x.src, got, x.want)
		}
	}
	src := "@rules 2.1\na.example -> route\n@place mitm {\nlocal var n = 1\na.example/x and $n == 2 -> drop\na.example -> fake('x')\na.example/y -> drop\n}"
	p, m, errs := CompileBoth(src)
	if got := fmt.Sprint(p.Notes(src), m.Notes(src)); len(errs) > 0 || !strings.HasPrefix(got, "[] ") || !strings.Contains(got, "as $n == 2 is never so") || !strings.Contains(got, "line 7 can block a part of this: a.example/y") {
		t.Error(got, errs)
	}
}

func TestNotesLocal(t *testing.T) {
	src := "@rules 2.1\n@place policy {\nlocal use lesson_done as b from extension \"Kids time\"\nlocal const c = b.example\nvar v = 1\na.example, x.$c and port == 1 -> route\non join, on b and weekday == fri -> set($v, 2)\n}"
	p, _, errs := CompileBothWith(src, kids(t))
	got := fmt.Sprint(p.Notes(src))
	if len(errs) > 0 || strings.Contains(got, ofBlock) || !strings.Contains(got, "only for x.${c},") || !strings.Contains(got, "only for on b,") {
		t.Errorf("%q %v", got, errs)
	}
}

// A long list has its notes at once.
func TestNotesLong(t *testing.T) {
	many := func(s string, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, s+"\n", i)
		}
		return b.String()
	}
	for name, src := range map[string]string{
		"all":        "** -> route\n" + many("a%d.example -> drop", 100_000),
		"words":      many("~a%d -> route", 2000) + many("b%d.example -> drop", 20_000),
		"each":       many("a%d.example -> route", 30_000) + many("x.a%d.example and port == 1 -> drop", 30_000),
		"ports":      many("port == %d -> route", 3000) + many("port in 1..%d -> drop", 3000)[len("port in 1..0 -> drop\n"):],
		"more words": many("~a%d -> route", 50_000) + many("b%d.example -> drop", 50_000),
		"one site":   many("a.example and port == %d -> route", 20_000) + "a.example -> drop",
		"long":       many("~a%d and ~b and ~c and ~d and ~e and ~f and ~g and ~h -> route", 3000) + many("~a%d and ~b and ~c and ~d and ~e and ~f and ~g and ~i -> drop", 3000),
	} {
		s, _ := Compile(src, Connections)
		began := time.Now()
		got := s.Notes(src)
		if took := time.Since(began); took > 3*time.Second || len(got) == 0 && name != "more words" { // there are too many of those
			t.Errorf("%s: %v, %d", name, took, len(got))
		} else {
			t.Log(name, took, len(got))
		}
	}
}
