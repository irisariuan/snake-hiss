package hiss

import (
	"regexp"
	"strings"
)

// nameIn are the names that a word or a text with $name in it asks for.
var nameIn = regexp.MustCompile(`\$(?:\$|\{?([a-z][a-z0-9_]*))`)

// Only is a text in version 2.1 or later without what stands in it for other places than
// this one, also the comments there: for one who is not to see that. Each line keeps its
// number. Of the names made there, those stay that the rest uses. ok false: the text has a
// mistake, so it cannot be told what is for which place, and it is only its first line.
func Only(src string, place *Place) (text string, ok bool) {
	was, errs := Compile(src, place)
	if len(errs) == 0 {
		if len(was.old) == 1 && was.old[0] {
			return src, true
		}
		text = withoutOthers(src, place)
		now, errs := Compile(text, place)
		ok = len(errs) == 0 && len(now.Rules) == len(was.Rules)
		for _, p := range []*Place{Connections, Interception} {
			if ok && p != place {
				left, errs := Compile(text, p)
				ok = len(left.Rules)+len(errs) == 0
			}
		}
	}
	if !ok {
		text = strings.TrimSpace(strings.TrimPrefix(headRe.FindString(src), "\ufeff"))
	}
	return text, ok
}

// withoutOthers is Only for a text without a mistake.
func withoutOthers(src string, place *Place) string {
	toks, _ := lex(src)
	w := words{place: place}
	// away: it stands for another place. turn: there one begins or ends.
	away, turn := make([]bool, len(toks)), make([]bool, len(toks))
	for i, t := range toks {
		was := w.place
		w.pass(t)
		turn[i] = w.place != was
		away[i] = was != place && !turn[i]
	}
	out := []byte(src)
	for i := range out {
		if out[i] != '\n' && out[i] != '\r' {
			out[i] = ' '
		}
	}
	keep := func(from, to int) { copy(out[from:to], src[from:to]) }
	need := []string{} // names, each once
	asked := map[string]bool{}
	ask := func(name string) {
		if !asked[name] {
			asked[name] = true
			need = append(need, name)
		}
	}
	made := definitions(src)
	called := map[string]bool{}
	for _, d := range made {
		called[d.Name] = called[d.Name] || d.Kind == "fn" || d.Kind == useWord
	}
	note := func(i int) {
		t := toks[i]
		if t.kind == tWord || t.fills {
			for _, m := range nameIn.FindAllStringSubmatch(src[t.pos:t.end], -1) {
				ask(m[1])
			}
		}
		if t.kind == tWord && called[t.text] { // also without ( )
			ask(t.text)
		}
	}
	from, whole := 0, true // what stands between two words that are for the place
	for i, t := range toks {
		if away[i] {
			whole = false
			continue
		}
		if whole && !turn[i] {
			keep(from, t.pos)
		}
		keep(t.pos, t.end)
		note(i)
		from, whole = t.end, true
	}
	if whole {
		keep(from, len(src))
	}
	// The lines that make names there.
	type line struct{ from, to int }
	lines := map[string][]line{}
	for i, d := 0, 0; i < len(toks); i++ {
		j := i
		for j < len(toks) && toks[j].kind != tNewline && toks[j].kind != tEOF && away[j] {
			j++
		}
		if j == i {
			continue
		}
		for ; d < len(made) && made[d].Start < toks[j-1].end; d++ {
			if made[d].Start >= toks[i].pos && made[d].block == 0 {
				lines[made[d].Name] = append(lines[made[d].Name], line{i, j})
			}
		}
		i = j
	}
	for len(need) > 0 {
		name := need[len(need)-1]
		need = need[:len(need)-1]
		for _, l := range lines[name] {
			for i := l.from; i < l.to; i++ {
				keep(toks[i].pos, toks[i].end)
				note(i)
			}
		}
	}
	return string(out)
}
