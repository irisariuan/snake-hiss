package hiss

import "regexp"

// wordsRe are the words in a text, with what stands between quotation marks.
var wordsRe = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)

// Only is a text in version 2.1 or later without what stands in it for other places than
// this one, also the comments there: for one who is not to see that. Each line keeps its
// number. Of the names made there, those stay that the rest uses.
func Only(src string, place *Place) string {
	toks, _ := lex(src)
	w := words{place: place}
	away := make([]bool, len(toks)) // it stands for another place
	for i, t := range toks {
		was := w.place
		w.pass(t)
		if w.old {
			return src
		}
		away[i] = was != place && w.place == was
	}
	out := []byte(src)
	for i := range out {
		if out[i] != '\n' && out[i] != '\r' {
			out[i] = ' '
		}
	}
	keep := func(from, to int) { copy(out[from:to], src[from:to]) }
	used := map[string]bool{} // all words, which can be names
	note := func(t token) {
		for _, n := range wordsRe.FindAllString(t.text, -1) {
			used[n] = true
		}
	}
	from := 0
	for i, t := range toks {
		switch {
		case !away[i]:
			note(t)
			if i == 0 || !away[i-1] {
				keep(from, t.pos)
			}
			keep(t.pos, t.end)
			from = t.end
		case i > 0 && !away[i-1]:
			from = len(src)
		}
	}
	if from < len(src) {
		keep(from, len(src))
	}
	made := definitions(src)
	for again := true; again; {
		again = false
		for i := 0; i < len(toks); i++ {
			j := i
			for j < len(toks) && toks[j].kind != tNewline && toks[j].kind != tEOF && away[j] {
				j++
			}
			if j == i {
				continue
			}
			a, b := toks[i].pos, toks[j-1].end
			for _, d := range made {
				if d.Start >= a && d.End <= b && d.block == 0 && used[d.Name] && out[d.Start] == ' ' {
					again = true
					keep(a, b)
					for _, t := range toks[i:j] {
						note(t)
					}
					break
				}
			}
			i = j
		}
	}
	return string(out)
}
