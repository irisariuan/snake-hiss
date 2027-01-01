package hiss

import "strings"

// placeWord begins the line that says where the rules of a text go: @place mitm.
const placeWord = "@place"

// placeLine is what stands behind @place, if the text begins with it: below the line
// of the version, or as its first. end is behind the line.
func placeLine(toks []token) (word, value token, end int) {
	i := 0
	for toks[i].kind == tHead || toks[i].kind == tNewline {
		i++
	}
	if toks[i].kind != tWord || toks[i].text != placeWord {
		return token{}, token{}, 0
	}
	word = toks[i]
	for end = i + 1; toks[end].kind != tNewline && toks[end].kind != tEOF; end++ {
	}
	if end > i+2 && toks[i+2].kind == tPunct && toks[i+2].text == "{" { // a block
		return token{}, token{}, 0
	}
	if end == i+2 {
		value = toks[i+1]
	}
	return word, value, end
}

// goesIn is the place with this word behind @place; nil: there is none.
func goesIn(t token) *Place {
	if t.kind != tWord {
		return nil
	}
	for _, p := range []*Place{Connections, Interception} {
		if p.Word == t.text {
			return p
		}
	}
	return nil
}

// Placed is the place that a text says it is for, with @place above its rules; nil: it
// says none, or none that there is. Compile refuses a text that is for another place.
func Placed(src string) *Place {
	end := 0
	for end < len(src) { // only as far as the first line that is not empty
		n := strings.IndexByte(src[end:], '\n') + 1
		if n == 0 {
			n = len(src) - end
		}
		l := strings.TrimSpace(strings.TrimPrefix(src[end:end+n], "\ufeff"))
		end += n
		if l != "" && l[0] != '#' && !strings.HasPrefix(l, "@rules") {
			break
		}
	}
	toks, _ := lex(src[:end])
	_, value, _ := placeLine(toks)
	return goesIn(value)
}
