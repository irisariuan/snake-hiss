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
	if ofApps(t) {
		return Connections
	}
	for _, p := range []*Place{Connections, Interception} {
		if p.Word == t.text {
			return p
		}
	}
	return nil
}

// appWord behind @place begins rules of a policy that are all for apps, so that a device
// that cannot tell apps apart leaves them out as a whole.
const appWord = "app"

func ofApps(t token) bool { return t.kind == tWord && t.text == appWord }

// forApps says that these lines are for apps.
func forApps(list []*stmt) {
	for _, st := range list {
		st.apps = true
		forApps(st.body)
		forApps(st.other)
	}
}

// onlyApps: a rule with this target never fits where every app(...) is no. What else it
// asks for is taken as not known.
func onlyApps(n *Node) bool { return withoutApps(n) == No }

func withoutApps(n *Node) Sure {
	switch n.Op {
	case OpFact:
		if n.Text == "app" {
			return No
		}
	case OpNot:
		return not(withoutApps(n.Kids[0]))
	case OpAnd:
		out := YesSure
		for _, k := range n.Kids {
			out = min(out, withoutApps(k))
		}
		return out
	case OpOr:
		out := No
		for _, k := range n.Kids {
			out = max(out, withoutApps(k))
		}
		return out
	}
	return Maybe
}

// BlockOf is the word of a place block in a text, as "app", and where it stands.
type BlockOf struct {
	Word     string
	Pos, End int
}

// Blocks are the place blocks of a text, from top to bottom. A text in which all goes to
// one place, or a part that stands outside of all blocks, has none for that.
func Blocks(src string) (out []BlockOf) {
	list, _, _, _, _ := parse(src, nil)
	for _, st := range list {
		if st.what == "place" {
			word := st.place.Word
			if st.apps {
				word = appWord
			}
			out = append(out, BlockOf{word, st.pos, st.end})
		}
	}
	return out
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
