package hiss

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// Format gives a text the usual form: two spaces inside { }, one between
// words, the arrows and the comments of lines that stand together in one
// column. Groups in a line that is too long stand below each other. It never changes
// what a rule says; a text it cannot be sure of comes back as it was.
func Format(src string) string {
	out := format(src)
	for range maxNested { // a group can stand in a group
		apart := splitGroups(out)
		if apart == out {
			break
		}
		next := format(apart)
		if next == apart || next == out || !sameWords(out, next) {
			break
		}
		out = next
	}
	return out
}

// maxLine is how long a line can be before its groups are split: one site or text of
// (a.example|b.example) on each line.
const maxLine = 80

// splitGroups puts line ends into a formatted text, in the lines that are too long: in
// each the outermost group, and of several the longest.
func splitGroups(src string) string {
	long := false
	for l := range strings.SplitSeq(src, "\n") {
		long = long || len(l) > maxLine && strings.Contains(l, "|")
	}
	if !long {
		return src
	}
	toks, errs := lex(src)
	if len(errs) > 0 {
		return src
	}
	type group struct {
		from, to, deep int // its first and last token
		bars           []int
	}
	var out []byte
	var open []int // the ( around, by token
	done := 0
	for i := 0; i < len(toks); {
		j, width := i, 0 // a line is toks[i:j]
		in := map[int]*group{}
		for ; j < len(toks); j++ {
			t := toks[j]
			if j > i && (toks[j-1].kind == tNewline || strings.Contains(src[toks[j-1].end:t.pos], "\n")) {
				break
			}
			if j == i {
				width = t.pos - 1 - strings.LastIndexByte(src[:t.pos], '\n')
			} else if toks[j-1].end < t.pos {
				width++
			}
			if t.kind == tNewline || t.kind == tEOF {
				continue
			}
			width += utf8.RuneCountInString(src[t.pos:t.end])
			if t.kind != tPunct {
				continue
			}
			switch t.text {
			case "(", "[":
				open = append(open, j)
			case ")", "]":
				if k := len(open) - 1; k >= 0 {
					if g := in[open[k]]; g != nil {
						g.to = j
					}
					open = open[:k]
				}
			case "|":
				if k := len(open) - 1; k >= 0 {
					g := in[open[k]]
					if g == nil {
						g = &group{from: open[k], to: -1, deep: k}
						in[open[k]] = g
					}
					g.bars = append(g.bars, j)
				}
			}
		}
		var best *group
		size := func(g *group) int {
			from, to := max(g.from, i), g.to
			if to < 0 {
				to = j - 1
			}
			return toks[to].end - toks[from].pos
		}
		for _, g := range in {
			if best == nil || g.deep < best.deep || g.deep == best.deep && (size(g) > size(best) || size(g) == size(best) && g.from < best.from) {
				best = g
			}
		}
		if width > maxLine && best != nil {
			cut := func(at int) {
				out = append(append(out, src[done:at]...), '\n')
				done = at
			}
			if best.from >= i {
				cut(toks[best.from].end)
			}
			for _, b := range best.bars {
				if b < j-1 {
					cut(toks[b].end)
				}
			}
			if best.to > i {
				cut(toks[best.to].pos)
			}
		}
		i = max(j, i+1)
	}
	return string(append(out, src[done:]...))
}

func format(src string) string {
	toks, errs := lex(src)
	if len(errs) > 0 {
		return src
	}
	f := &formatter{src: src}
	at := 0
	for i, t := range toks {
		var prev token
		if i > 0 {
			prev = toks[i-1]
		}
		if t.kind == tNewline {
			continue // the space around it says so too
		}
		f.space(at, t.pos, prev, t)
		at = max(at, t.end)
		f.token(t)
	}
	if f.deep > maxNested {
		return src // no rules, and mostly spaces
	}
	out := f.done()
	again, errs := lex(out)
	if len(errs) > 0 || !same(toks, again) {
		return src
	}
	return out
}

func same(a, b []token) bool {
	return slices.EqualFunc(a, b, func(t, u token) bool {
		return t.kind == u.kind && (t.kind == tNewline || t.text == u.text) && t.fold == u.fold
	})
}

// sameWords: two texts say the same, but for where their lines end inside of ( ).
func sameWords(a, b string) bool {
	x, errs := lex(a)
	y, more := lex(b)
	return len(errs)+len(more) == 0 && same(x, y)
}

type line struct {
	depth   int  // of { }
	on      bool // it goes on with the rule above
	text    string
	b       []byte // text, while it is made
	arrow   int    // where its -> stands in text; -1: nowhere
	comment string
}

type formatter struct {
	src   string
	lines []line
	cur   line
	open  bool // cur has something in it, or stands for an empty line
	depth int
	paren int
	deep  int  // the most that depth was
	last  bool // the text so far ends with what goes on in the next line
	plain bool // no arrow is lined up in cur
}

// space puts what stands between two tokens: nothing, a space or line ends,
// and comments.
func (f *formatter) space(from, to int, a, b token) {
	s := f.src[from:to]
	ends := 0
	for s != "" {
		i := strings.IndexAny(s, "#\n")
		if i < 0 {
			break
		}
		if s[i] == '\n' {
			ends++
			f.end()
			if ends == 2 && len(f.lines) > 0 && f.lines[len(f.lines)-1].filled() {
				f.lines = append(f.lines, line{arrow: -1})
			}
			s = s[i+1:]
			continue
		}
		c := s[i:]
		if n := strings.IndexByte(c, '\n'); n >= 0 {
			c = c[:n]
		}
		s = s[i+len(c):]
		if !f.open {
			f.begin(b)
		}
		f.cur.comment = strings.TrimRight(c, " \t\r")
		ends = 0
	}
	if b.kind == tEOF {
		f.end()
		return
	}
	if !f.open {
		f.begin(b)
	} else if between(a, b) {
		f.cur.b = append(f.cur.b, ' ')
	}
}

func (l line) filled() bool { return l.text != "" || l.comment != "" }

func (f *formatter) begin(b token) {
	f.cur = line{depth: f.depth, arrow: -1}
	if b.kind == tPunct && b.text == "}" {
		f.cur.depth = max(0, f.depth-1)
	}
	f.cur.on = f.paren > 0 && !(b.kind == tPunct && (b.text == ")" || b.text == "]")) || f.goesOn(b)
	f.open = true
	f.plain = b.kind == tWord && b.text == "fn"
}

// goesOn: the rule above is not at its end yet.
func (f *formatter) goesOn(b token) bool {
	if b.kind == tPunct && b.text == "->" || b.kind == tWord && (b.text == "and" || b.text == "or" || b.text == thenWord) {
		return true
	}
	return f.last
}

func (f *formatter) end() {
	if f.open {
		if f.cur.text, f.cur.b = string(f.cur.b), nil; f.cur.text != "" {
			f.last = slices.ContainsFunc([]string{"->", ",", " and", " or", " not"}, func(end string) bool { return strings.HasSuffix(f.cur.text, end) })
			if s, ok := strings.CutSuffix(f.cur.text, " "+thenWord); ok && (f.cur.on || f.cur.arrow >= 0) && !strings.HasSuffix(s, "->") && !strings.HasSuffix(s, ",") {
				f.last = true
			}
		}
		f.lines = append(f.lines, f.cur)
	}
	f.open = false
}

func (f *formatter) token(t token) {
	if t.kind == tEOF {
		return
	}
	if t.kind == tPunct {
		switch t.text {
		case "{":
			f.plain = true
			f.depth++
			f.deep = max(f.deep, f.depth)
		case "}":
			f.depth = max(0, f.depth-1)
		case "(", "[":
			f.paren++
		case ")", "]":
			f.paren = max(0, f.paren-1)
		case "->":
			if f.cur.arrow < 0 && len(f.cur.b) > 0 && !f.plain {
				f.cur.arrow = len(f.cur.b)
			}
		}
	}
	f.cur.b = append(f.cur.b, f.src[t.pos:t.end]...)
}

// between: a space goes between two tokens of a line.
func between(a, b token) bool {
	sign := func(t token, of string) bool {
		return t.kind == tPunct && strings.Contains(of, " "+t.text+" ")
	}
	switch {
	case sign(a, " ( [ ! | "), sign(b, " , ) ] | <> "):
		return false
	case a.text == "]" && b.kind == tWord && b.text == "?": // text[]?
		return false
	case b.kind == tString || a.kind == tString:
		return true
	case b.glued && !sign(a, " , -> == != <= >= < > = { } ") && !sign(b, " -> == != <= >= < > = { } "):
		return false
	}
	return true
}

const maxPad = 24

func (f *formatter) done() string {
	for len(f.lines) > 0 && !f.lines[len(f.lines)-1].filled() {
		f.lines = f.lines[:len(f.lines)-1]
	}
	l := f.lines
	column(l, func(x *line) int { return x.arrow }, func(x *line, by int) {
		x.text = x.text[:x.arrow] + strings.Repeat(" ", by) + x.text[x.arrow:]
	})
	column(l, func(x *line) int {
		if x.comment == "" || x.text == "" {
			return -1
		}
		return len(x.text)
	}, func(x *line, by int) { x.text += strings.Repeat(" ", by) })
	var b strings.Builder
	for _, x := range l {
		if x.filled() {
			b.WriteString(strings.Repeat("  ", x.depth))
			if x.on {
				b.WriteString("  ")
			}
			b.WriteString(x.text)
			if x.comment != "" {
				if x.text != "" {
					b.WriteString("  ")
				}
				b.WriteString(x.comment)
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// column brings a place in lines that stand together to the same column,
// unless that would leave a wide hole.
func column(l []line, at func(*line) int, pad func(*line, int)) {
	for i := 0; i < len(l); {
		j, least, most := i, 1<<30, 0
		for ; j < len(l) && at(&l[j]) >= 0 && l[j].depth == l[i].depth && l[j].on == l[i].on; j++ {
			w := utf8.RuneCountInString(l[j].text[:at(&l[j])])
			lo, hi := min(least, w), max(most, w)
			if hi-lo > maxPad {
				break // and those above stay in their own column
			}
			least, most = lo, hi
		}
		for k := i; k < j; k++ {
			pad(&l[k], most-utf8.RuneCountInString(l[k].text[:at(&l[k])]))
		}
		i = max(j, i+1)
	}
}
