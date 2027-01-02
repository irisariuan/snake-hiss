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
	for range maxNested { // what stands where is only certain once it is formatted
		apart := splitGroups(out)
		if apart == out {
			break
		}
		next := format(apart)
		if next == out || !sameWords(out, next) {
			break
		}
		out = next
	}
	return out
}

// maxLine is how long a line can be before its groups are split: one site or text of
// (a.example|b.example) on each line.
const maxLine = 80

// maxSplit is how many groups a line can have so that they are split: for each one the
// line is read again.
const maxSplit = 500

// splitGroups puts line ends into a formatted text, in the lines that are too long: in
// each the outermost group, of several the longest, and then the next one if what is left
// is still too long.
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
		from, to, deep int   // its first and last token
		ends           []int // the | and , in it, behind which a line can end
		bar, done      bool
	}
	var out []byte
	var open []int // the ( around, by token
	head := -1     // the ( of a function that is made: its | stand between types
	made := false  // behind fn, before that
	done := 0
	for i := 0; i < len(toks); {
		j := i // a line is toks[i:j]
		in := map[int]*group{}
		for ; j < len(toks); j++ {
			t := toks[j]
			if j > i && (toks[j-1].kind == tNewline || strings.Contains(src[toks[j-1].end:t.pos], "\n")) {
				break
			}
			if t.kind != tPunct {
				made = made || t.kind == tWord && t.text == "fn" && len(open) == 0
				continue
			}
			k := len(open) - 1
			switch t.text {
			case "(", "[":
				if made {
					head, made = j, false
				}
				open = append(open, j)
			case ")", "]":
				if k >= 0 {
					if g := in[open[k]]; g != nil {
						g.to = j
					}
					open = open[:k]
				}
			case "|", ",":
				if k >= 0 && open[k] != head {
					g := in[open[k]]
					if g == nil {
						g = &group{from: open[k], to: -1, deep: k}
						in[open[k]] = g
					}
					g.ends, g.bar = append(g.ends, j), g.bar || t.text == "|"
				}
			}
		}
		cut := map[int]bool{} // a line ends in front of this token
		// fit looks at toks[from:to], that stand in one line.
		var fit func(from, to, indent int)
		fit = func(from, to, indent int) {
			w := indent
			for k := from; k < to; k++ {
				if toks[k].kind == tNewline || toks[k].kind == tEOF {
					continue
				}
				if k > from && toks[k-1].end < toks[k].pos {
					w++
				}
				w += utf8.RuneCountInString(src[toks[k].pos:toks[k].end])
			}
			if w <= maxLine {
				return
			}
			size := func(g *group) int {
				last := g.to
				if last < 0 || last >= to {
					last = to - 1
				}
				return toks[last].end - toks[max(g.from, from)].pos
			}
			var best *group
			for _, g := range in {
				if g.done || !g.bar || g.ends[len(g.ends)-1] < from || g.ends[0] >= to {
					continue
				}
				if best == nil || g.deep < best.deep || g.deep == best.deep && (size(g) > size(best) || size(g) == size(best) && g.from < best.from) {
					best = g
				}
			}
			if best == nil {
				return
			}
			best.done = true
			at := []int{from}
			if best.from >= from {
				at = append(at, best.from+1)
			}
			for _, b := range best.ends {
				if b >= from && b < to-1 {
					at = append(at, b+1)
				}
			}
			if best.to > from && best.to < to {
				at = append(at, best.to)
			}
			at = append(at, to)
			for k := 1; k < len(at); k++ {
				more := 0
				if k > 1 {
					cut[at[k-1]] = true
					if k < len(at)-1 {
						more = 2
					}
				}
				fit(at[k-1], at[k], indent+more)
			}
		}
		if len(in) <= maxSplit {
			fit(i, j, toks[i].pos-1-strings.LastIndexByte(src[:toks[i].pos], '\n'))
		}
		for k := i + 1; k < j; k++ {
			if cut[k] {
				out = append(append(out, src[done:toks[k-1].end]...), '\n')
				done = toks[k-1].end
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
	f := &formatter{src: src, now: !before22(src)}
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
	now   bool // from 2.2 on
	types bool // behind fn, before its (: there < > are around types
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
	} else if between(a, b) && !(f.types && (a.text == "<" || b.text == "<" || b.text == ">" || a.text == ">")) {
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
	if b.kind == tPunct && (b.text == "->" || b.text == "=>" || b.text == "|") || b.kind == tWord && (b.text == "and" || b.text == "or" || b.text == thenWord) {
		return true
	}
	return f.last
}

func (f *formatter) end() {
	if f.open {
		if f.cur.text, f.cur.b = string(f.cur.b), nil; f.cur.text != "" {
			f.last = slices.ContainsFunc([]string{"->", "=>", ",", "|", " and", " or", " not"}, func(end string) bool {
				return strings.HasSuffix(f.cur.text, end) || f.now && f.cur.text == strings.TrimSpace(end)
			})
			if s, ok := strings.CutSuffix(f.cur.text, " "+thenWord); ok && (f.cur.on || f.cur.arrow >= 0) && !strings.HasSuffix(s, "->") && !strings.HasSuffix(s, "=>") && !strings.HasSuffix(s, ",") {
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
	f.types = (f.types || t.kind == tWord && t.text == "fn") && !(t.kind == tPunct && t.text == "(")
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
	case b.glued && !sign(a, " , -> => == != <= >= < > = { } ") && !sign(b, " -> => == != <= >= < > = { } "):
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
