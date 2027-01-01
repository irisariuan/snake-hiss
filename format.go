package hiss

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// Format gives a text the usual form: two spaces inside { }, one between
// words, the arrows and the comments of lines that stand together in one
// column. It never changes what a rule says; a text it cannot be sure of comes
// back as it was.
func Format(src string) string {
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
	if len(errs) > 0 || len(again) != len(toks) {
		return src
	}
	for i, t := range again {
		if u := toks[i]; t.kind != u.kind || t.kind != tNewline && t.text != u.text || t.fold != u.fold {
			return src
		}
	}
	return out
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
