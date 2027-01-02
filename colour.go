package hiss

import "strings"

// Span is a part of a text and what it is, for its colour. Start and End are
// bytes.
type Span struct {
	Start int    `json:"start"`
	End   int    `json:"end"`
	Kind  string `json:"kind"`
}

// Kinds of a Span. An editor gives each a colour; one it does not know it
// leaves plain.
const (
	SpanComment  = "comment"
	SpanKeyword  = "keyword"  // const, if, and, on, ...
	SpanSign     = "sign"     // -> ( ) , == !
	SpanSite     = "site"     // example.com, **, ~ads
	SpanAddress  = "address"  // 203.0.113.0/24, AS13335
	SpanRegex    = "regex"    // /^cdn/
	SpanValue    = "value"    // 443, 10m, POST, true
	SpanText     = "text"     // "..."
	SpanEscape   = "escape"   // \n
	SpanName     = "name"     // $guests, and where it is made
	SpanFunction = "function" // ads_of( )
	SpanType     = "type"     // site, text
	SpanTrigger  = "trigger"  // connect
	SpanFact     = "fact"     // port
	SpanAction   = "action"   // drop
	SpanArgument = "argument" // for:
	SpanMistake  = "mistake"  // what cannot be read at all
)

// Spans are the parts of a text, in order and without overlap. A text with
// mistakes has them too.
func Spans(src string, place *Place) []Span {
	toks, _ := lex(src)
	out := make([]Span, 0, len(toks))
	at := 0
	add := func(from, to int, kind string) {
		if to > from {
			out = append(out, Span{from, to, kind})
		}
	}
	w := words{place: place}
	for i, t := range toks {
		gap(src, at, t.pos, func(from, to int) { add(from, to, SpanComment) })
		at = max(at, t.end)
		switch t.kind {
		case tString:
			inText(src, t, add)
		case tRegex:
			add(t.pos, t.end, SpanRegex)
		case tHead:
			add(t.pos, t.end, SpanKeyword)
		case tBad:
			add(t.pos, t.end, SpanMistake)
		case tPunct:
			kind := SpanSign
			if w.header() && strings.Contains("[]<>", t.text) || w.typing() && strings.Contains("<>|", t.text) { // text[]
				kind = SpanType
			}
			add(t.pos, t.end, kind)
		case tWord:
			if w.defines(t) {
				add(t.pos, t.end, SpanSign)
				break
			}
			from := t.pos
			if n := w.argument(toks, i); n > 0 {
				add(from, from+n, SpanArgument)
				from += n
			}
			if from < t.end {
				add(from, t.end, w.kind(toks, i, src[from:t.end]))
			}
		}
		w.pass(t)
	}
	return out
}

// gap finds the comments between two tokens.
func gap(src string, from, to int, f func(from, to int)) {
	for from < to {
		i := strings.IndexByte(src[from:to], '#')
		if i < 0 {
			return
		}
		from += i
		end := to
		if n := strings.IndexByte(src[from:to], '\n'); n >= 0 {
			end = from + n
		}
		f(from, end)
		from = end
	}
}

// inText cuts a "..." at its escapes and at $name.
func inText(src string, t token, add func(int, int, string)) {
	if src[t.pos] == '\'' {
		add(t.pos, t.end, SpanText)
		return
	}
	from := t.pos
	for i := t.pos + 1; i < t.end-1; {
		n, kind := 0, SpanEscape
		switch src[i] {
		case '\\':
			n = 2
		case '$':
			if n = len(dollarRe.FindString(src[i:t.end])); n > 0 {
				kind = SpanName
			}
		}
		if n == 0 {
			i++
			continue
		}
		add(from, i, SpanText)
		add(i, i+n, kind)
		i += n
		from = i
	}
	add(from, t.end, SpanText)
}

// words tells what a word is by where it stands. It does not need the text to
// be right.
type words struct {
	place *Place
	first token // of the rule
	prev  token
	depth int
	do    bool // behind ->
	begun bool
	equal bool    // behind the = of a definition
	old   bool    // the text is in version 2
	pre22 bool    // or in 2.1
	use   bool    // it is a line that brings names of an extension in
	calls []token // the name in front of each ( that is open
	right int     // behind a comparison and what | adds there: the depth of its sign, and 1
	// In a place block: where the lines outside of it go, and how many { are open.
	main   *Place
	braces int
	// block is its number, 0: outside of all. blocks is how many there were.
	block, blocks int
}

// next begins a new line.
func (w *words) next() {
	*w = words{old: w.old, pre22: w.pre22, place: w.place, main: w.main, braces: w.braces, block: w.block, blocks: w.blocks}
}

// fact is the one with this name that the text can ask for; nil: none.
func (w *words) fact(name string) *Fact {
	f := find(w.place.Facts, name, func(f Fact) string { return f.Name })
	if f != nil && f.New && w.old {
		return nil
	}
	return f
}

func (w *words) pass(t token) {
	if t.kind == tNewline || t.kind == tHead {
		if t.kind == tHead {
			v := versionRe.FindString(t.text)
			w.pre22 = v == "2" || v == "2.1"
			if w.old = v == "2"; !w.old {
				w.place = Connections // the text says itself what goes where
			}
		}
		if to := goesIn(w.prev); w.first.text == placeWord && to != nil {
			w.place = to
		}
		w.next()
		return
	}
	if !w.begun && t.kind == tWord && (t.text == "global" || t.text == "local") {
		w.prev = t // what it stands in front of is what the line is
		return
	}
	if !w.begun {
		w.begun, w.first = true, t
	}
	w.use = w.use || w.brings(t)
	if w.defines(t) {
		w.equal = true
		t.kind = tPunct
	}
	w.right = w.rightOf(t)
	if t.kind == tPunct {
		switch t.text {
		case "(", "[":
			w.depth++
			call := token{}
			if t.text == "(" && w.prev.kind == tWord && !compares(w.prev) && (t.glued || !opensGroup(w.prev.text)) {
				call = w.prev
			}
			w.calls = append(w.calls, call)
		case ")", "]":
			if w.depth--; w.depth < 0 {
				w.depth = 0
			}
			w.calls = w.calls[:min(len(w.calls), w.depth)]
		case "->":
			w.do = true
		case "=>":
			w.do, w.equal = true, w.equal || w.depth == 0
		case "=":
			w.equal = w.equal || w.depth == 0
		case "{":
			if to := goesIn(w.prev); w.first.text == placeWord && to != nil && w.braces == 0 {
				w.main, w.place = w.place, to
				w.braces, w.blocks = 1, w.blocks+1
				w.block = w.blocks
			} else if w.braces > 0 {
				w.braces++
			}
			w.next()
			return
		case "}":
			if w.braces > 0 {
				if w.braces--; w.braces == 0 {
					w.place, w.block = w.main, 0
				}
			}
			w.next()
			return
		}
	}
	w.prev = t
}

// rightOf is right behind t.
func (w *words) rightOf(t token) int {
	switch {
	case compares(t):
		return w.depth + 1
	case t.kind == tPunct && (t.text == "(" || t.text == "|"), t.kind == tWord && !reserved[t.text], t.kind == tString, t.kind == tRegex:
		return w.right
	case t.kind == tPunct && t.text == ")" && w.depth >= w.right:
		return w.right
	}
	return 0
}

func compares(t token) bool {
	return t.kind == tPunct && strings.Contains(" == != < <= > >= ", " "+t.text+" ") || t.kind == tWord && (t.text == "in" || t.text == "contains" || t.text == "matches")
}

// brings: t is in a use line, behind its first word.
func (w *words) brings(t token) bool {
	return w.use || w.first.text == useWord && w.prev == w.first && w.prev.kind == tWord && t.kind == tWord && !reserved[t.text]
}

// header: between the parentheses of fn name( ).
func (w *words) header() bool { return w.first.text == "fn" && !w.equal && w.depth > 0 }

// typing: in the head of a function, outside of its parentheses: fn name<T>(...): text.
func (w *words) typing() bool {
	return w.first.text == "fn" && !w.equal && w.depth == 0 && w.prev.text != "fn"
}

// defines: the = of a definition with a ( glued to it, const a =(b.example|c.example).
func (w *words) defines(t token) bool {
	return t.text == "=" && !w.equal && w.depth == 0 && (w.first.text == "const" || w.first.text == "var" || w.first.text == "fn")
}

// inName: in a ( ) that is a part of a name, as in example.(com|org).
func (w *words) inName() bool {
	return len(w.calls) > 0 && opensGroup(w.calls[len(w.calls)-1].text)
}

// argument is the length of NAME: at the start of a word in parentheses.
func (w *words) argument(toks []token, i int) int {
	t := toks[i]
	if w.depth == 0 || w.prev.kind != tPunct || w.prev.text != "(" && w.prev.text != "," {
		return 0
	}
	name, _, ok := strings.Cut(t.text, ":")
	if _, addr := isAddress(t.text); !ok || addr || !nameRe.MatchString(name) {
		return 0
	}
	return len(name) + 1
}

func (w *words) kind(toks []token, i int, text string) string {
	next := toks[min(i+1, len(toks)-1)]
	call := next.kind == tPunct && next.text == "(" && next.glued
	name := nameRe.MatchString(text)
	_, addr := isAddress(text)
	switch {
	case text == placeWord && !w.begun, text == sequence && !w.begun && next.kind == tPunct && next.text == "{", !w.begun && (text == "global" || text == "local") && next.kind == tWord:
		return SpanKeyword
	case text == thenWord && w.do && w.depth == 0 && !(w.prev.kind == tPunct && (w.prev.text == "->" || w.prev.text == "=>" || w.prev.text == ",")) && w.prev.text != thenWord:
		return SpanKeyword
	case text == useWord && !w.begun && next.kind == tWord && !reserved[next.text]:
		return SpanKeyword
	case text == listWord && i > 0 && isUseList(toks, i-1):
		return SpanKeyword
	case w.brings(toks[i]):
		if (text == "as" || text == "from" || text == "extension") && w.prev.kind == tWord && w.prev != w.first {
			return SpanKeyword
		}
		return SpanFunction
	case w.first.text == placeWord:
		return SpanValue
	case w.inName():
		return SpanSite
	case w.calculates(text):
		return SpanSign
	case call && !w.pre22 && !(w.do && w.depth == 0) && w.first.text != "fn" && functionOf(text) != nil:
		return SpanFunction
	case w.typing():
		return SpanType
	case w.header() && (samples[strings.TrimSuffix(text, "?")] != nil || genericRe.MatchString(strings.TrimSuffix(text, "?"))) && (w.prev.kind == tWord || w.prev.text == "|" || text != toks[i].text), w.header() && text == "?" && w.prev.text == "]":
		return SpanType
	case text == "none" && w.depth > 0:
		return SpanValue
	case text == "true" || text == "false":
		return SpanValue
	case reserved[text]:
		return SpanKeyword
	case w.prev.kind == tWord && w.prev.text == "on":
		return SpanTrigger
	case w.prev.kind == tWord && w.prev.text == "fn":
		return SpanFunction
	case w.prev.kind == tWord && (w.prev.text == "const" || w.prev.text == "var") && !w.equal:
		return SpanName
	case w.compared():
		if text[0] == '$' {
			return SpanName
		}
		return SpanValue
	case text[0] == '$' && nameRe.MatchString(strings.Trim(text[1:], "{}")):
		return SpanName
	case addr || asnRe.MatchString(text):
		return SpanAddress
	case w.do && w.depth == 0:
		if a := find(w.place.Actions, text, func(a Action) string { return a.Name }); a != nil && !(a.New22 && w.pre22) {
			return SpanAction
		}
		return SpanFunction
	case w.do && strings.HasPrefix(text, "$"):
		return SpanName
	case w.do && w.depth > 0 && (name || wordValue(text)):
		if call {
			return SpanFunction
		}
		if w.fact(text) != nil && !w.inAction() {
			return SpanFact
		}
		return SpanValue
	case wordValue(text):
		return SpanValue
	case name && w.fact(text) != nil:
		return SpanFact
	case name && call:
		return SpanFunction
	case name && (w.depth == 0 || w.first.text == "const" && !w.pre22) && !strings.ContainsAny(text, "."):
		return SpanValue
	}
	return SpanSite
}

// calculates: it is a sign between two values. * is one too where a value stands before it.
func (w *words) calculates(text string) bool {
	if w.pre22 || text != "+" && text != "-" && text != "*" {
		return false
	}
	p := w.prev
	return p.kind == tString || p.kind == tPunct && p.text == ")" || p.kind == tWord && !reserved[p.text] && !strings.HasSuffix(p.text, ":")
}

// compared: behind == and the like, or in the list there.
func (w *words) compared() bool {
	p := w.prev
	if len(w.calls) > 0 && w.calls[len(w.calls)-1].text == "" && w.calls[len(w.calls)-1].kind == 0 && p.kind == tPunct && (p.text == "[" || p.text == ",") {
		return w.first.kind == tWord || p.text == "["
	}
	if w.right > 0 && p.kind == tPunct && (p.text == "(" || p.text == "|") && (w.depth < w.right || w.calls[len(w.calls)-1].text == "") {
		return true // (80|443)
	}
	return compares(p)
}

func (w *words) inAction() bool {
	return len(w.calls) > 0 && find(w.place.Actions, w.calls[len(w.calls)-1].text, func(a Action) string { return a.Name }) != nil
}

// wordValue: a number, a length of time, a speed, a time of day or a range.
func wordValue(s string) bool {
	if a, b, ok := strings.Cut(s, ".."); ok && a != "" && b != "" {
		return wordValue(a) && wordValue(b)
	}
	if longRe.MatchString(s) || speedRe.MatchString(s) || timeRe.MatchString(s) {
		return true
	}
	return s != "" && strings.Trim(s, "0123456789") == ""
}

func find[T any](list []T, name string, of func(T) string) *T {
	for i := range list {
		if of(list[i]) == name {
			return &list[i]
		}
	}
	return nil
}
