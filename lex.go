package hiss

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

type kind int

const (
	tEOF     kind = iota
	tNewline      // the end of a line that ends a rule
	tWord         // a site, an address, a number, a name
	tString       // "..." with \ and $name, or '...' as it stands
	tRegex        // /.../ or /.../i
	tPunct        // -> ( ) { } , | ! = and the comparisons
	tHead         // @rules 2.1
	tBad          // the rest of a line that is no text or regex, though it began as one
)

type token struct {
	kind  kind
	text  string // of a string: what it says; of a regex: between the slashes
	pos   int
	end   int
	glued bool // nothing stands between it and the token before
	fold  bool // /.../i
	fills bool // a text with $name in it; a $ that is only that is $$ then
}

// Error is what is wrong, and where: bytes Pos to End of the text.
type Error struct {
	Pos, End int
	Text     string
}

func (e *Error) Error() string { return e.Text }

func errAt(t token, f string, a ...any) error {
	for i, x := range a {
		if s, ok := x.(string); ok {
			a[i] = shown(s)
		}
	}
	return &Error{t.pos, max(t.end, t.pos), fmt.Sprintf(f, a...)}
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' }

var puncts = []string{"->", "=>", "<>", "==", "!=", "<=", ">=", "<", ">", "(", ")", "{", "}", ",", "|", "!", "=", "[", "]"}

// lex cuts the text into tokens. Line ends inside ( ) and [ ], and those
// around something that cannot end or begin a rule, are left out.
// What cannot be cut is one token to the end of its line, and told of.
func lex(s string) (out []token, errs []error) {
	if !utf8.ValidString(s) {
		return []token{{kind: tEOF}}, []error{&Error{0, 0, "this is no text: it has bytes that are no characters"}}
	}
	out = make([]token, 0, len(s)/8+8)
	from := 0
	if t := headRe.FindString(s); t != "" {
		from = len(t)
		at := strings.IndexByte(t, '@')
		out = append(out, token{kind: tHead, text: strings.TrimSpace(t[at:]), pos: at, end: len(strings.TrimRight(t, " \t\r\n"))}, token{kind: tNewline, pos: from - 1, end: from})
	}
	// Inside ( ) and [ ] a line end counts for nothing, so it is only held: one
	// that is never closed would else take all lines below with it.
	depth, held := 0, []token(nil)
	release := func() {
		if depth = 0; len(held) == 0 {
			return
		}
		i, _ := slices.BinarySearchFunc(out, held[0].pos, func(t token, at int) int { return t.pos - at })
		tail := slices.Clone(out[i:])
		out = out[:i]
		for _, t := range tail {
			for len(held) > 0 && held[0].pos < t.pos {
				out, held = append(out, held[0]), held[1:]
			}
			out = append(out, t)
		}
		out, held = append(out, held...), nil
	}
	// broken is the token of what cannot be read: up to the end of the line.
	broken := func(i int) token {
		if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
			return token{kind: tBad, pos: i, end: i + n}
		}
		return token{kind: tBad, pos: i, end: len(s)}
	}
	for i := from; i < len(s); {
		c := s[i]
		glued := i > 0 && len(out) > 0 && out[len(out)-1].end == i
		switch {
		case isSpace(c):
			i++
			continue
		case c == '\n':
			if t := (token{kind: tNewline, pos: i, end: i + 1}); depth == 0 {
				out = append(out, t)
			} else {
				held = append(held, t)
			}
			i++
			continue
		case c == '#' && (i == 0 || isSpace(s[i-1]) || s[i-1] == '\n' || !glued || out[len(out)-1].kind == tPunct):
			for i < len(s) && s[i] != '\n' {
				i++
			}
			continue
		case c == '"' || c == '\'':
			t, n, err := lexString(s, i)
			if err != nil {
				errs = append(errs, err)
				t = broken(i)
				n = t.end
			}
			t.glued = glued
			out = append(out, t)
			i = n
			continue
		case c == '/' && !(glued && out[len(out)-1].text == ")"):
			t, n, err := lexRegex(s, i)
			if err != nil {
				errs = append(errs, err)
				t = broken(i)
				n = t.end
			}
			out = append(out, t)
			i = n
			continue
		}
		if p := punctAt(s, i); p != "" {
			if p == "!=" && depth == 0 && i+2 < len(s) && !isSpace(s[i+2]) && begun(out) {
				p = "!" // !=nas leaves =nas out: no comparison begins a line
			}
			switch p {
			case "(", "[":
				depth++
			case ")", "]":
				if depth = max(0, depth-1); depth == 0 {
					held = nil
				}
			case "->", "=>", "{", "}": // never inside ( )
				release()
			case "!":
				if len(held) > 0 && strings.TrimSpace(s[held[len(held)-1].pos:i]) == "" {
					release()
				}
			}
			out = append(out, token{kind: tPunct, text: p, pos: i, end: i + len(p), glued: glued})
			i += len(p)
			continue
		}
		n := wordEnd(s, i)
		if len(held) > 0 && (begins[s[i:n]] || s[i:n] == useWord && bringsIn(s[n:])) && strings.TrimSpace(s[held[len(held)-1].pos:i]) == "" {
			release()
		}
		out = append(out, token{kind: tWord, text: s[i:n], pos: i, end: n, glued: glued})
		i = n
	}
	release()
	out = append(out, token{kind: tNewline, pos: len(s), end: len(s)}, token{kind: tEOF, pos: len(s), end: len(s)})
	return joinLines(out), errs
}

// begun reports whether a line begins behind these tokens.
func begun(out []token) bool {
	if len(out) == 0 {
		return true
	}
	t := out[len(out)-1]
	return t.kind == tNewline || t.kind == tPunct && (t.text == "{" || t.text == "}")
}

// begins are the words that only begin a line.
var begins = map[string]bool{"if": true, "const": true, "var": true, "fn": true, "on": true, placeWord: true}

// Headed says whether a text begins with the line that says the version of the
// language: @rules 2.1. One without it is in version 1. It is true of a version that
// is not known here too, so that Compile refuses it. Empty lines before it and the
// mark that some editors put at the start of a file count for nothing.
func Headed(text string) bool {
	return strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(text, "\ufeff")), "@rules")
}

// headRe is the line that says the version of the language, in a file.
var headRe = regexp.MustCompile(`^\x{FEFF}?\s*@rules[ \t]+[0-9]+(?:\.[0-9]+)?[ \t\r]*(?:\n|$)`)

// dollarRe is $name or ${name} where a text begins.
var dollarRe = regexp.MustCompile(`^\$(?:\{[a-z][a-z0-9_]*\}|[a-z][a-z0-9_]*)`)

// punctAt is the sign at i. "=" in front of a name is part of the name
// (=example.com), and ${ } in a word too.
func punctAt(s string, i int) string {
	for _, p := range puncts {
		if !strings.HasPrefix(s[i:], p) {
			continue
		}
		if p == "=" && i+1 < len(s) && !isSpace(s[i+1]) && s[i+1] != '\n' && (i == 0 || isSpace(s[i-1]) || strings.IndexByte("\n(|!", s[i-1]) >= 0) {
			return ""
		}
		return p
	}
	return ""
}

func wordEnd(s string, i int) int {
	start := i
	for i++; i < len(s); i++ {
		switch c := s[i]; {
		case isSpace(c) || strings.IndexByte("\n(),|\"'<>![]", c) >= 0:
			return i
		case c == '=' && i > start:
			return i
		case c == '-' && i+1 < len(s) && s[i+1] == '>':
			return i
		case c == '$' && i+1 < len(s) && s[i+1] == '{':
			for i < len(s) && s[i] != '}' && s[i] != '\n' {
				i++
			}
			if i == len(s) {
				return i
			}
		case c == '{' || c == '}':
			if s[start] == '$' && i == start+1 { // ${name}...
				for i < len(s) && s[i] != '}' && s[i] != '\n' {
					i++
				}
				if i == len(s) {
					return i
				}
				continue
			}
			return i
		}
	}
	return i
}

func lexString(s string, i int) (token, int, error) {
	q, from := s[i], i
	if q == '\'' { // as it stands: no \, no $name
		n := strings.IndexAny(s[i+1:], "'\n")
		if n < 0 {
			n = len(s) - i - 1
		}
		if i+1+n == len(s) || s[i+1+n] == '\n' {
			return token{}, 0, &Error{from, i + 1 + n, `the last quotation mark is missing; a text with ' in it goes in "..."`}
		}
		i += 1 + n
		return token{kind: tString, text: s[from+1 : i], pos: from, end: i + 1}, i + 1, nil
	}
	var b strings.Builder
	fills := false
	dollars := 0
	for i++; i < len(s) && s[i] != '\n'; i++ {
		switch s[i] {
		case q:
			t := token{kind: tString, text: b.String(), pos: from, end: i + 1, fills: fills}
			if !fills && dollars > 0 {
				t.text = strings.ReplaceAll(t.text, "$$", "$")
			}
			return t, i + 1, nil
		case '$':
			switch {
			case dollarRe.MatchString(s[i:]):
				fills = true
				b.WriteByte('$')
			case i+1 < len(s) && (s[i+1] == '{' || s[i+1] >= 'A' && s[i+1] <= 'Z' || s[i+1] >= 'a' && s[i+1] <= 'z'):
				return token{}, 0, &Error{i, i + 2, `$ puts in what a name stands for, as in "Hello $name": write \$ for the sign, or the text in '...'`}
			default:
				dollars++
				b.WriteString("$$")
			}
		case '\\':
			i++
			if i == len(s) {
				break
			}
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '$':
				dollars++
				b.WriteString("$$")
			case '\\', '"', '\'':
				b.WriteByte(s[i])
			default:
				r, n := utf8.DecodeRuneInString(s[i:])
				return token{}, 0, &Error{i - 1, i + n, fmt.Sprintf(`\%c means nothing in a text: write \\ for a backslash, or the text in '...'`, r)}
			}
		default:
			b.WriteByte(s[i])
		}
	}
	return token{}, 0, &Error{from, min(i, len(s)), "the last quotation mark is missing"}
}

func lexRegex(s string, i int) (token, int, error) {
	from, class := i, false
	for i++; i < len(s) && s[i] != '\n'; i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '[':
			class = true
		case c == ']':
			class = false
		case c == '/' && !class:
			t := token{kind: tRegex, text: s[from+1 : i], pos: from, end: i + 1}
			if i+1 < len(s) && s[i+1] == 'i' {
				t.fold = true
				t.end++
			}
			if t.end < len(s) && !isSpace(s[t.end]) && strings.IndexByte("\n(),|", s[t.end]) < 0 {
				return token{}, 0, &Error{from, t.end, `a path needs its site in front, as in example.com/news or **/news; for a / in a regular expression write \/`}
			}
			return t, t.end, nil
		}
	}
	return token{}, 0, &Error{from, min(i, len(s)), "a path needs its site in front, as in example.com/news or **/news; a regular expression ends with /"}
}

// joinLines leaves out the line ends that do not end a rule: after -> , and an
// operator, and before a line that begins with one; also around then between two actions.
func joinLines(in []token) []token {
	goesOn := func(t token) bool {
		return t.kind == tPunct && (t.text == "->" || t.text == "=>" || t.text == "," || t.text == "|") || t.kind == tWord && (t.text == "and" || t.text == "or")
	}
	out := in[:0] // never ahead of what is read
	do := false   // behind a ->
	for i := 0; i < len(in); i++ {
		t := in[i]
		do = do || t.kind == tPunct && (t.text == "->" || t.text == "=>")
		if t.kind == tNewline {
			for i+1 < len(in) && in[i+1].kind == tNewline {
				i++
			}
			if len(out) == 0 || goesOn(out[len(out)-1]) || out[len(out)-1].kind == tWord && out[len(out)-1].text == "not" {
				continue
			}
			if i+1 < len(in) && goesOn(in[i+1]) && in[i+1].text != "," {
				continue
			}
			if i+2 < len(in) && do && in[i+1].kind == tWord && in[i+1].text == thenWord && in[i+2].text != "(" {
				continue
			}
			if n := len(out); do && n > 1 && out[n-1].kind == tWord && out[n-1].text == thenWord && !(out[n-2].kind == tPunct && (out[n-2].text == "->" || out[n-2].text == "=>" || out[n-2].text == ",")) {
				continue
			}
			do = false
		}
		out = append(out, t)
	}
	return out
}

func isAddress(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}
