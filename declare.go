package hiss

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Declared is a function or a trigger that an extension adds to the language.
// It says so at the top of its code:
//
//	// @function over_limit(minutes: number = 60): boolean
//	// @trigger lesson_done(subject: text)
//
// The types are those of a parameter of a fn, text[] and text? too.
// Nothing of it can name where traffic goes: a function answers with a value
// to compare, and a trigger only starts a rule.
type Declared struct {
	Name    string
	Trigger bool
	Params  []DeclaredParam
	// Result is what a function answers with: Bool, Number or Text.
	Result Kind
}

// DeclaredParam is a parameter of a Declared. That of a trigger is what a rule
// can ask for in the parentheses, one text.
type DeclaredParam struct {
	Name string
	Type Type
	Kind Kind // of one value
	// Left: a rule can leave it out. Default is what goes there then; nil: none.
	Left    bool
	Default *Value
}

const (
	// declaredMost is how many parameters a function can have, declaredLong how
	// many letters a declaration has. declaredNum is the highest number that a
	// script is given exactly, in the smallest unit there.
	declaredMost = 8
	declaredLong = 1000
	declaredNum  = 1 << 53 / 1000
)

// declaredKinds are the types of what a script can be given. A condition is
// worked out before, so that is a boolean there, and an address is a text.
var declaredKinds = map[string]Kind{"text": Text, "site": Site, "number": Number, "boolean": Bool, "time": Time, "duration": Long, "speed": Speed}

const (
	declaredNames  = "text, site, number, boolean, time, duration, speed"
	functionSample = "@function over_limit(minutes: number): boolean"
	triggerSample  = "@trigger lesson_done(subject: text)"
)

// Declare reads what stands behind @function, or behind @trigger. The names are
// those that a fn can have. That a name has another meaning already is for the
// rules to say that use it: a word that Hiss gets later must not break an
// extension.
func Declare(text string, trigger bool) (*Declared, error) {
	sample := functionSample
	if trigger {
		sample = triggerSample
	}
	if utf8.RuneCountInString(text) > declaredLong {
		return nil, &Error{0, len(text), fmt.Sprintf("this is too long: at most %d letters", declaredLong)}
	}
	// A line of JavaScript ends at more signs than one here does, and some turn
	// the direction of a text: a person would read something else.
	if i := strings.IndexFunc(text, unseen); i >= 0 {
		_, n := utf8.DecodeRuneInString(text[i:])
		return nil, &Error{i, i + n, "there is a sign in this line that cannot be seen"}
	}
	toks, errs := lex(text)
	if len(errs) > 0 {
		return nil, errs[0]
	}
	p := &parser{toks: toks, src: text}
	t := p.next()
	if t.kind != tWord || !nameRe.MatchString(t.text) || reserved[t.text] {
		return nil, errAt(t, "a name has small letters, digits and _, as in %s", sample)
	}
	d := &Declared{Name: t.text, Trigger: trigger}
	if p.eat("(") {
		for !p.eat(")") {
			at := p.cur()
			q, err := p.declared()
			switch {
			case trigger && (len(d.Params) > 0 || q.Name != "" && (err != nil || q.Type != Type{Name: "text"} || q.Left)):
				return nil, errAt(at, "a trigger has one text at most, as in %s", sample)
			case err != nil:
				return nil, err
			case len(d.Params) == declaredMost:
				return nil, errAt(at, "a function of an extension has %d parameters at most", declaredMost)
			case slices.ContainsFunc(d.Params, func(o DeclaredParam) bool { return o.Name == q.Name }):
				return nil, errAt(at, "%s is there twice", q.Name)
			case !q.Left && len(d.Params) > 0 && d.Params[len(d.Params)-1].Left:
				return nil, errAt(at, "%s cannot be left out: put it before those that can", q.Name)
			}
			if d.Params = append(d.Params, q); !p.eat(",") && !p.is(")") {
				return nil, errAt(p.cur(), "expected , or )")
			}
		}
	} else if !trigger {
		return nil, errAt(p.cur(), "a function has parentheses, as in %s", sample)
	}
	if !trigger {
		at, typ := p.next(), ""
		if at.kind == tWord && at.text[0] == ':' {
			if typ = at.text[1:]; typ == "" && p.cur().kind == tWord {
				at = p.next()
				typ = at.text
			}
		}
		switch d.Result = declaredKinds[typ]; d.Result {
		case Bool, Number, Text:
		default:
			return nil, errAt(at, "say what it answers with, boolean, number or text, as in %s", sample)
		}
	}
	// A # begins a comment, which belongs behind the // of the line.
	if c := p.cur(); c.kind != tNewline || strings.Contains(text[p.toks[p.i-1].end:], "#") {
		return nil, errAt(c, "nothing can stand behind this, as in %s", sample)
	}
	return d, nil
}

// unseen says of a sign that a person does not see it in a line of code.
func unseen(r rune) bool {
	return r != '\t' && !unicode.IsPrint(r) || strings.ContainsRune("\u034F\u115F\u1160\u17B4\u17B5\u2800\u3164\uFFA0\U0001D159", r) ||
		unicode.Is(unicode.Variation_Selector, r) && r != '\uFE0F' // which makes an emoji of a sign
}

func (p *parser) declared() (q DeclaredParam, err error) {
	t := p.next()
	name, typ, ok := strings.Cut(t.text, ":")
	if t.kind != tWord || !nameRe.MatchString(name) || reserved[name] {
		return q, errAt(t, "the name of a parameter goes here")
	}
	if name == "on_fail" {
		return q, errAt(t, "on_fail means something already: choose another name")
	}
	if ok && typ == "" && p.cur().kind == tWord {
		typ = p.next().text
	}
	if q.Name, q.Kind = name, declaredKinds[strings.TrimSuffix(typ, "?")]; q.Kind == "" {
		return q, errAt(t, "say what %s is, as in %s: text (%s)", name, name, declaredNames)
	}
	for p.is("[") || p.is("]") || p.is("<>") || p.is("<") || p.is(">") || p.cur().kind == tWord && strings.Trim(p.cur().text, "?") == "" {
		typ += p.next().text
	}
	if q.Type, err = ParseType(typ); err != nil || q.Type.Order {
		return q, errAt(t, "say what %s is, as in %s: text (%s)", name, name, declaredNames)
	}
	if c := &p.toks[p.i]; c.kind == tWord && len(c.text) > 1 && c.text[0] == '=' { // =60
		c.text, c.pos = c.text[1:], c.pos+1
	} else if !p.eat("=") {
		if q.Type.Left {
			return q, errAt(t, "say what %s is when it is left out, as in %s: %s = none", name, name, q.Type)
		}
		return q, nil
	}
	q.Left = true
	if c := p.cur(); q.Kind == Site && (c.kind != tWord || c.text != "none") {
		return q, errAt(c, "%s: only none can stand here for a site", name)
	}
	n, err := p.value()
	if err != nil {
		return q, err
	}
	if isNone(n, q.Kind) {
		if !q.Type.Left && !q.Type.None {
			return q, errAt(n.tok, "%s: none goes here only if the type says so with a ?, as in %s?", name, q.Type)
		}
		return q, nil
	}
	v, err := (&checker{}).value(n, nil)
	if err != nil {
		return q, err
	}
	if v.Kind != q.Kind || v.List != nil || v.Range || v.re != nil {
		return q, errAt(n.tok, "%s: a %s goes here", name, q.Type.Name)
	}
	if v.Kind == Long && v.Num < 0 {
		return q, errAt(n.tok, "%s: a duration goes here, not forever", name)
	}
	if v.Num > declaredNum {
		return q, errAt(n.tok, "%s: this number is too high", name)
	}
	q.Default = &v
	return q, nil
}
