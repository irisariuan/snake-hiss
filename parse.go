package hiss

import (
	"regexp"
	"slices"
	"strings"
)

// Op of a Node.
type Op string

const (
	OpAnd     Op = "and"
	OpOr      Op = "or"
	OpNot     Op = "not"
	OpSite    Op = "site"    // Text: a pattern for names, maybe with a path
	OpAddr    Op = "address" // Text: an address or a range
	OpNet     Op = "network" // Text: AS13335
	OpFact    Op = "fact"    // Text: its name, Args; alone: it is there, or true
	OpCompare Op = "compare" // Text: == != < <= > >= contains matches in; Kids: fact, value
	OpRef     Op = "ref"     // Text: $name
	OpText    Op = "text"
	OpRegex   Op = "regex"
	OpWord    Op = "word"  // a number, a time, or a word such as POST
	OpList    Op = "list"  // [a, b]
	OpElse    Op = "else"  // a.example else b.example, where redirect leads
	OpCall    Op = "call"  // what an extension is asked: Text, its name here; Args; Node.Call
	OpStart   Op = "start" // Text: a trigger of an extension; Args: the text it comes with
)

// Node is a part of a rule.
type Node struct {
	Op   Op
	Text string
	Fold bool // of a regex: capital letters make no difference
	// Fills: a text that still has $name in it, for what is only known when the
	// rule is used (see Set.Text). A $ that is only that is $$ then.
	Fills  bool
	Kids   []*Node
	Args   []Arg
	tok    token
	called bool // ( ) stands behind its name
	joined bool // of an or: it is written as one, not with |
	any    bool // of a list, or an or of sites: any of these, written with |
	late   bool // Fills, and all else is filled in
	from   Op   // what this value was, see Own

	m *matcher // made by the check
}

// Arg is NAME: VALUE, or only VALUE.
type Arg struct {
	Name  string
	Value *Node
	first bool // its name goes without saying
}

// Do is an action with its arguments.
type Do struct {
	Name string
	Args []Arg
	// After is the one in front of then: this one is done only if that succeeded. nil: it
	// is done in any case.
	After *Do
	tok   token
	end   int  // of its text
	then  bool // it stands behind then
}

// stmt is what one line (or block) says.
type stmt struct {
	what     string // rule, if, const, var, fn, place, use
	uses     []*used
	target   *Node
	parts    []part // of a rule: each starts it
	out      bool   // !TARGET
	do       []*Do
	name     string
	params   []param
	generics []generic // of a fn: fn NAME<T>
	result   string    // the type that it says it gives; "": it says none
	body     []*stmt   // of if
	other    []*stmt   // of else
	place    *Place    // of a place block
	list     *ListUse  // of use list
	apps     bool      // it is in an app block, or is one
	local    bool      // a name that counts only in its place block
	pos      int
	end      int
}

type param struct {
	name string
	typ  Type
	of   []string // what it can be, if that is not one type: typ is then a generic, or several with |
	def  *Node
	tok  token
}

type parser struct {
	toks    []token
	i       int
	src     string
	deep    int
	unsure  int             // where a block around ends is not certain: so many { may be lost in it
	old     bool            // the text is in version 2, without what 2.1 brought
	pre22   bool            // the text is in version 2 or 2.1, without what 2.2 brought
	whole   bool            // it says @rules 2.1 or later, so it has the rules of both places
	placed  bool            // a place line stands above
	inside  bool            // in the { } of a place block, an if or a sequence
	ordered bool            // in those of a sequence
	joins   map[*Node]joint // for Upgrade22: where each or stands
}

// newer refuses what the version of the text does not have yet.
func newer(old bool, t token) error {
	if !old {
		return nil
	}
	return errAt(t, "this came with version 2.1: write @rules 2.1 as the first line")
}

// newer22 does so for what 2.2 brought.
func newer22(pre22 bool, t token) error {
	if !pre22 {
		return nil
	}
	return errAt(t, "this came with version 2.2: write @rules 2.2 as the first line")
}

// before22: the text is in version 2 or 2.1. Without its first line it is in the newest.
func before22(src string) bool {
	v := versionRe.FindString(headRe.FindString(src))
	return v == "2" || v == "2.1"
}

var (
	nameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	wordRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:+-]*$`)
	// belowRe is a number below 0, or a range from one.
	belowRe = regexp.MustCompile(`^-[0-9]+(?:\.[0-9]+)?(?:\.\.-?[0-9]+(?:\.[0-9]+)?)?$`)
)

var reserved = map[string]bool{"and": true, "or": true, "not": true, "if": true, "else": true, "const": true, "var": true, "fn": true, "on": true, "contains": true, "matches": true, "in": true, "true": true, "false": true}

func (p *parser) cur() token { return p.toks[p.i] }
func (p *parser) next() token {
	t := p.toks[p.i]
	if p.i < len(p.toks)-1 {
		p.i++
	}
	return t
}
func (p *parser) is(text string) bool {
	t := p.cur()
	return (t.kind == tPunct || t.kind == tWord) && t.text == text
}
func (p *parser) eat(text string) bool {
	if p.is(text) {
		p.next()
		return true
	}
	return false
}

// leave goes on behind the line that began at token first, after a mistake.
// What stands in its { } goes with it: without the condition above them those
// rules would count always.
//
// The result is how many { may have been lost: what follows, up to as many },
// can be in a block of which the condition is not known.
func (p *parser) leave(first int) (lost int) {
	depth, block := 0, slices.Contains([]string{"if", "else", placeWord}, p.toks[first].text) || p.sequences(first)
	head := false // behind an if or else, before its {
	for i := first; ; i++ {
		switch t := p.toks[i]; {
		case t.kind == tNewline && head && p.toks[i+1].text == "{" && p.toks[i+1].kind == tPunct:
		case t.kind == tEOF, depth <= 0 && i >= p.i && (t.kind == tNewline || t.kind == tPunct && t.text == "}"):
			p.i = i
			if head {
				lost++
			}
			return lost
		case t.kind == tWord && block && depth == 0 && (t.text == "if" || t.text == "else" || t.text == placeWord && p.toks[min(i+2, len(p.toks)-1)].text == "{" || p.sequences(i)):
			head = true
		case t.kind == tPunct && t.text == "{":
			depth++
			head = false
		case t.kind == tPunct && t.text == "}":
			depth--
		case t.kind == tBad:
			s := p.src[t.pos:t.end]
			b := brace(s)
			if b != 0 {
				lost += max(1, strings.Count(s, "{"))
			}
			if block && b == '{' {
				depth++
				head = false
			}
		}
	}
}

// brace is the last { or } in what cannot be read, 0: there is none. It could
// be one of a block or be meant as text.
func brace(s string) byte {
	for i := 1; i < len(s); i++ {
		if s[i] == '#' && strings.IndexByte(" \t{}", s[i-1]) >= 0 {
			s = s[:i]
		}
	}
	if i := strings.LastIndexAny(s, "{}"); i >= 0 {
		return s[i]
	}
	return 0
}

// nested counts how deep an expression or block goes.
func (p *parser) nested(t token) error {
	if p.deep++; p.deep > maxNested {
		return errAt(t, "this goes too deep: at most %d levels", maxNested)
	}
	return nil
}

// parse reads the lines. outs is how many ! it saw, each of which is to be a
// line that leaves something out. Of a text for another place it only says so: most
// of its rules would be a mistake here.
//
// A text that says @rules 2.1 or later is for both places, and says itself what goes where:
// main is the place of its rules outside of blocks. nil: that is the place it is read
// for.
func parse(src string, place *Place) (out []*stmt, outs int, old bool, main *Place, errs []error) {
	toks, errs := lex(src)
	for _, t := range toks {
		if t.kind == tPunct && t.text == "!" || t.kind == tBad && strings.Contains(src[t.pos:t.end], "!") {
			outs++
		}
	}
	p := &parser{toks: toks, src: src, pre22: before22(src)}
	if t := p.cur(); t.kind == tHead {
		switch p.next(); strings.Fields(t.text)[1] {
		case "2":
			p.old = true
		case "2.1", "2.2":
			main, p.whole = Connections, true
			if at := strings.Index(src, ofBlock); at >= 0 {
				return nil, outs, false, main, append(errs, &Error{at, at + 1, "this is no text: it has bytes that are no characters"})
			}
		case "1":
			return nil, outs, false, nil, append(errs, errAt(t, "rules in version 1 begin without this line: take it out, or write @rules 2.1"))
		default:
			return nil, outs, false, nil, append(errs, errAt(t, "these rules are for a newer version of Snake"))
		}
	}
	if at, value, end := placeLine(toks); end > 0 {
		if err := newer(p.old, at); err != nil {
			return nil, outs, p.old, main, append(errs, err)
		}
		if ofApps(value) {
			if err := newer22(p.pre22, at); err != nil {
				return nil, outs, p.old, main, append(errs, err)
			}
			defer func() { forApps(out) }()
		}
		to := goesIn(value)
		if main != nil && to != nil {
			main, place = to, to
		}
		if place == nil {
			to = nil
		}
		switch to {
		case place:
			p.i, p.placed = end, true
		case Interception:
			return nil, outs, p.old, main, append(errs, errAt(at, "these rules are for the MITM tab, as @place mitm says: put them there"))
		case Connections:
			return nil, outs, p.old, main, append(errs, errAt(at, "these rules are for a policy, as @place policy says: put them in its rules, not in the MITM tab"))
		default:
			return nil, outs, p.old, main, append(errs, errAt(at, "write @place app, @place policy or @place mitm, with nothing else in that line"))
		}
	}
	out = p.lines(false, &errs)
	return out, outs, p.old, main, errs
}

func (p *parser) lines(inside bool, errs *[]error) (out []*stmt) {
	open := 0
	var doubt []int // from these rules on it is not certain what is in a block
	if inside {
		open = p.toks[p.i-1].pos
	}
	for {
		for p.cur().kind == tNewline {
			p.next()
		}
		switch {
		case p.cur().kind == tEOF:
			if inside {
				*errs = append(*errs, errAt(p.cur(), "a } is missing"))
			}
			return out
		case p.is("}"):
			if inside {
				p.next()
				return out
			}
			err := errAt(p.next(), "this } closes nothing")
			if k := len(doubt) - 1; k >= 0 { // so what stands above was in a block, of which the condition is lost
				if at := doubt[k]; at < len(out) {
					err = errAt(p.toks[p.i-1], "this } closes nothing: after the mistake above, the rules from line %d on are left out, as their condition is lost", 1+strings.Count(p.src[:out[at].pos], "\n"))
					out = out[:at]
				}
				doubt = doubt[:k]
			}
			*errs = append(*errs, err)
			continue
		}
		from, first := p.cur().pos, p.i
		st, err := p.stmt(errs)
		if err == nil && p.cur().kind != tNewline && p.cur().kind != tEOF && !p.is("}") {
			t := p.cur()
			if p.pre22 {
				err = errAt(t, "unexpected %q: one line has one rule; several sites are joined with or", p.src[t.pos:t.end])
			} else {
				err = errAt(t, "unexpected %q: one line has one rule, and several sites have | between them", p.src[t.pos:t.end])
			}
		}
		if err != nil {
			i := p.i
			lost := p.leave(first)
			bad := slices.IndexFunc(p.toks[first:max(i, p.i)], func(t token) bool { return t.kind == tBad })
			if bad < 0 { // else it is told of already
				*errs = append(*errs, err)
			}
			if inside {
				p.unsure += lost
			} else {
				doubt = append(doubt, slices.Repeat([]int{len(out)}, p.unsure+lost)...)
				p.unsure = 0
			}
			if bad >= 0 && inside {
				if t := p.toks[first+bad]; !strings.Contains(p.src[open:t.pos], "\n") && brace(p.src[t.pos:t.end]) == '}' {
					return out // if $a { b.example -> 'x }
				}
			}
			continue
		}
		if p.unsure > 0 && !inside {
			doubt = append(doubt, slices.Repeat([]int{len(out)}, p.unsure)...)
			p.unsure = 0
			continue
		}
		st.pos, st.end = from, p.toks[p.i-1].end
		out = append(out, st)
	}
}

func (p *parser) stmt(errs *[]error) (*stmt, error) {
	t := p.cur()
	if p.usesList() {
		return p.useList()
	}
	if p.uses() {
		return p.use()
	}
	if t.kind == tWord {
		switch t.text {
		case "if":
			p.next()
			return p.ifs(errs)
		case "const", "var", "fn":
			p.next()
			return p.define(t.text)
		case "global", "local":
			p.i++
			brings := p.uses()
			p.i--
			if brings {
				if err := newer(p.old, p.next()); err != nil {
					return nil, err
				}
				st, err := p.use()
				if err == nil {
					st.local = t.text == "local"
				}
				return st, err
			}
			if w := p.toks[p.i+1]; w.kind == tWord && (w.text == "const" || w.text == "var" || w.text == "fn") {
				if err := newer(p.old, t); err != nil {
					return nil, err
				}
				p.next()
				p.next()
				st, err := p.define(w.text)
				if err == nil {
					st.local = t.text == "local"
				}
				return st, err
			}
		case placeWord:
			return p.block(errs)
		case sequence:
			if p.sequences(p.i) {
				return p.sequence(errs)
			}
		}
	}
	st := &stmt{what: "rule"}
	if p.eat("!") {
		st.out = true
	}
	for {
		from := p.i
		q, err := p.trigger()
		if err != nil {
			return nil, err
		}
		q.end, q.from, q.to = p.toks[p.i-1].end, from, p.i
		if st.parts = append(st.parts, q); !p.is(",") {
			break
		}
		if st.out {
			return nil, errAt(p.cur(), "! leaves out one site or group: write a line for each, or !(a.example|b.example)")
		}
		p.next()
	}
	if err := p.apart(st.parts); err != nil {
		return nil, err
	}
	a := p.cur()
	if p.is("=>") {
		return nil, errAt(a, "=> goes in a fn. In front of what a rule does stands ->, and a comparison is ==, >= or <=")
	}
	if !p.eat("->") {
		return st, nil
	}
	if st.out {
		return nil, errAt(t, "! leaves a site out and stands alone; for \"all but\" write not, as in not %s -> ...", strings.TrimSpace(p.src[t.end:a.pos]))
	}
	var err error
	st.do, err = p.actions()
	return st, err
}

// block reads @place mitm { ... }.
func (p *parser) block(errs *[]error) (*stmt, error) {
	at := p.next()
	if err := newer(p.old, at); err != nil {
		return nil, err
	}
	to := goesIn(p.cur())
	if p.toks[min(p.i+1, len(p.toks)-1)].text != "{" {
		return nil, errAt(at, "@place stands once, below @rules 2.1 and above all rules, or has { } with its rules behind it: @place mitm { ... }")
	}
	if to == nil {
		return nil, errAt(at, "write @place app { ... }, @place policy { ... } or @place mitm { ... }")
	}
	switch {
	case p.placed:
		return nil, errAt(at, "the line @place above says where all rules go: take it out to use blocks")
	case p.inside:
		return nil, errAt(at, "a place block stands by itself, not in other { }")
	case !p.whole:
		return nil, newer(true, at)
	}
	apps := ofApps(p.cur())
	if apps {
		if err := newer22(p.pre22, at); err != nil {
			return nil, err
		}
	}
	p.next()
	p.next()
	p.inside = true
	st := &stmt{what: "place", place: to, apps: apps, body: p.lines(true, errs)}
	p.inside = false
	if apps {
		forApps(st.body)
	}
	return st, nil
}

// sequence begins lines of which the order counts.
const sequence = "sequence"

// thenWord stands between two actions of which the second waits for the first.
const thenWord = "then"

// sequences: one begins at token i.
func (p *parser) sequences(i int) bool {
	return p.toks[i].kind == tWord && p.toks[i].text == sequence && p.toks[i+1].kind == tPunct && p.toks[i+1].text == "{"
}

// sequence reads sequence { ... }.
func (p *parser) sequence(errs *[]error) (*stmt, error) {
	at := p.next()
	if err := newer(p.old, at); err != nil {
		return nil, err
	}
	if p.ordered {
		return nil, errAt(at, "these lines are in a sequence already: take the inner one out")
	}
	if err := p.nested(at); err != nil {
		return nil, err
	}
	p.next()
	defer func(was bool) { p.inside, p.ordered, p.deep = was, false, p.deep-1 }(p.inside)
	p.inside, p.ordered = true, true
	return &stmt{what: sequence, body: p.lines(true, errs)}, nil
}

// trigger is what starts a rule: on NAME(OF).
type trigger struct {
	name string
	of   *Node // nil: any
	tok  token
}

// part is one of the triggers of a line, with its condition.
type part struct {
	on   *trigger // nil: the one that goes without saying
	cond *Node    // nil: always
	tok  token
	end  int
	// its first token, and the one behind it
	from, to int
}

func (p *parser) trigger() (part, error) {
	q := part{tok: p.cur()}
	var err error
	if x, ok, err := p.inBrackets(); ok {
		return x, err
	}
	if !p.is("on") {
		q.cond, err = p.expr()
		return q, err
	}
	if q, err = p.on(); err != nil {
		return q, err
	}
	if !p.is("->") && !p.is(",") {
		return q, errAt(p.cur(), "behind what starts the rule goes and with a condition, or -> with what to do")
	}
	return q, nil
}

// on reads what starts a rule, with its condition.
func (p *parser) on() (part, error) {
	q := part{tok: p.next()}
	var err error
	t := p.next()
	if t.kind != tWord || !nameRe.MatchString(t.text) {
		return q, errAt(t, "what starts the rule goes behind on, as in on lookup(example.com) -> ...")
	}
	q.on = &trigger{name: t.text, tok: t}
	if p.is("(") && p.cur().glued {
		if q.on.of, err = p.starts(p.next()); err != nil {
			return q, err
		}
	}
	if p.eat("and") {
		if q.cond, err = p.expr(); err != nil {
			return q, err
		}
	}
	return q, nil
}

// starts reads what stands in the parentheses of a trigger.
func (p *parser) starts(t token) (*Node, error) {
	if p.names(false) && !timeRe.MatchString(p.cur().text) {
		return p.group(t, "")
	}
	n, err := p.expr()
	if err != nil {
		return nil, err
	}
	if n, err = p.some(n); err != nil {
		return nil, err
	}
	if !p.eat(")") {
		return nil, errAt(p.cur(), "a ) is missing")
	}
	return n, nil
}

func (p *parser) ifs(errs *[]error) (*stmt, error) {
	st := &stmt{what: "if"}
	err := p.nested(p.cur())
	if err != nil {
		return nil, err
	}
	defer func() { p.deep-- }()
	if st.target, err = p.expr(); err != nil {
		return nil, err
	}
	if !p.eat("{") {
		return nil, errAt(p.cur(), "a { goes behind the condition, as in if $away { ... }")
	}
	defer func(was bool) { p.inside = was }(p.inside)
	p.inside = true
	st.body = p.lines(true, errs)
	if !p.eat("else") {
		return st, nil
	}
	if p.eat("if") {
		in, err := p.ifs(errs)
		st.other = []*stmt{in}
		return st, err
	}
	if !p.eat("{") {
		return nil, errAt(p.cur(), "a { goes behind else")
	}
	st.other = p.lines(true, errs)
	return st, nil
}

func (p *parser) define(what string) (*stmt, error) {
	st := &stmt{what: what}
	t := p.next()
	if t.kind != tWord || !nameRe.MatchString(t.text) || reserved[t.text] {
		return nil, errAt(t, "a name has small letters, digits and _, as in %s my_sites", what)
	}
	st.name = t.text
	many := token{kind: tEOF} // the first parameter that takes several
	if what == "fn" {
		if err := p.generics(st); err != nil {
			return nil, err
		}
		if !p.eat("(") {
			return nil, errAt(p.cur(), "a function has parentheses, as in fn below(name: site) = **.$name")
		}
		for !p.eat(")") {
			t := p.next()
			if n, _, _ := strings.Cut(t.text, ":"); t.kind != tWord || !nameRe.MatchString(n) || reserved[n] {
				return nil, errAt(t, "the name of a parameter goes here")
			}
			name, typ, _ := strings.Cut(t.text, ":")
			q := param{name: name, tok: t}
			var err error
			if q.typ, q.of, err = p.kindOf(st, t, name, typ); err != nil {
				return nil, err
			}
			if p.eat("=") {
				v, err := p.initial(q)
				if err != nil {
					return nil, err
				}
				q.def = v
			} else if q.typ.Left {
				return nil, errAt(t, "say what %s is when it is left out, as in %s: %s = none", name, name, q.typ)
			}
			if st.params = append(st.params, q); q.typ.Many && many.kind == tEOF {
				many = t
			}
			if !p.eat(",") && !p.is(")") {
				return nil, errAt(p.cur(), "expected , or )")
			}
		}
	}
	if what == "fn" {
		for _, g := range st.generics {
			if !slices.ContainsFunc(st.params, func(q param) bool { return q.typ.Name == g.name }) {
				return nil, errAt(g.tok, "no parameter is a %s, so nobody can tell what it is", g.name)
			}
		}
		if err := p.result(st); err != nil {
			return nil, err
		}
	}
	does := p.is("=>")
	if !does && !p.is("=") {
		return nil, errAt(p.cur(), "expected = and what %s stands for", st.name)
	}
	if at := p.next(); does {
		if err := newer22(p.pre22, at); err != nil {
			return nil, err
		}
	} else if p.is("->") {
		if does = true; !p.pre22 && what == "fn" && headRe.MatchString(p.src) { // an example without its first line can be in any version
			return nil, errAt(at, "write => in front of what a function does, as in fn quiet() => drop(reply: pretend)")
		}
		p.next()
	}
	var err error
	if does { // a function that is an action
		if what != "fn" {
			return nil, errAt(p.cur(), "actions go in a fn, as in fn quiet() = -> drop(reply: pretend)")
		}
		if st.result != "" {
			return nil, errAt(p.cur(), "nothing comes out of a function that does something: leave the type behind the ) out")
		}
		if many.kind != tEOF {
			return nil, errAt(many, "a function that says what to do takes one value, not several: a type with [ ] goes in one that is a condition")
		}
		st.do, err = p.actions()
		return st, err
	}
	switch t := p.cur(); {
	case what == "var", t.kind == tString, p.is("["), p.is("true"), p.is("false"):
		if st.target, err = p.value(); err == nil && what == "const" {
			st.target, err = p.several(st.target)
		}
	case t.kind == tWord && !strings.ContainsAny(t.text, ".*?~$/:") && t.text[0] != '=' && t.text != "not" && p.toks[p.i+1].kind == tNewline && t.text[0] >= '0' && t.text[0] <= '9':
		st.target, err = p.value()
	default:
		st.target, err = p.expr()
	}
	return st, err
}

// initial reads what a parameter is when it is left out.
func (p *parser) initial(q param) (*Node, error) {
	of := q.of
	if of == nil {
		of = []string{q.typ.Name}
	}
	if p.pre22 || slices.ContainsFunc(of, func(t string) bool { return slices.Contains(valueTypes, t) }) {
		return p.value()
	}
	n, err := p.expr()
	if err == nil {
		n, err = p.some(n)
	}
	if err == nil {
		n, err = p.inOrder(n)
	}
	return n, err
}

func (p *parser) actions() (out []*Do, err error) {
	then := false
	for {
		t := p.next()
		if t.kind != tWord || !nameRe.MatchString(strings.TrimPrefix(t.text, "$")) {
			return nil, errAt(t, "an action goes behind ->, as in -> drop")
		}
		d := &Do{Name: t.text, tok: t}
		if p.is("(") {
			if d.Args, err = p.args(); err != nil {
				return nil, err
			}
		}
		d.then, d.end = then, p.toks[p.i-1].end
		if out = append(out, d); p.eat(",") {
			then = false
			continue
		}
		if t = p.cur(); t.kind != tWord || t.text != thenWord {
			return out, nil
		}
		p.next()
		if then = true; p.old {
			return nil, newer(true, t)
		}
	}
}

func (p *parser) args() (out []Arg, err error) {
	p.next() // (
	for !p.eat(")") {
		var a Arg
		if t := p.cur(); t.kind == tWord {
			name, rest, ok := strings.Cut(t.text, ":")
			if _, addr := isAddress(t.text); ok && !addr && nameRe.MatchString(name) {
				a.Name = name
				if rest == "" {
					p.next()
				} else {
					q := &p.toks[p.i]
					q.text, q.pos = rest, t.end-len(rest)
				}
			}
		}
		if a.Value, err = p.expr(); err != nil {
			return nil, err
		}
		if a.Value, err = p.some(a.Value); err != nil {
			return nil, err
		}
		if a.Value, err = p.inOrder(a.Value); err != nil {
			return nil, err
		}
		out = append(out, a)
		if !p.eat(",") && !p.is(")") {
			return nil, errAt(p.cur(), "expected , or )")
		}
	}
	return out, nil
}

// expr: and and or do not stand side by side without parentheses. What that
// means is a rule of grammar that people get wrong.
func (p *parser) expr() (*Node, error) {
	from := p.cur().pos
	n, err := p.unary()
	if err != nil {
		return nil, err
	}
	for _, op := range []Op{OpAnd, OpOr} {
		if !p.is(string(op)) {
			continue
		}
		n = &Node{Op: op, Kids: []*Node{n}, tok: n.tok, joined: true}
		var signs []token
		for p.is(string(op)) {
			signs = append(signs, p.next())
			k, err := p.unary()
			if err != nil {
				return nil, err
			}
			n.Kids = append(n.Kids, k)
		}
		if p.joins != nil && op == OpOr {
			p.joins[n] = joint{from, p.toks[p.i-1].end, signs}
		}
		break
	}
	if p.is("and") || p.is("or") {
		return nil, errAt(p.cur(), `and and or together need parentheses, as in (a.example or app("Mail")) and port == 443`)
	}
	return n, nil
}

func (p *parser) unary() (*Node, error) {
	t := p.cur()
	if err := p.nested(t); err != nil {
		return nil, err
	}
	defer func() { p.deep-- }()
	if p.is("!") {
		return nil, errAt(t, "inside a rule write not: ! only leaves a site out, at the start of a line")
	}
	if p.eat("not") {
		k, err := p.unary()
		return &Node{Op: OpNot, Kids: []*Node{k}, tok: t}, err
	}
	n, err := p.primary()
	if err == nil {
		n, err = p.sum(n)
	}
	if err == nil {
		n, err = p.several(n)
	}
	if err != nil {
		return nil, err
	}
	op := p.cur()
	switch {
	case op.kind == tPunct && strings.Contains(" == != < <= > >= ", " "+op.text+" "), op.kind == tWord && (op.text == "contains" || op.text == "matches" || op.text == "in"):
	case op.kind == tPunct && op.text == "=":
		return nil, errAt(op, "write == to compare")
	default:
		return n, nil
	}
	p.next()
	v, err := p.value()
	if err == nil {
		v, err = p.several(v)
	}
	if err == nil {
		v, err = p.values(v)
	}
	return &Node{Op: OpCompare, Text: op.text, Kids: []*Node{n, v}, tok: t}, err
}

// value is what stands behind a comparison, or in a const or var.
func (p *parser) value() (*Node, error) {
	n, err := p.plain()
	if err != nil {
		return nil, err
	}
	return p.sum(n)
}

// plain is one without a sign for calculating.
func (p *parser) plain() (*Node, error) {
	t := p.cur()
	if err := p.nested(t); err != nil {
		return nil, err
	}
	defer func() { p.deep-- }()
	if p.eat("[") {
		n := &Node{Op: OpList, tok: t}
		for !p.eat("]") {
			v, err := p.value()
			if err != nil {
				return nil, err
			}
			if n.Kids = append(n.Kids, v); !p.eat(",") && !p.is("]") {
				return nil, errAt(p.cur(), "expected , or ]")
			}
		}
		return n, nil
	}
	if t.kind == tWord && t.text[0] != '$' && !p.nextIs("(") {
		p.next()
		if !wordRe.MatchString(t.text) && (p.pre22 || !belowRe.MatchString(t.text)) {
			return nil, errAt(t, "%q needs quotation marks", t.text)
		}
		return &Node{Op: OpWord, Text: t.text, tok: t}, nil
	}
	return p.primary()
}

func (p *parser) nextIs(s string) bool {
	t := p.toks[min(p.i+1, len(p.toks)-1)]
	return t.kind == tPunct && t.text == s && t.glued
}

func (p *parser) primary() (*Node, error) {
	t := p.next()
	switch t.kind {
	case tString:
		return &Node{Op: OpText, Text: t.text, Fills: t.fills, tok: t}, nil
	case tRegex:
		return &Node{Op: OpRegex, Text: t.text, Fold: t.fold, tok: t}, nil
	case tBad:
		return nil, errAt(t, "this cannot be read")
	case tNewline, tEOF:
		return nil, errAt(t, "something is missing at the end of the line")
	case tPunct:
		if t.text == "[" {
			p.i--
			return p.plain()
		}
		if t.text != "(" {
			return nil, errAt(t, "unexpected %q", t.text)
		}
		return p.group(t, "")
	}
	if reserved[t.text] && t.text != "true" && t.text != "false" {
		return nil, errAt(t, "unexpected %q", t.text)
	}
	if n, ok, err := p.life(t); ok {
		return n, err
	}
	return p.word(t)
}

// group reads ( ... ): an expression, or names with | between them. What is
// glued to it counts for each: (a.com|b.com)/news, (www|api).example.com,
// example.(com|org). before is the text in front.
func (p *parser) group(t token, before string) (*Node, error) {
	if !p.names(before != "") {
		n, err := p.expr()
		if err != nil {
			return nil, err
		}
		if p.is("|") {
			return nil, errAt(p.cur(), "between | go only sites, as in (a.com|b.com): use or for the rest")
		}
		if !p.eat(")") {
			return nil, errAt(p.cur(), "a ) is missing")
		}
		if c := p.cur(); c.glued && c.kind == tWord {
			if !p.pre22 && strings.IndexByte("+-*", c.text[0]) >= 0 {
				return nil, noSpace(c)
			}
			return nil, errAt(c, "a path or a name behind ) needs only sites in the parentheses, as in (a.com|b.com)/news")
		}
		return n, nil
	}
	if before == "" {
		if n, ok, err := p.neutral(t); ok {
			return n, err
		}
	}
	n := &Node{Op: OpOr, any: !p.pre22, tok: t, Kids: []*Node{{Op: OpSite, Text: before, tok: t}}}
	for {
		var out []*Node
		for {
			q := p.next()
			for _, k := range n.Kids {
				if len(out) == maxGroup {
					return nil, errAt(t, "the parentheses stand for more than %d names: write several lines", maxGroup)
				}
				if len(k.Text)+len(q.text) > maxName {
					return nil, errAt(q, "this is too long for a site")
				}
				out = append(out, &Node{Op: OpSite, Text: k.Text + q.text, tok: q})
			}
			if p.eat(")") {
				break
			}
			p.next() // |
		}
		n.Kids = out
		after := ""
		if c := p.cur(); c.glued && c.kind == tWord {
			if strings.IndexByte("/.-", c.text[0]) < 0 {
				return nil, errAt(c, "behind ) goes a path, a dot or a space")
			}
			after = p.next().text
			for _, k := range n.Kids {
				if len(k.Text)+len(after) > maxSite {
					return nil, errAt(t, "this is too long for a site")
				}
				k.Text += after
			}
		}
		if !p.is("(") || !p.cur().glued {
			break
		}
		if strings.Contains(after, "/") {
			return nil, errAt(p.cur(), inPathText)
		}
		if !opensGroup(after) {
			break
		}
		if p.next(); !p.names(true) {
			return nil, errAt(p.cur(), "in parentheses inside a name go only names with | between them, as in (www|api).(a|b).example")
		}
	}
	if len(n.Kids) == 1 {
		return n.Kids[0], nil
	}
	return n, nil
}

const inPathText = `a group names sites, and the path goes behind it, as in (a.com|b.com)/news; for a path with ( in it write site("...")`

// maxGroup is how many names one group can stand for, as in version 1.
const maxGroup = 100

// opensGroup: a ( glued to this text is a part of the name, not what a
// function gets: example.(com|org), =(www|api).example.com, ~(ads|track).
func opensGroup(text string) bool {
	return text != "" && !strings.Contains(text, "/") && strings.IndexByte(".-=~*", text[len(text)-1]) >= 0
}

// names: up to the ) stand only names and |, and there is a | (or one name
// is enough).
func (p *parser) names(one bool) bool {
	for i, bars := p.i, 0; ; i += 2 {
		if t := p.toks[i]; t.kind != tWord || t.text[0] == '$' || reserved[t.text] {
			return false
		}
		switch t := p.toks[i+1]; {
		case t.kind != tPunct:
			return false
		case t.text == ")":
			return one || bars > 0
		case t.text != "|":
			return false
		}
		bars++
	}
}

var asnRe = regexp.MustCompile(`^(?i:as)[0-9]+$`)

func (p *parser) word(t token) (*Node, error) {
	if c := p.cur(); c.text == "(" && c.glued && opensGroup(t.text) {
		if p.next(); !p.names(true) {
			return nil, errAt(p.cur(), "in parentheses inside a name go only names with | between them, as in example.(com|org)")
		}
		return p.group(t, t.text)
	}
	if c := p.cur(); c.text == "(" && c.glued && strings.Contains(t.text, "/") {
		return nil, errAt(c, inPathText)
	}
	n := &Node{Text: t.text, tok: t}
	if t.text == triggerSite || t.text == triggerSites {
		n.Op = opTrigger
		return n, newer22(p.pre22, t)
	}
	name := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(t.text, "$"), "{"), "}")
	_, addr := isAddress(t.text)
	switch {
	case t.text[0] == '$' && nameRe.MatchString(name):
		n.Op, n.Text = OpRef, name
	case addr:
		n.Op = OpAddr
	case asnRe.MatchString(t.text):
		n.Op, n.Text = OpNet, strings.ToUpper(t.text)
	case strings.ContainsAny(t.text, ".*?~$=") && (t.text[0] < '0' || t.text[0] > '9' || !strings.Contains(t.text, "..")):
		n.Op = OpSite
	case nameRe.MatchString(t.text):
		n.Op = OpFact // the check says when there is no such fact
	default:
		n.Op = OpWord
	}
	if p.is("(") && p.cur().glued {
		if n.Op != OpFact && n.Op != OpRef {
			return nil, errAt(t, "%q is no function", t.text)
		}
		n.Op, n.called = OpFact, true
		var err error
		if n.Args, err = p.args(); err != nil {
			return nil, err
		}
	}
	return n, nil
}
