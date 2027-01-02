package hiss

import (
	"regexp"
	"slices"
	"strings"
)

// The head of a function: fn NAME<T>(PARAMETER: TYPE, ...): RESULT. Types that are found
// from what is given (generics), several types with | between them and the result came
// with version 2.2.

// generic is a type of a function that is found from what is given.
type generic struct {
	name string
	of   []string // what it can be
	tok  token
}

var genericRe = regexp.MustCompile(`^[A-Z][A-Za-z0-9]*$`)

// maxTried is how often the functions of a text are called, in all: while each is checked
// with every type that it can have, and in the rules. A longer text can have more, one for
// each letter.
const maxTried = 50_000

// tried counts one of those calls. Before version 2.2 a function gives no value and has one
// type at a place, and the size of the conditions is limit enough.
func (c *checker) tried(t token) error {
	if c.pre22 {
		return nil
	}
	if c.calling++; c.calling <= maxTried+len(c.src) {
		return nil
	}
	if c.tooOften == nil {
		c.tooOften = errAt(t, "functions are called too often up to here: let them call fewer others, or have fewer types, as in <T: text|number>")
	}
	return c.tooOften
}

// walked counts a list that is looked through while functions are tried.
func (c *checker) walked(v Value) {
	if c.trying {
		c.calling += len(v.List) / 100
	}
}

// maxTypes is how many combinations of types a function is checked for.
const maxTypes = 100

// valueTypes are those of what is written, compared and worked out.
var valueTypes = []string{"text", "number", "duration", "speed", "time", "boolean"}

// generics reads <T, U: text|number>.
func (p *parser) generics(st *stmt) error {
	if !p.is("<") && !p.is("<>") {
		return nil
	}
	at := p.next()
	if err := newer22(p.pre22, at); err != nil {
		return err
	}
	for !p.eat(">") {
		t := p.next()
		name, of, bound := strings.Cut(t.text, ":")
		if t.kind != tWord || !genericRe.MatchString(name) {
			return errAt(t, "a name for a type goes here, with a capital letter in front, as in fn same<T>(a: T, b: T)")
		}
		if slices.ContainsFunc(st.generics, func(g generic) bool { return g.name == name }) {
			return errAt(t, "there is already something called %s", name)
		}
		g := generic{name: name, of: strings.Split(typeNames, ", "), tok: t}
		if bound {
			var err error
			if g.of, err = p.oneOf(t, of, nil); err != nil {
				return err
			}
		}
		if st.generics = append(st.generics, g); !p.eat(",") && !p.is(">") {
			return errAt(p.cur(), "expected , or >")
		}
	}
	return nil
}

// oneOf reads the names of types with | between them, of which first may be read already.
func (p *parser) oneOf(at token, first string, st *stmt) (out []string, err error) {
	for {
		if first == "" {
			t := p.cur()
			if t.kind != tWord {
				return nil, errAt(t, "the name of a type goes here: %s", typesOf(p.pre22))
			}
			at, first = p.next(), t.text
		}
		name := strings.TrimRight(first, "?")
		if samples[name] == nil || name != first && st == nil {
			if genericRe.MatchString(name) && st != nil {
				return nil, errAt(at, "%s stands by itself: what it can be goes behind its name, as in fn of<%s: text|number>(...)", name, name)
			}
			return nil, errAt(at, "there is no type %q: write one of %s", first, typesOf(p.pre22))
		}
		if name == string(Life) {
			if err := newer22(p.pre22, at); err != nil {
				return nil, err
			}
			return nil, errAt(at, "lifetime is a type by itself: nothing else goes where it does, so it is none of several")
		}
		if slices.Contains(out, name) {
			return nil, errAt(at, "%s stands there twice", name)
		}
		out = append(out, name)
		if !p.is("|") {
			return out, nil
		}
		if name != first {
			return nil, errAt(at, "the ? goes behind the last type")
		}
		if err := newer22(p.pre22, p.next()); err != nil {
			return nil, err
		}
		first = ""
	}
}

// kindOf reads a type behind a name: first is what of it was read already, as of a:text.
func (p *parser) kindOf(st *stmt, t token, name, first string) (typ Type, of []string, err error) {
	if first == "" {
		t = p.cur()
		if t.kind == tWord {
			first = p.next().text
		}
	}
	end := ""
	base := strings.TrimRight(first, "?|.")
	g := slices.IndexFunc(st.generics, func(g generic) bool { return g.name == base })
	switch {
	case g >= 0 && p.is("|"):
		return typ, nil, errAt(t, "%s stands by itself: what it can be goes behind its name, as in fn of<%s: text|number>(...)", base, base)
	case g >= 0:
		of, end = st.generics[g].of, first[len(base):]
	case samples[base] == nil:
		if !p.pre22 && genericRe.MatchString(base) {
			return typ, nil, errAt(t, "say that %s is a type, as in fn %s<%s>(...)", base, shown(st.name), base)
		}
		return typ, nil, errAt(t, "say what %s is, as in %s: site (%s)", name, name, typesOf(p.pre22))
	case p.is("|") && base == first:
		if of, err = p.oneOf(t, first, st); err != nil {
			return typ, nil, err
		}
		base = strings.Join(of, "|")
		if p.toks[p.i-1].kind == tWord {
			end = strings.TrimLeft(p.toks[p.i-1].text, "abcdefghijklmnopqrstuvwxyz")
		}
	default:
		end = first[len(base):]
	}
	for p.is("[") || p.is("]") || p.is("<>") || p.is("<") || p.is(">") || p.cur().kind == tWord && strings.Trim(p.cur().text, "?") == "" {
		end += p.next().text
	}
	if strings.ContainsAny(end, "?[<") {
		if err := newer(p.old, t); err != nil {
			return typ, nil, err
		}
	}
	if base == string(Life) {
		if err := newer22(p.pre22, t); err != nil {
			return typ, nil, err
		}
	}
	if of == nil {
		if typ, err = ParseType(base + end); err != nil {
			text := err.Error()
			if p.pre22 {
				text = strings.Replace(text, typesOf(false), typesOf(true), 1)
			}
			err = errAt(t, "%s", text)
		}
		return typ, nil, err
	}
	can := of[:0:0]
	for _, name := range of {
		x, e := ParseType(name + end)
		if e != nil {
			err = e
			continue
		}
		typ, can = x, append(can, name)
	}
	if len(can) == 0 || g < 0 && len(can) < len(of) {
		return typ, nil, errAt(t, "%v", err)
	}
	typ.Name = base
	return typ, can, nil
}

// result reads what stands between the ) and the = of a function: the type of what comes
// out.
func (p *parser) result(st *stmt) error {
	t := p.cur()
	if t.kind != tWord || t.text[0] != ':' {
		return nil
	}
	if err := newer22(p.pre22, t); err != nil {
		return err
	}
	p.next()
	typ, of, err := p.kindOf(st, t, "what comes out", t.text[1:])
	if err != nil {
		return err
	}
	if typ.Name == string(Life) {
		return errAt(t, "a function gives no lifetime: let it give the duration, as in for: renewed $time, or write a const")
	}
	if typ.Many || typ.Left || typ.Order || of != nil && !genericRe.MatchString(typ.Name) {
		return errAt(t, "one type goes here, for what comes out: a site can also be a group of sites")
	}
	st.result = typ.Name
	return nil
}

// canBeValue: what comes out of it is written, compared or worked out, at least for some
// values. Else it is a site or a condition.
func (c *checker) canBeValue(st *stmt) bool {
	return slices.Contains(valueTypes, st.result) || slices.ContainsFunc(st.generics, func(g generic) bool {
		return g.name == st.result && slices.ContainsFunc(g.of, func(t string) bool { return slices.Contains(valueTypes, t) })
	})
}

// suits checks an argument of a function, whose parameter can have one of several types.
// found has what each generic can still be, from the arguments before.
func (c *checker) suits(n *Node, p param, found map[string][]string, typed func(n *Node, p param) error) error {
	if p.of == nil {
		return typed(n, p)
	}
	of, had := p.of, found[p.typ.Name]
	if had != nil {
		of = slices.DeleteFunc(slices.Clone(had), func(name string) bool { return !slices.Contains(p.of, name) })
	}
	var fit []string
	var first error
	for _, name := range of {
		one := p
		one.typ.Name, one.of = name, nil
		if err := typed(n, one); err == nil {
			fit = append(fit, name)
		} else if first == nil {
			first = err
		}
	}
	switch {
	case len(fit) == 0 && had != nil:
		return errAt(n.tok, "%s: %s is a %s here, as another value says, so that goes here too", p.name, p.typ.Name, strings.Join(had, " or "))
	case len(fit) == 0 && len(of) == 1 || isNone(n, Text) && len(fit) == 0:
		return first
	case len(fit) == 0:
		return errAt(n.tok, "%s: a %s goes here", p.name, strings.Join(of, " or "))
	case genericRe.MatchString(p.typ.Name) && !isNone(n, Text):
		found[p.typ.Name] = fit
	}
	return nil
}

// each calls f with each combination of what the types of a function can be. as is the
// type of a parameter then, or of the result.
func (st *stmt) each(f func(as func(p param) string, result string) error) error {
	type choice struct {
		name string // of the generic; "": of a parameter
		at   int
		of   []string
	}
	var all []choice
	n := 1
	for _, g := range st.generics {
		of := g.of
		for _, p := range st.params { // condition[] is no type
			if p.typ.Name == g.name {
				of = slices.DeleteFunc(slices.Clone(of), func(t string) bool { return !slices.Contains(p.of, t) })
			}
		}
		all = append(all, choice{g.name, -1, of})
		n *= max(1, len(of))
	}
	for i, p := range st.params {
		if p.of != nil && !genericRe.MatchString(p.typ.Name) {
			all = append(all, choice{"", i, p.of})
			n *= len(p.of)
		}
		if n > maxTypes {
			break
		}
	}
	if n > maxTypes {
		return errAt(token{pos: st.pos, end: st.end}, "the types of this function go together in more than %d ways: say what they can be, as in <T: text|number>", maxTypes)
	}
	pick := make([]int, len(all))
	for {
		as := func(p param) string {
			for i, c := range all {
				if c.at < 0 && c.name == p.typ.Name || c.at >= 0 && st.params[c.at].name == p.name {
					return c.of[pick[i]]
				}
			}
			return p.typ.Name
		}
		if err := f(as, as(param{typ: Type{Name: st.result}})); err != nil {
			return err
		}
		i := 0
		for ; i < len(pick); i++ {
			if pick[i]++; pick[i] < len(all[i].of) {
				break
			}
			pick[i] = 0
		}
		if i == len(pick) {
			return nil
		}
	}
}

// gives checks that what a function stands for is of the type that it says.
func (c *checker) gives(st *stmt, n *Node, want string) error {
	got := ""
	var many []*Node
	switch {
	case n.Op == OpSite, n.Op == OpAddr, n.Op == OpNet, n.Op == OpOr && sitesOf(n, &many), n.Op == opSome && sitesOf(n, &many):
		if many == nil {
			many = []*Node{n}
		}
		if want == "condition" || want == "site" && !slices.ContainsFunc(many, func(k *Node) bool { return k.Op != OpSite }) || want == "address" && !slices.ContainsFunc(many, func(k *Node) bool { return k.Op != OpAddr }) {
			return nil
		}
		for _, k := range many { // the first one that does not fit
			if got = "site"; k.Op != OpSite {
				got = "address"
			}
			if got != want {
				break
			}
		}
		if got == want {
			got = "number of a network"
		}
	case want == "condition" && (n.Op == OpRef || n.Asks()) && c.kind(n) == Bool:
		return nil
	case n.Op == OpText, n.Op == OpWord, n.Op == OpFact && n.m == nil, n.Op == OpFact && slices.Contains([]string{"true", "false"}, n.Text), n.Op == OpCalc, n.Op == OpRef, n.Asks() && c.kind(n) != Bool:
		k := Text
		if n.Op == OpCalc || n.Op == OpRef || n.Asks() {
			k = plainKind(c.kind(n))
		} else if !n.Fills {
			v, err := c.value(n, nil)
			if err != nil {
				return err
			}
			if v.List != nil || v.Range || v.re != nil {
				return errAt(n.tok, "%s gives one value: a list, a range or a regular expression is for a const", shown(st.name))
			}
			k = plainKind(v.Kind)
		}
		if valueKinds[want] == k {
			return nil
		}
		for name, kind := range valueKinds {
			if kind == k {
				got = name
			}
		}
	case n.Op == opNone:
		got = "none"
	default:
		got = "condition"
	}
	if got == want {
		return nil
	}
	return errAt(n.tok, "%s says that it gives a %s, and this is a %s", shown(st.name), want, got)
}

// bothKnown compares two values that are both known when saving, as what a function was given.
// ok false: the left one is not.
func (c *checker) bothKnown(n *Node, in *scope, depth int) (out *Node, ok bool, err error) {
	left := n.Kids[0]
	if c.pre22 || left.Op != OpRef && !(in != c.consts && c.isCalc(left)) && !(left.Op == OpFact && left.called && c.fns[left.Text] != nil && c.canBeValue(c.fns[left.Text])) {
		return nil, false, nil
	}
	if left.Op == OpRef {
		if _, _, had := in.get(left.Text); !had {
			return nil, false, nil
		}
	}
	l, err := c.expandValue(left, in, depth)
	if err != nil {
		return nil, true, err
	}
	if l.Op != OpText && l.Op != OpWord && !(l.Op == OpFact && (l.Text == "true" || l.Text == "false")) || l.Fills {
		return nil, false, nil
	}
	v, err := c.value(l, nil)
	if err != nil || v.List != nil || v.Range || v.re != nil {
		return nil, false, nil
	}
	right, err := c.expandValue(n.Kids[1], in, depth)
	if err != nil {
		return nil, true, err
	}
	if out, err := c.anyOf(n, right, in, depth); out != nil || err != nil {
		return out, true, err
	}
	w, err := c.value(right, nil)
	if err != nil {
		return nil, true, err
	}
	k := &Node{Op: OpText, Text: l.Text, tok: left.tok, m: newMatcher(more{value: v})}
	x, err := c.comparedTo(n, k, right, w)
	if err != nil {
		return nil, true, err
	}
	out = &Node{Op: OpAnd, tok: n.tok, m: newMatcher(more{})} // always
	if !compare(v, n.Text, x.m.value) {
		out = &Node{Op: OpNot, Kids: []*Node{out}, tok: n.tok, m: newMatcher(more{})}
	}
	return out, true, nil
}
