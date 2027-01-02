package hiss

import (
	"slices"
	"strings"
)

// Several things, from version 2.2 on. Each sign means one of them:
//
//	a.example, b.example -> drop        ,    a rule for each
//	(a.example|b.example)  (80|443)     |    any of these sites or values
//	["A: 1", "B: 2"]                    [ ]  all of these, in this order
//	a.example or app("Slack")           or   one of these conditions
//
// | binds closer than not, and and or, as it makes one site or value out of several.

// maxSome is how many sites or values can stand between | from 2.2 on.
const maxSome = 1000

// most is how many values can stand between |.
func (p *parser) most() int {
	if p.pre22 {
		return maxGroup
	}
	return maxSome
}

// several reads what follows a site or a value: |, and the next one.
func (p *parser) several(n *Node) (*Node, error) {
	if p.pre22 {
		return n, nil
	}
	return p.some(n)
}

// neutral reads (a|b) that nothing is glued to. What they are, sites or values, is known
// where they are used: const p = (80|443). ok: it was one.
func (p *parser) neutral(t token) (n *Node, ok bool, err error) {
	if p.pre22 {
		return nil, false, nil
	}
	i := p.i
	for !(p.toks[i].kind == tPunct && p.toks[i].text == ")") { // names looked at all up to there
		i++
	}
	if c := p.toks[i+1]; c.glued && (c.kind == tWord || c.kind == tPunct && c.text == "(") {
		return nil, false, nil
	}
	n = &Node{Op: opSome, tok: t}
	for {
		k, err := p.word(p.next())
		if err != nil {
			return nil, true, err
		}
		if n.Kids = append(n.Kids, k); len(n.Kids) > maxSome {
			return nil, true, tooManyOf(t, maxSome)
		}
		if p.eat(")") {
			return n, true, nil
		}
		p.next() // |
	}
}

// values: in (a|b) behind a comparison stand values, no sites or facts.
func (p *parser) values(n *Node) (*Node, error) {
	if n.Op != opSome {
		return n, nil
	}
	for i, k := range n.Kids {
		k, err := p.values(asValue(k))
		if err != nil {
			return nil, err
		}
		if k.Op == OpWord && !wordRe.MatchString(k.Text) && !belowRe.MatchString(k.Text) {
			return nil, errAt(k.tok, "%q needs quotation marks", k.Text)
		}
		n.Kids[i] = k
	}
	return n, nil
}

// asValue is what was read as a site or the name of a fact, as the word that it is as a
// value.
func asValue(n *Node) *Node {
	if (n.Op == OpFact && !n.called || isSite(n)) && n.tok.kind == tWord && n.tok.text == n.Text {
		return &Node{Op: OpWord, Text: n.Text, tok: n.tok}
	}
	return n
}

func tooManyOf(t token, most int) error {
	return errAt(t, "the parentheses stand for more than %d names: write several lines", most)
}

// inBrackets reads (on time(22:00) and weekday == fri), which a comma asks for.
func (p *parser) inBrackets() (q part, ok bool, err error) {
	if n := p.toks[min(p.i+1, len(p.toks)-1)]; p.pre22 || !p.is("(") || n.kind != tWord || n.text != "on" {
		return q, false, nil
	}
	t := p.next()
	if q, err = p.on(); err != nil {
		return q, true, err
	}
	if q.tok = t; !p.eat(")") {
		return q, true, errAt(p.cur(), "a ) is missing")
	}
	return q, true, nil
}

// loose: in toks there is an and that stands in no parentheses.
func loose(toks []token) bool {
	deep := 0
	for _, t := range toks {
		switch {
		case t.kind == tPunct && (t.text == "(" || t.text == "["):
			deep++
		case t.kind == tPunct && (t.text == ")" || t.text == "]"):
			deep--
		case deep == 0 && t.kind == tWord && t.text == "and":
			return true
		}
	}
	return false
}

// apart refuses a, b and c -> ...: people read it in two ways.
func (p *parser) apart(parts []part) error {
	if p.pre22 || len(parts) < 2 {
		return nil
	}
	for _, q := range parts {
		if loose(p.toks[q.from:q.to]) {
			if q.on != nil || slices.ContainsFunc(parts, func(q part) bool { return q.on != nil }) {
				return errAt(q.tok, "a comma beside and can be read in two ways: put what belongs together in parentheses, as in on time(08:00), (on time(22:00) and weekday == fri)")
			}
			return errAt(q.tok, "a comma beside and can be read in two ways: write (a.example|b.example) and port == 443 for both, or a.example, (b.example and port == 443) for the last one")
		}
	}
	return nil
}

// orOf is an or with sites on both sides of it.
type orOf struct {
	n    *Node
	site []bool // of each of its kids
}

// siteOrs finds each or that joins two sites: that is |.
func (c *checker) siteOrs(list []*stmt, f func(orOf)) {
	each(list, func(*stmt) {}, func(n *Node, st *stmt) {
		if n.Op != OpOr || !n.joined {
			return
		}
		x, count := orOf{n: n}, 0
		for _, k := range n.Kids {
			is := c.namesSites(k, st)
			if x.site = append(x.site, is); is {
				count++
			}
		}
		if count > 1 {
			f(x)
		}
	})
}

// namesSites: n is a site or several of them, as it is written. st is the function it
// stands in.
func (c *checker) namesSites(n *Node, st *stmt) bool {
	all := func(kids []*Node) bool {
		return !slices.ContainsFunc(kids, func(k *Node) bool { return !c.namesSites(k, st) })
	}
	switch n.Op {
	case OpSite, OpAddr, OpNet, OpRegex:
		return true
	case OpOr, opSome:
		return all(n.Kids)
	case OpRef:
		if st != nil {
			if i := slices.IndexFunc(st.params, func(q param) bool { return q.name == n.Text }); i >= 0 {
				return st.params[i].typ.Name == string(Site) && !slices.ContainsFunc(st.generics, func(g generic) bool { return g.name == string(Site) })
			}
		}
		if v, _, ok := c.consts.get(n.Text); ok {
			return c.standsForSites(v, nil)
		}
	case OpFact:
		if fn := c.fns[n.Text]; fn != nil && fn.do == nil && fn.target != nil {
			return c.standsForSites(fn.target, fn)
		}
		return n.Text == "site" && n.called
	}
	return false
}

// standsForSites is namesSites for what a name stands for.
func (c *checker) standsForSites(n *Node, st *stmt) bool {
	is, had := c.forSites[n]
	if !had {
		if c.forSites == nil {
			c.forSites = map[*Node]bool{}
		}
		c.forSites[n] = false // one in a loop is none
		is = c.namesSites(n, st)
		c.forSites[n] = is
	}
	return is
}

// anyOf reads what is compared with several values: port == (80|443) is port in 80 and
// 443, and text contains ("a"|"b") is one with "a" or one with "b". right is what stands
// there. nil: it is one value.
func (c *checker) anyOf(n *Node, right *Node, in *scope, depth int) (*Node, error) {
	if c.pre22 {
		return nil, nil
	}
	if right.Op == OpList && !right.any {
		return nil, errAt(n.Kids[1].tok, "[ ] is all of these: for any of several values write (80|443)")
	}
	with := func(op string, v *Node) *Node {
		return &Node{Op: OpCompare, Text: op, Kids: []*Node{n.Kids[0], v}, tok: n.tok}
	}
	if right.Op != opSome {
		if n.Text == "in" && n.Kids[1].Op == OpRef && right.Op != OpList && !isRange(right) { // it can be one or several
			return c.compare(with("==", right), in, depth)
		}
		return nil, nil
	}
	list := c.anys[right]
	if list == nil {
		list = &Node{Op: OpList, any: true, Kids: make([]*Node, len(right.Kids)), tok: right.tok, m: newMatcher(more{})}
		for i, k := range right.Kids {
			list.Kids[i] = asValue(k)
		}
		c.anys[right] = list
	}
	kids := list.Kids
	switch n.Text {
	case "in", "==", "!=":
		if n.Text != "in" {
			if i := slices.IndexFunc(kids, isRange); i >= 0 {
				return nil, errAt(kids[i].tok, "a range goes with in, as in status in (404|500..599)")
			}
		}
		out, err := c.compare(with("in", list), in, depth)
		if err == nil && n.Text == "!=" {
			out = &Node{Op: OpNot, Kids: []*Node{out}, tok: n.tok, m: newMatcher(more{})}
		}
		return out, err
	case "contains", "matches":
		out := &Node{Op: OpOr, tok: n.tok, m: newMatcher(more{})}
		for _, k := range kids {
			x, err := c.compare(with(n.Text, k), in, depth)
			if err != nil {
				return nil, err
			}
			out.Kids = append(out.Kids, x)
		}
		return out, c.grow(len(kids), n.tok)
	}
	return nil, errAt(n.Kids[1].tok, "one value goes here, not several with |")
}

// noneOfSeveral is a parameter for several values behind !=. The function is called once
// for each, and one call that fits is enough: port != $n would be so for every port.
func (c *checker) noneOfSeveral(st *stmt) (found *Node) {
	if c.pre22 {
		return nil
	}
	each([]*stmt{st}, func(*stmt) {}, func(n *Node, _ *stmt) {
		if n.Op != OpCompare || n.Text != "!=" {
			return
		}
		for i, k := range n.Kids {
			if o := n.Kids[1-i]; o.Op == OpWord || o.Op == OpText && !o.Fills {
				continue // $n != 80 only leaves one of the values out
			}
			k.first(func(k *Node) bool {
				if slices.ContainsFunc(st.params, func(q param) bool {
					return q.typ.Many && (k.Op == OpRef && q.name == k.Text || k.Op == OpText && k.Fills && asksFor(k.Text, q.name))
				}) {
					found = k
				}
				return found != nil
			})
		}
	})
	return found
}

// asksFor: $name is in the text.
func asksFor(text, name string) bool {
	return slices.ContainsFunc(nameIn.FindAllStringSubmatch(text, -1), func(m []string) bool { return m[1] == name })
}

// someSites is a.example|$b in the place of a condition.
func (c *checker) someSites(n *Node, in *scope, depth int) (*Node, error) {
	out := &Node{Op: OpOr, any: true, tok: n.tok, m: newMatcher(more{})}
	for _, k := range n.Kids {
		x, err := c.expand(k, in, depth)
		if err != nil {
			return nil, err
		}
		for _, x := range append([]*Node{x}, x.Kids...) {
			if !isSite(x) && !(x.Op == OpOr && len(x.Kids) > 0) {
				return nil, errAt(k.tok, "| joins sites, or values that something is compared with: between conditions goes or")
			}
		}
		if x.Op == OpOr {
			out.Kids = append(out.Kids, x.Kids...)
		} else {
			out.Kids = append(out.Kids, x)
		}
	}
	if len(out.Kids) == 1 {
		return out.Kids[0], nil
	}
	return out, nil
}

func isRange(n *Node) bool { return n.Op == OpWord && strings.Contains(n.Text, "..") }

// joint is where an or stands that joins conditions.
type joint struct {
	from, end int
	signs     []token
}

// each calls of for each line, also those in others, and node for all that stands in them, with
// the line.
func each(list []*stmt, of func(*stmt), node func(*Node, *stmt)) {
	var in func(n *Node, st *stmt)
	in = func(n *Node, st *stmt) {
		if n == nil {
			return
		}
		node(n, st)
		for _, k := range n.Kids {
			in(k, st)
		}
		for _, a := range n.Args {
			in(a.Value, st)
		}
	}
	for _, st := range list {
		of(st)
		in(st.target, st)
		for _, q := range st.parts {
			if in(q.cond, st); q.on != nil {
				in(q.on.of, st)
			}
		}
		for _, q := range st.params {
			in(q.def, st)
		}
		for _, d := range st.do {
			for _, a := range d.Args {
				in(a.Value, st)
			}
		}
		each(st.body, of, node)
		each(st.other, of, node)
	}
}
