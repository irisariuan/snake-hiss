package hiss

import (
	"slices"
	"strings"
)

// Life is a length of time with the word for when it starts: for: renewed 10m. Before
// version 2.2 for: took a length of time alone, and the action said when it starts.
const Life Kind = "lifetime"

// When the time of a for: starts.
const (
	Fixed   = "fixed"   // when it first happens; nothing makes it longer
	Renewed = "renewed" // again each time it happens
	Idle    = "idle"    // once no connection is open any more
)

var lifeWords = []string{Fixed, Renewed, Idle}

// opLife is fixed, renewed or idle with the length of time behind it.
const opLife Op = "lifetime"

// life reads the length of time behind t, which is one of lifeWords. ok false: none
// stands there.
func (p *parser) life(t token) (n *Node, ok bool, err error) {
	c := p.cur()
	if !slices.Contains(lifeWords, t.text) || c.kind != tWord || c.glued {
		return nil, false, nil
	}
	calls := p.i+1 < len(p.toks) && p.toks[p.i+1].text == "(" && p.toks[p.i+1].glued && nameRe.MatchString(c.text)
	if !calls && !longRe.MatchString(c.text) && c.text[0] != '$' && c.text != "forever" {
		return nil, false, nil
	}
	if err := newer22(p.pre22, t); err != nil {
		return nil, true, err
	}
	k, err := p.word(p.next())
	return &Node{Op: opLife, Text: t.text, Kids: []*Node{k}, tok: t}, true, err
}

// lived fills in the length of time. What is for ever, or none, is that alone.
func (c *checker) lived(n *Node, in *scope, depth int) (*Node, error) {
	was := n.Kids[0]
	if was.Text == "forever" && was.Op != OpRef {
		return nil, errAt(n.tok, "forever has no start and no end that counts: write it alone, as in for: forever")
	}
	k, err := c.expandValue(was, in, depth)
	if err != nil || isNone(k, Life) {
		return k, err
	}
	v, err := c.value(k, nil)
	if err != nil {
		return nil, err
	}
	if v.Kind != Long || v.Range || v.List != nil {
		return nil, errAt(was.tok, "behind %s goes a length of time, as in %s 10m", n.Text, n.Text)
	}
	if v.Num < 0 {
		return k, nil
	}
	return &Node{Op: opLife, Text: n.Text, Kids: []*Node{k}, tok: n.tok}, nil
}

// lasting checks what the for: of an action gets. was is how it is written.
func (c *checker) lasting(name string, n, was *Node) (*Node, error) {
	if c.pre22 {
		return c.fits(n, Param{Name: "for", Kind: Long})
	}
	v, err := c.value(n, nil)
	if err != nil {
		return nil, err
	}
	if v.List == nil && !v.Range {
		switch {
		case v.Kind == Life && v.Num == 0:
			return nil, errAt(n.tok, "0 is no time: leave for: out, or write how long")
		case v.Kind == Long && v.Num < 0 || v.Kind == Life && (v.Text != Idle || name == "route"):
			return &Node{Op: n.Op, Text: n.Text, Kids: n.Kids, tok: n.tok, m: newMatcher(more{value: v})}, nil
		case v.Kind == Life && name == "set":
			return nil, errAt(n.tok, "idle waits until no connection is open, and a variable has none: write renewed or fixed")
		case v.Kind == Life:
			return nil, errAt(n.tok, "idle waits until no connection is open, and one that is blocked never is: write renewed or fixed")
		case v.Kind == Long && name == "route":
			return nil, errAt(was.tok, "say when the time starts: idle %s (once no connection is open any more), renewed %s (again at each new one) or fixed %s (only at the first)", was, was, was)
		case v.Kind == Long:
			return nil, errAt(was.tok, "say when the time starts: renewed %s (again each time) or fixed %s (only the first time)", was, was)
		case v.Kind == Word && slices.Contains(lifeWords, v.Text):
			return nil, errAt(n.tok, "say how long, as in %s 10m", v.Text)
		}
	}
	return nil, errAt(was.tok, "for: takes a lifetime, as in renewed 10m, or forever")
}

// example is a for: in the version of the text.
func (c *checker) example(long string) string {
	if c.pre22 {
		return long
	}
	return Renewed + " " + long
}

// Lifetime is when the time of the for: of one of its actions starts, and how many
// seconds it has. Below 0: it lasts for ever. ok false: there is no for:.
func (r *Rule) Lifetime(do *Do) (word string, seconds float64, ok bool) {
	n := do.Arg("for")
	if n == nil {
		return "", 0, false
	}
	v := n.Value()
	switch {
	case v.Num < 0:
	case v.Kind == Life:
		word = v.Text
	default:
		word = lifeOf(do.Name, r.Trigger)
	}
	return word, v.Num, true
}

// lifeOf is when the time starts that had no word before version 2.2.
func lifeOf(action, trigger string) string {
	if action == "route" && trigger != "lookup" {
		return Idle
	}
	return Renewed
}

const twoStarts = "behind on lookup the time of a route starts at the lookup, else once no connection is open any more. This is used for both, so first write one for each"

// lives22 writes the word in front of each length of time of a for:. What has no one word is
// told.
func lives22(list []*stmt, src string, ed *edits) (notes []UpgradeNote) {
	starts := func(st *stmt) (looked, other bool) {
		for _, q := range st.parts {
			if q.on != nil && q.on.name == "lookup" {
				looked = true
			} else {
				other = true
			}
		}
		return looked, other
	}
	type uses struct{ looked, other bool }
	of := map[string]uses{} // of each function
	each(list, func(st *stmt) {
		looked, other := starts(st)
		for _, d := range st.do {
			x := of[d.Name]
			of[d.Name] = uses{x.looked || looked, x.other || other}
		}
	}, func(*Node, *stmt) {})
	each(list, func(st *stmt) {
		looked, other := starts(st)
		if st.what == "fn" {
			looked, other = of[st.name].looked, of[st.name].other
		}
		for _, d := range st.do {
			for _, a := range d.Args {
				if a.Name != "for" || a.Value.Op == opNone || strings.TrimSpace(a.Value.Text) == "none" || a.Value.Text == "forever" && a.Value.Op != OpRef {
					continue
				}
				trigger := ""
				if looked {
					trigger = "lookup"
				}
				if looked && other && d.Name == "route" {
					notes = append(notes, UpgradeNote{Rule: lineAt(src, st.pos), Text: twoStarts, Lost: true})
				}
				ed.put(a.Value.tok.pos, a.Value.tok.pos, lifeOf(d.Name, trigger)+" ")
			}
		}
	}, func(*Node, *stmt) {})
	return notes
}

// lifetimes suggests what goes behind for:.
func (c *completer) lifetimes() {
	if before22(c.src) {
		c.values(Long, nil)
		return
	}
	about := map[string]string{Idle: "once no connection is open any more", Renewed: "again each time", Fixed: "only the first time"}
	call := c.w.calls[len(c.w.calls)-1]
	for _, w := range []string{Idle, Renewed, Fixed} {
		if w != Idle || call.text == "route" && !toOthers(c.src[call.end:c.w.prev.end]) {
			c.add("value", w+" 10m", about[w])
		}
	}
	c.add("value", "forever", "")
	for _, d := range c.names {
		if d.Kind != "fn" && d.Kind != "var" && d.Kind != useWord {
			c.add("name", "$"+d.Name, d.Line)
		}
	}
}

// alive writes each for: as in version 2.2, so that two rules with the same meaning have one
// key.
func (r *Rule) alive() {
	for _, d := range r.Do {
		for i, a := range d.Args {
			if a.Name != "for" || a.Value.Op == opLife {
				continue
			}
			if word, _, ok := r.Lifetime(d); ok && word != "" {
				x := *a.Value
				d.Args[i].Value = &Node{Op: opLife, Text: word, Kids: []*Node{&x}, tok: x.tok, m: newMatcher(more{value: Value{Kind: Life, Text: word, Num: x.Value().Num}})}
			}
		}
	}
}
