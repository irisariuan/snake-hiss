package hiss

import "slices"

// About says whom rules are about, by some facts alone, such as which app
// connects: whatever the site is and else. A policy asks it for every
// connection, also of apps that it has nothing to do with, so it is worked out
// once and rules that differ only in the site are one.
type About struct {
	s       *Set
	in, out []*Node // what the rules ask of those facts
	takes   []*Node // the same of those that do what a line without -> does
	all     bool    // a rule is for anyone
}

// unknown stands for all that is not one of the facts.
var unknown = &Node{Op: OpFact, Text: "?", m: newMatcher(more{})}

// About is for these facts.
func (s *Set) About(facts ...string) *About {
	a := &About{s: s}
	f := &factsOnly{facts: facts, made: map[*Node]*Node{}, and: map[*Node]*Node{}}
	type kind struct {
		n    *Node
		list *[]*Node
	}
	had := map[kind]bool{}
	for _, r := range s.Rules {
		if !r.Out && r.number == 0 {
			continue // it does nothing with a connection
		}
		n := f.of(r.Target)
		list := &a.in
		switch {
		case r.Out:
			list = &a.out
		case n == nil:
			a.all = true
		case r.Does(s.place.Default) != nil:
			list = &a.takes
		}
		if k := (kind{n, list}); n != nil && !had[k] {
			had[k] = true
			*list = append(*list, n)
		}
	}
	return a
}

// factsOnly makes nodes that have nothing but some facts in them.
type factsOnly struct {
	facts []string
	made  map[*Node]*Node
	and   map[*Node]*Node // "X and unknown": the lines of a long list in an if
}

// of is nil if there is none of the facts in the node.
func (f *factsOnly) of(n *Node) *Node {
	if out, ok := f.made[n]; ok { // the condition of an if is in all its rules
		return out
	}
	var out *Node
	switch n.Op {
	case OpFact:
		if slices.Contains(f.facts, n.Text) {
			out = n
		}
	case OpNot:
		if k := f.of(n.Kids[0]); k != nil {
			out = &Node{Op: OpNot, Kids: []*Node{k}, m: newMatcher(more{})}
		}
	case OpCompare:
		if f.of(n.Kids[0]) != nil {
			out = n
		}
	case OpCalc:
		if slices.ContainsFunc(n.Kids, func(k *Node) bool { return f.of(k) != nil }) {
			out = n
		}
	case OpAnd, OpOr:
		var kids []*Node
		rest := false
		for _, k := range n.Kids {
			if x := f.of(k); x == nil {
				rest = true
			} else if !slices.Contains(kids, x) {
				kids = append(kids, x)
			}
		}
		if len(kids) == 0 {
			break
		}
		if rest {
			kids = append(kids, unknown)
		}
		one := rest && len(kids) == 2 && n.Op == OpAnd
		if one {
			out = f.and[kids[0]]
		}
		if out == nil {
			out = &Node{Op: n.Op, Kids: kids, m: newMatcher(more{})}
		}
		if one {
			f.and[kids[0]] = out
		}
	}
	f.made[n] = out
	return out
}

// Ask says whether a rule can do something with a connection for these facts
// (what only sets a variable does not), and whether one
// takes all there is of them, as app("curl") alone. ask is as Case.Ask.
func (a *About) Ask(ask func(fact string, in map[string]*Node) (Value, bool)) (some, whole bool) {
	c := &asking{Case: &Case{Ask: func(fact string, in map[string]*Node) (Value, bool) {
		if fact == unknown.Text {
			return Value{}, false
		}
		return ask(fact, in)
	}}}
	for _, n := range a.out {
		if a.s.is(n, c, "", false) == YesSure {
			return false, false
		}
	}
	some = a.all
	for _, n := range a.takes {
		switch a.s.is(n, c, "", false) {
		case YesSure:
			return true, true
		case Maybe:
			some = true
		}
	}
	return some || slices.ContainsFunc(a.in, func(n *Node) bool { return a.s.is(n, c, "", false) != No }), false
}
