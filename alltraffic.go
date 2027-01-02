package hiss

import (
	"slices"
	"strings"
)

// A policy can take all traffic besides what its rules take. From version 2.2 on the lines
// that have only an app or a device say for whom:
//
//	app("Slack")      all traffic of Slack
//	!app("Safari")    all traffic but Safari's
//	(neither)         all traffic
//
// Where such a line stands in a block that is off, or rules take an app only with sites,
// there is nothing more than the rules: never the traffic of every app.

// All says whose traffic a policy takes that takes all.
type All struct {
	s     *Set
	whole []*Node // of lines like app("Slack")
	left  []*Node // of those like !app("Safari")
	parts bool    // a rule takes an app or a device, but not all of it
}

// AllTraffic is this set for a policy that takes all traffic, and whose that is. facts are
// those that say who connects. The lines that say it are no rules of their own in it. used:
// the other rules count too; else only those that leave somebody out.
func (s *Set) AllTraffic(used bool, facts ...string) (*Set, *All) {
	f := &factsOnly{facts: facts, made: map[*Node]*Node{}, and: map[*Node]*Node{}}
	all := &All{s: s}
	var rules []*Rule
	for _, r := range s.Rules {
		switch {
		case r.Out:
			if f.only(r.Target) {
				all.left = append(all.left, r.Target)
			} else if !used {
				continue
			}
			rules = append(rules, r)
			continue
		case r.Target == nil || r.Trigger != s.place.Triggers[0].Name || r.Does(s.place.Default) == nil:
		case f.only(r.Target):
			all.whole = append(all.whole, r.Target)
			if r.priority != 0 || r.Seq != 0 { // it comes before others
				break
			}
			x := *r
			x.Do = slices.DeleteFunc(slices.Clone(r.Do), func(d *Do) bool { return d.Name == s.place.Default || d.Name == prioritize })
			if r = &x; len(x.Do) == 0 {
				continue
			}
			x.does, x.number = "", 0
		case f.of(r.Target) != nil:
			all.parts = true
		}
		if used {
			rules = append(rules, r)
		}
	}
	out := s.Having(rules)
	out.Uses, out.OnSave, out.Lists = s.Uses, s.OnSave, s.Lists
	return out, all
}

// Of says whether all traffic of somebody is taken, and whether a line names them for that.
// ask is as Case.Ask.
func (a *All) Of(ask func(fact string, in map[string]*Node) (Value, bool)) (is Sure, named bool) {
	c := &asking{Case: &Case{Ask: ask}}
	fits := func(list []*Node) (out Sure) {
		for _, n := range list {
			out = max(out, a.s.is(n, c, "", false))
		}
		return out
	}
	switch {
	case fits(a.left) == YesSure:
		return No, false
	case len(a.whole) > 0:
		is = fits(a.whole)
		return is, is == YesSure
	case a.parts:
		return No, false
	}
	return YesSure, false
}

// Key is the same for lines that say the same.
func (a *All) Key() string {
	var out []string
	for i, list := range [][]*Node{a.whole, a.left} {
		for _, n := range list {
			out = append(out, string(rune('+'+2*i))+key(n)) // + or -
		}
	}
	slices.Sort(out)
	if a.parts {
		out = append(out, "parts")
	}
	return strings.Join(slices.Compact(out), "\n")
}

// only: the node asks for nothing else than these facts.
func (f *factsOnly) only(n *Node) bool {
	switch n.Op {
	case OpFact:
		return slices.Contains(f.facts, n.Text)
	case OpNot, OpAnd, OpOr:
		return len(n.Kids) > 0 && !slices.ContainsFunc(n.Kids, func(k *Node) bool { return !f.only(k) })
	}
	return false
}
