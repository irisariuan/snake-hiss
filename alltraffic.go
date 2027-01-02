package hiss

import (
	"slices"
	"strconv"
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
	whole []*Rule // lines like app("Slack")
	left  []*Rule // those like !app("Safari")
	parts bool    // a rule takes an app or a device, but not all of it
}

// AllTraffic is this set for a policy that takes all traffic, and whose that is. facts are
// those that say who connects. The lines that say it are no rules of their own in it. used:
// the other rules count too; else only those that say for whom.
func (s *Set) AllTraffic(used bool, facts ...string) (*Set, *All) {
	f := &factsOnly{facts: facts, made: map[*Node]*Node{}, and: map[*Node]*Node{}}
	all := &All{s: s}
	var rules []*Rule
	says := func(d *Do) bool { return d.Name == s.place.Default || d.Name == prioritize }
	for _, r := range s.Rules {
		if r.Out && r.Part == 0 && f.only(r.Target) {
			all.left = append(all.left, r)
		}
	}
	over := func(r *Rule) bool { // it wins over one that leaves somebody out
		return slices.ContainsFunc(all.left, func(o *Rule) bool { return s.over(r, o) > 0 })
	}
	for _, r := range s.Rules {
		switch {
		case r.Part > 0: // of a rule list: only the policy's own text says for whom it is
		case r.Out:
			if !used && !f.only(r.Target) {
				continue
			}
			rules = append(rules, r)
			continue
		case r.Target == nil || r.Trigger != s.place.Triggers[0].Name:
		case r.Does("redirect") != nil:
			all.parts = all.parts || f.of(r.Target) != nil // to another site: that is no "all of it"
		case r.Does(s.place.Default) == nil:
		case f.only(r.Target):
			all.whole = append(all.whole, r)
			if r.priority != 0 || r.Seq != 0 || over(r) || r.Does(s.place.Default).Arg("share") != nil { // it does more than to say for whom
				if !used { // then only who it is for counts, also against a line that leaves them out
					x := *r
					x.Do = slices.DeleteFunc(slices.Clone(r.Do), func(d *Do) bool { return !says(d) })
					rules = append(rules, &x)
				}
				break
			}
			x := *r
			x.Do = slices.DeleteFunc(slices.Clone(r.Do), says)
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
	var over *Rule // the strongest of those that leave them out
	for _, r := range a.left {
		if (over == nil || a.s.over(r, over) > 0) && a.s.is(r.Target, c, "", false) == YesSure {
			over = r
		}
	}
	for _, r := range a.whole {
		if over == nil || a.s.over(r, over) > 0 {
			is = max(is, a.s.is(r.Target, c, "", false))
		}
	}
	switch {
	case over != nil || len(a.whole) > 0:
		return is, is == YesSure
	case a.parts:
		return No, false
	}
	return YesSure, false
}

// Key is the same for lines that say the same.
func (a *All) Key() string {
	var out []string
	for i, list := range [][]*Rule{a.whole, a.left} {
		for _, r := range list {
			p, n := a.s.Weight(r)
			out = append(out, string(rune('+'+2*i))+key(r.Target)+" "+strconv.Itoa(p)+" "+strconv.Itoa(n)) // + or -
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
