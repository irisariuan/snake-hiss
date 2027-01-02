package hiss

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The line that brings the rules of a rule list into a policy, from version 2.2 on:
//
//	if app("Slack") {
//	  use list "Work sites"
//	}
//
// The text of the list is another one, which Snake gives together with that of the policy
// (JoinLists). Its rules for connections and lookups count only where the line does. Those
// without one, on time(...) for instance, count as if the line stood alone, as do its names
// and its MITM block: there is nothing that the condition could be about.
//
// The condition is about who connects and how, never about a site: the sites are those of
// the list, and which of its rules has the smaller one is known from its own text alone.

const (
	listWord = "list"
	useList  = useWord + " " + listWord
)

// ListUse is a line that brings in a rule list.
type ListUse struct {
	Name string
	// Block tells the { } of an if that it stands in from all others; 0: it stands in none.
	// Only from ListUses.
	// -1: that cannot be read.
	Block    int
	Pos, End int
	// At and To are where the name stands, with its quotation marks.
	At, To int
	cond   *Node // nil: always
}

// usesList: a line begins that brings a list in. In older versions list can be the name of
// a function of an extension, and then no text stands behind it.
func (p *parser) usesList() bool { return isUseList(p.toks, p.i) }

func isUseList(toks []token, i int) bool {
	return i+2 < len(toks) && toks[i].kind == tWord && toks[i].text == useWord && toks[i+1].kind == tWord && toks[i+1].text == listWord && toks[i+2].kind == tString
}

func (p *parser) useList() (*stmt, error) {
	if err := newer22(p.pre22, p.next()); err != nil {
		return nil, err
	}
	p.next()
	t := p.next()
	switch {
	case strings.TrimSpace(t.text) == "":
		return nil, errAt(t, `the name of the rule list goes here, as in use list "Work"`)
	case t.fills:
		return nil, errAt(t, "write the name of the rule list itself: a name with $ cannot stand for it here")
	}
	return &stmt{what: useList, list: &ListUse{Name: t.text, At: t.pos, To: t.end}}, nil
}

// useList takes such a line in. had are those of the same block.
func (c *checker) useList(st *stmt, cond *Node, had map[string]bool) {
	u, at := *st.list, token{pos: st.pos, end: st.end}
	switch {
	case c.place != Connections:
		c.fail(errAt(at, "use list goes into the rules of the policy: the MITM rules of the list count with it"))
	case st.apps:
		c.fail(errAt(at, "a rule list can have rules for more than apps: it goes into @place policy { ... }"))
	case c.seq > 0:
		c.fail(errAt(at, "the rules of a list have no place in this order: write the line outside of sequence { }"))
	case cond != nil && cond.first(isSite) != nil:
		c.fail(errAt(at, "a rule list has its own sites: the if around it can ask for the app or the port, but not for a site"))
	case had[u.Name]:
		c.fail(errAt(at, "this rule list stands in the same { } already"))
	default:
		had[u.Name] = true
		u.Pos, u.End, u.cond = st.pos, st.end, cond
		c.set.Lists = append(c.set.Lists, u)
	}
}

// ListUses are the lines of a text that bring in rule lists, also of one with mistakes.
func ListUses(src string) (out []ListUse) {
	if !strings.Contains(src, listWord) || before22(src) {
		return nil
	}
	stmts, _, _, _, _ := parse(src, nil)
	block := 0
	var walk func(list []*stmt, in int)
	walk = func(list []*stmt, in int) {
		for _, st := range list {
			if st.list != nil {
				u := *st.list
				u.Pos, u.End, u.Block = st.pos, st.end, in
				out = append(out, u)
			}
			for _, l := range [][]*stmt{st.body, st.other} {
				if len(l) == 0 {
					continue
				}
				if st.what == "place" { // no condition
					walk(l, in)
				} else {
					block++
					walk(l, block)
				}
			}
		}
	}
	walk(stmts, 0)
	toks, _ := lex(src)
	for i := range toks {
		if isUseList(toks, i) && !slices.ContainsFunc(out, func(u ListUse) bool { return u.At == toks[i+2].pos }) {
			t := toks[i+2]
			out = append(out, ListUse{Name: t.text, Block: -1, Pos: toks[i].pos, End: t.end, At: t.pos, To: t.end})
		}
	}
	slices.SortFunc(out, func(a, b ListUse) int { return a.Pos - b.Pos })
	return out
}

// RenameList is a text with another name for a rule list.
func RenameList(src, from, to string) string {
	uses := ListUses(src)
	for _, u := range slices.Backward(uses) {
		if u.Name == from {
			src = src[:u.At] + quote(to, false) + src[u.To:]
		}
	}
	return src
}

// JoinLists is Join for a policy and its rule lists. names are those of the lists that each
// text is from, none for the first one, the policy's own. A list that the policy's text
// names counts as that text says. Lists that are one text have to stand in the same blocks.
func JoinLists(names [][]string, sets ...*Set) (*Set, error) {
	own := sets[0]
	given := map[string]bool{}
	for i, s := range sets[1:] {
		if len(s.Lists) > 0 {
			return joined(sets, errors.New("a rule list cannot use another one: choose both in the policy"))
		}
		var on []ListUse
		for k, name := range names[i+1] {
			given[name] = true
			of := own.usesOf(name)
			if k > 0 && !slices.EqualFunc(on, of, func(a, b ListUse) bool { return a.cond == b.cond }) {
				return joined(sets, fmt.Errorf("these rule lists are not for the same: %s", strings.Join(names[i+1], ", ")))
			}
			on = of
		}
		if len(on) > 0 {
			if err := s.onlyIf(on); err != nil {
				return joined(sets, err)
			}
		}
	}
	for _, u := range own.Lists {
		if !given[u.Name] {
			return joined(sets, errAt(token{pos: u.Pos, end: u.End}, "there is no rule list called %s", quote(u.Name, false)))
		}
	}
	return joined(sets, nil)
}

func (s *Set) usesOf(name string) (out []ListUse) {
	for _, u := range s.Lists {
		if u.Name == name {
			out = append(out, u)
		}
	}
	return out
}

// onlyIf lets the rules for connections and lookups count only where one of these lines
// does.
func (s *Set) onlyIf(uses []ListUse) error {
	any := &Node{Op: OpOr, m: newMatcher(more{})}
	for _, u := range uses {
		if u.cond == nil {
			return nil
		}
		any.Kids = append(any.Kids, u.cond)
	}
	cond := any
	if len(uses) == 1 {
		cond = uses[0].cond
	}
	asks := cond.first(func(n *Node) bool { return n.Op == OpCall }) != nil
	for _, r := range s.Rules {
		t := r.start
		if t == nil {
			t = find(s.place.Triggers, r.Trigger, func(t Trigger) string { return t.Name })
		}
		if t.Of == Text || t.Of == Time { // no connection
			continue
		}
		if x := cond.first(func(n *Node) bool { return unknownOn(t, n) }); x != nil && !r.Out {
			u := uses[0]
			return errAt(token{pos: u.Pos, end: u.End}, "the rule list %s has a rule on %s, and nothing is known of %s yet then", quote(u.Name, false), t.Name, x.Text)
		}
		r.Target = both(cond, r.Target)
		r.plain = r.plain && !asks
	}
	return nil
}
