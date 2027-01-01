package match

import (
	"slices"
	"strings"
)

// nearby finds the if:, route: and drop[...]: rules that can have a name, without a look at
// each of them: there can be as many as there are lines in a long list.
type nearby struct {
	at   map[string][]int // by a name that all of theirs are, or are below
	wide []int            // those that can have any name, as ~word
}

// near are the numbers of those that can have one of the names, in their order.
func (x *nearby) near(names []string) []int {
	out := slices.Clone(x.wide)
	if len(x.at) > 0 {
		for _, n := range names {
			for rest, ok := n, true; ok; _, rest, ok = strings.Cut(rest, ".") {
				out = append(out, x.at[rest]...)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (x *nearby) add(i int, at []string, ok bool) {
	if !ok {
		x.wide = append(x.wide, i)
		return
	}
	if x.at == nil {
		x.at = map[string][]int{}
	}
	for _, v := range at {
		if had := x.at[v]; len(had) == 0 || had[len(had)-1] != i {
			x.at[v] = append(had, i)
		}
	}
}

// below are the names that all of a pattern's are, or are below. !ok: there are none.
func (p *Pattern) below() (at []string, ok bool) {
	switch p.Kind {
	case Suffix, Exact, Subdomains:
		return []string{p.Value}, true
	case Glob:
		_, s, _ := strings.Cut(p.Value[strings.LastIndexAny(p.Value, "*?")+1:], ".")
		return []string{s}, s != ""
	case Expression:
		return p.expr.below()
	}
	return nil, false
}

func (x *Expr) below() (at []string, ok bool) {
	switch {
	case x == nil:
		return nil, false
	case x.Op == "atom":
		return x.Atom.below()
	case x.Op == "and": // one of them is enough
		for _, k := range x.Kids {
			if at, ok := k.below(); ok {
				return at, true
			}
		}
	case x.Op == "or":
		for _, k := range x.Kids {
			b, ok := k.below()
			if !ok {
				return nil, false
			}
			at = append(at, b...)
		}
		return at, true
	}
	return nil, false
}

// branchesBelow is below for the names of all actions of a rule.
func (r *Route) branchesBelow() (at []string, ok bool) {
	for _, a := range r.Branches() {
		b, ok := a.Expr.below()
		if !ok {
			return nil, false
		}
		at = append(at, b...)
	}
	return at, true
}

// buildNear is part of build.
func (s *Set) buildNear() {
	s.steps, s.routes, s.conds = nearby{}, nearby{}, nearby{}
	for i, st := range s.Steps {
		if st.Route == nil {
			at, ok := st.Drop.below()
			s.steps.add(i, at, ok)
			continue
		}
		at, ok := st.Route.branchesBelow()
		s.steps.add(i, at, ok)
	}
	for i, r := range s.Routes {
		at, ok := r.branchesBelow()
		s.routes.add(i, at, ok)
		if r.If == nil {
			continue
		}
		at = nil
		for _, a := range r.If.All() {
			b, is := a.Atom.below()
			if ok = is; !ok {
				break
			}
			at = append(at, b...)
		}
		s.conds.add(i, at, ok)
	}
}
