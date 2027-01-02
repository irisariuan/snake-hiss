package hiss

import (
	"slices"
	"strings"
)

// loops finds the const and fn that lead back to themselves. Of names that all lead to
// each other one way is told, and what uses one is left out without a word of its own
// (inLoop).
func (c *checker) loops(list []*stmt) {
	type link struct {
		to *name
		at token
	}
	made, all := map[string]*name{}, []*name{}
	for _, st := range list {
		if st.what == "const" && c.consts.vals[st.name] == st.target || st.what == "fn" && c.fns[st.name] == st {
			n := &name{st: st}
			made[st.name], all = n, append(all, n)
		}
	}
	links := map[*name][]link{}
	for _, n := range all {
		leads(n.st, func(text, what string, t token) {
			if to := made[text]; to != nil && to.st.what == what {
				links[n] = append(links[n], link{to, t})
			}
		})
	}
	// The parts in which every name leads to every other one (Tarjan).
	var open []*name
	count, parts := 0, 0
	var visit func(n *name)
	visit = func(n *name) {
		count++
		n.nr, n.low = count, count
		open = append(open, n)
		for _, l := range links[n] {
			if l.to.nr == 0 {
				visit(l.to)
			}
			if l.to.part == 0 {
				n.low = min(n.low, l.to.low)
			}
		}
		if n.low < n.nr {
			return
		}
		parts++
		for i := len(open) - 1; ; i-- {
			open[i].part = parts
			if open[i] == n {
				open = open[:i]
				return
			}
		}
	}
	for _, n := range all {
		if n.nr == 0 {
			visit(n)
		}
	}
	told := map[int]error{}
	for _, n := range all {
		if told[n.part] == nil { // the shortest way from the first name back to it
			from, next := map[*name]link{}, []*name{n}
			for len(next) > 0 && from[n].to == nil {
				x := next[0]
				next = next[1:]
				for _, l := range links[x] {
					if l.to.part == n.part && from[l.to].to == nil {
						from[l.to] = link{x, l.at}
						next = append(next, l.to)
					}
				}
			}
			if from[n].to == nil {
				continue
			}
			way := []string{n.st.name}
			for x := from[n].to; x != n; x = from[x].to {
				way = append(way, x.st.name)
			}
			way = append(way, n.st.name)
			slices.Reverse(way)
			if len(way) > 10 {
				way = append(append(way[:6:6], "..."), way[len(way)-3:]...)
			}
			err := errAt(from[n].at, "%s leads back to itself: %s", n.st.name, strings.Join(way, " -> "))
			c.fail(err)
			told[n.part] = err
		}
		if c.looped == nil {
			c.looped, c.told = map[string]error{}, map[error]bool{}
		}
		c.looped[n.st.name], c.told[told[n.part]] = told[n.part], true
	}
}

// name is a const or a fn while loops are looked for.
type name struct {
	st            *stmt
	nr, low, part int
}

// leads tells of each const and fn that stands in what a const or fn is made of. A
// name that is given to something is rather a word, as in app(a).
func leads(st *stmt, f func(name, what string, t token)) {
	own := func(name string) bool {
		return slices.ContainsFunc(st.params, func(p param) bool { return p.name == name })
	}
	ref := func(name string, t token) {
		if !own(name) {
			f(name, "const", t)
		}
	}
	var node func(n *Node, given bool)
	node = func(n *Node, given bool) {
		if n == nil {
			return
		}
		switch {
		case n.Op == OpRef:
			ref(n.Text, n.tok)
		case n.Op == OpFact && (!given || len(n.Args) > 0):
			f(n.Text, "fn", n.tok)
		case n.Op == OpSite, n.Op == OpText && n.Fills:
			for _, m := range insideRe.FindAllStringSubmatch(n.Text, -1) {
				if name := m[1] + m[2]; name != "" {
					ref(name, n.tok)
				}
			}
		}
		for i, k := range n.Kids {
			node(k, given && (n.Op == opSome || n.Op == OpElse) || n.Op == OpList || n.Op == OpCompare && i > 0)
		}
		for _, a := range n.Args {
			node(a.Value, !a.Value.called || functionOf(n.Text) == nil)
		}
	}
	for _, p := range st.params {
		node(p.def, true)
	}
	node(st.target, st.what == "const")
	for _, d := range st.do {
		f(d.Name, "fn", d.tok)
		for _, a := range d.Args {
			node(a.Value, true)
		}
	}
}

// inLoop is the error for a name of that scope that leads back to itself; nil: it does not.
func (c *checker) inLoop(name string, at *scope) error {
	if at != c.consts { // a value of a function
		return nil
	}
	return c.looped[name]
}
