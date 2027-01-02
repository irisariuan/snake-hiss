package hiss

import (
	"slices"
	"strings"
)

// loops finds the const and fn that lead back to themselves. Each loop is told of once,
// and what uses one is left out without a word of its own (looped).
func (c *checker) loops(list []*stmt) {
	made := map[string]*stmt{}
	for _, st := range list {
		if st.what == "const" && c.consts.vals[st.name] == st.target || st.what == "fn" && c.fns[st.name] == st {
			made[st.name] = st
		}
	}
	const open, done = 1, 2
	state := map[string]int{}
	var way []string
	var visit func(st *stmt)
	visit = func(st *stmt) {
		state[st.name] = open
		way = append(way, st.name)
		leads(st, func(name, what string, t token) {
			to := made[name]
			switch {
			case to == nil || to.what != what || state[name] == done:
				return
			case state[name] == 0:
				visit(to)
				return
			}
			in := way[slices.Index(way, name):]
			told := slices.ContainsFunc(in, func(n string) bool { return c.looped[n] != nil })
			err := errAt(t, "%s leads back to itself: %s", name, strings.Join(append(slices.Clone(in), name), " -> "))
			for _, n := range in {
				if c.looped[n] == nil {
					if c.looped == nil {
						c.looped, c.told = map[string]error{}, map[error]bool{}
					}
					c.looped[n] = err
				}
			}
			if !told {
				c.errs = append(c.errs, err)
			}
			if c.told != nil {
				c.told[err] = true
			}
		})
		way = way[:len(way)-1]
		state[st.name] = done
	}
	for _, st := range list {
		if made[st.name] == st && state[st.name] == 0 {
			visit(st)
		}
	}
}

// leads tells of each const and fn that stands in what a const or fn is made of. A
// name without ( ) that is given to something is rather a word: app(a).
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
		case n.Op == OpFact && (!given || n.called || len(n.Args) > 0):
			f(n.Text, "fn", n.tok)
		case n.Op == OpSite, n.Op == OpText && n.Fills:
			for _, m := range insideRe.FindAllStringSubmatch(n.Text, -1) {
				if name := m[1] + m[2]; name != "" {
					ref(name, n.tok)
				}
			}
		}
		for _, k := range n.Kids {
			node(k, given && (n.Op == opSome || n.Op == OpElse))
		}
		for _, a := range n.Args {
			node(a.Value, true)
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
