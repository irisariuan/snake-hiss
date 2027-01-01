package hiss

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Whole says whether a text has the rules of both places, with place blocks: one in
// version 2.1. What it says for a place is then read with Compile for that place, and
// what is wrong in it with CompileBoth.
func Whole(src string) bool {
	m := headRe.FindString(src)
	return m != "" && versionRe.FindString(m) != "2"
}

// Whole is Whole of the text, for a policy with lists of its own one: a var is then the
// same one in the rules of both places.
func (s *Set) Whole() bool { return s.both }

var versionRe = regexp.MustCompile(`[0-9]+(?:\.[0-9]+)?`)

// CompileBoth reads a text that has the rules of both places, and tells of all that is
// wrong in it, from top to bottom.
func CompileBoth(src string) (policy, mitm *Set, errs []error) {
	policy, errs = Compile(src, Connections)
	mitm, more := Compile(src, Interception)
	for _, e := range more {
		if !slices.ContainsFunc(errs, func(o error) bool { return *o.(*Error) == *e.(*Error) }) {
			errs = append(errs, e)
		}
	}
	slices.SortStableFunc(errs, func(a, b error) int { return a.(*Error).Pos - b.(*Error).Pos })
	policy.Also, mitm.Also = []*Set{mitm}, []*Set{policy.Naming()}
	return policy, mitm, errs
}

// Check is all that is wrong in a text: of both places, if it has the rules of both.
func Check(src string, place *Place) []error {
	if Whole(src) {
		_, _, errs := CompileBoth(src)
		return errs
	}
	_, errs := Compile(src, place)
	return errs
}

// A local name is another one in each block: with this sign and the number of the
// block behind it, which no text can have.
const ofBlock = "\x00"

var ofBlockRe = regexp.MustCompile(ofBlock + `[0-9]+`)

// shown is a text with local names as they are written.
func shown(s string) string { return ofBlockRe.ReplaceAllString(s, "") }

// blocks takes the place blocks apart. rules are those of the checker's place, and
// names all that the text gives a name to. main is where the rules outside of blocks
// go.
func (c *checker) blocks(list []*stmt, main *Place) (rules, names []*stmt) {
	global := map[string]bool{}
	for _, st := range list {
		if st.name != "" {
			global[st.name] = true
		}
		for _, in := range st.body {
			if st.what == "place" && in.name != "" && !in.local {
				global[in.name] = true
			}
		}
	}
	n := 0
	for _, st := range list {
		switch {
		case st.local:
			c.fail(errAt(token{pos: st.pos, end: st.end}, "local goes with a name in a place block, @place mitm { ... }: outside of one a name counts in the whole text"))
			fallthrough
		case st.name != "":
			st.place = main
			names = append(names, st)
		case st.what != "place":
			if main == c.place {
				rules = append(rules, st)
			} else {
				c.elsewhere(st)
			}
			if st.what == "if" { // with a name in it, which is refused
				names = append(names, st)
			}
		default:
			n++
			c.locals(st.body, global, ofBlock+strconv.Itoa(n))
			for _, in := range st.body {
				if in.name != "" || in.what == "if" {
					names = append(names, in)
				}
				if in.name != "" {
					in.place = st.place
					continue
				}
				if st.place == c.place {
					rules = append(rules, in)
				} else {
					c.elsewhere(in)
				}
			}
		}
	}
	return rules, names
}

// elsewhere counts the lines with ! that are for another place.
func (c *checker) elsewhere(st *stmt) {
	if st.out {
		c.outs++
	}
	for _, in := range slices.Concat(st.body, st.other) {
		c.elsewhere(in)
	}
}

// locals gives the local names of a block the sign of that block, where they are made
// and where they are used.
func (c *checker) locals(list []*stmt, global map[string]bool, sign string) {
	own := map[string]bool{}
	for _, st := range list {
		if !st.local {
			continue
		}
		if global[st.name] { // twice in the block: names tells of it
			c.fail(errAt(token{pos: st.pos, end: st.end}, "there is already something called %s", st.name))
		}
		own[st.name] = true
	}
	if len(own) == 0 {
		return
	}
	name := func(s string) string {
		if own[s] {
			return s + sign
		}
		return s
	}
	in := func(s string) string {
		return insideRe.ReplaceAllStringFunc(s, func(m string) string {
			if x := strings.Trim(m, "${}"); own[x] {
				return "${" + x + sign + "}"
			}
			return m
		})
	}
	var node func(n *Node)
	node = func(n *Node) {
		if n == nil {
			return
		}
		switch {
		case n.Op == OpRef, n.Op == OpFact:
			n.Text = name(n.Text)
		case n.Op == OpSite, n.Op == OpText && n.Fills:
			n.Text = in(n.Text)
		}
		for _, k := range n.Kids {
			node(k)
		}
		for _, a := range n.Args {
			node(a.Value)
		}
	}
	var walk func(list []*stmt)
	walk = func(list []*stmt) {
		for _, st := range list {
			for _, p := range st.params {
				if own[p.name] {
					c.fail(errAt(p.tok, "there is already something called %s", p.name))
				}
				node(p.def)
			}
			if st.local {
				st.name = name(st.name)
			}
			node(st.target)
			for _, q := range st.parts {
				if node(q.cond); q.on != nil {
					node(q.on.of)
				}
			}
			for _, d := range st.do {
				d.Name = name(d.Name)
				for _, a := range d.Args {
					node(a.Value)
				}
			}
			walk(st.body)
			walk(st.other)
		}
	}
	walk(list)
}

// other is a checker for the other place of a text that is for both: a function can be
// for that one only.
func (c *checker) other() *checker {
	o := *c
	if o.place = Interception; c.place == Interception {
		o.place = Connections
	}
	o.set = &Set{place: o.place, Vars: c.set.Vars}
	o.made, o.lists, o.free = map[made]*Node{}, map[listed]Value{}, map[*Node]bool{}
	return &o
}
