package hiss

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
)

// Whole says whether a text has the rules of both places, with place blocks: one in
// version 2.1 or later. What it says for a place is then read with Compile for that place, and
// what is wrong in it with CompileBoth.
func Whole(src string) bool {
	m := headRe.FindString(src)
	return m != "" && versionRe.FindString(m) != "2"
}

// Shares reports whether a var is the same one in the policy's rules for the other
// place: it comes from a text that has those of both.
func (s *Set) Shares(name string) bool { return s.shared[name] }

var versionRe = regexp.MustCompile(`[0-9]+(?:\.[0-9]+)?`)

// CompileBoth reads a text that has the rules of both places, and tells of all that is
// wrong in it, from top to bottom.
func CompileBoth(src string) (policy, mitm *Set, errs []error) { return CompileBothWith(src, nil) }

// CompileBothWith is CompileBoth for a device that has these extensions, as
// CompileWith. What is wrong with a name for both places is in OnSave of policy only.
func CompileBothWith(src string, have Extensions) (policy, mitm *Set, errs []error) {
	policy, errs = CompileWith(src, Connections, have)
	mitm, more := CompileWith(src, Interception, have)
	errs = append(errs, others(more, errs)...)
	mitm.OnSave = others(mitm.OnSave, policy.OnSave)
	slices.SortStableFunc(errs, func(a, b error) int { return a.(*Error).Pos - b.(*Error).Pos })
	policy.Also, mitm.Also = []*Set{mitm}, []*Set{policy.Naming()}
	return policy, mitm, errs
}

// others are those of all that are not among had.
func others(all, had []error) (out []error) {
	in := map[Error]bool{}
	for _, e := range had {
		in[*e.(*Error)] = true
	}
	for _, e := range all {
		if !in[*e.(*Error)] {
			out = append(out, e)
		}
	}
	return out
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

// A local name is another one in each block and each text: with this sign behind it,
// which a text with blocks cannot have, and what tells the block from all others. What a
// var was set to is kept by its name, so a changed text begins anew with its local ones:
// its blocks can have moved.
const ofBlock = "\x00"

var ofBlockRe = regexp.MustCompile(ofBlock + `\^?[0-9a-f]{16}`)

// signOf is that sign. text is the sum of the whole text.
func signOf(text [sha256.Size]byte, block int) string {
	sum := sha256.Sum256(binary.BigEndian.AppendUint64(text[:], uint64(block)))
	return ofBlock + hex.EncodeToString(sum[:8])
}

// shown is a text with local names as they are written.
func shown(s string) string {
	if !strings.Contains(s, ofBlock) {
		return s
	}
	return ofBlockRe.ReplaceAllString(s, "")
}

// Shown is the name of a var of a set as it is written: a local one has more behind it.
func Shown(name string) string { return shown(name) }

// word is a node that is only a word, where a local function has the same name.
func word(n *Node) *Node {
	if !strings.Contains(n.Text, ofBlock) {
		return n
	}
	out := *n
	out.Text = shown(n.Text)
	return &out
}

// blocks takes the place blocks apart. rules are those of the checker's place, and
// names all that the text gives a name to. main is where the rules outside of blocks
// go.
func (c *checker) blocks(list []*stmt, main *Place) (rules, names []*stmt) {
	global := map[string]bool{}
	for _, st := range list {
		if st.name != "" {
			global[st.name] = true
		}
		for _, u := range st.uses {
			global[u.Name] = true
		}
		for _, in := range st.body {
			if st.what == "place" && in.name != "" && !in.local {
				global[in.name] = true
			}
			for _, u := range in.uses {
				if !in.local {
					global[u.Name] = true
				}
			}
		}
	}
	n, sum := 0, sha256.Sum256([]byte(c.src))
	for _, st := range list {
		switch {
		case st.local:
			c.fail(errAt(token{pos: st.pos, end: st.end}, "local goes with a name in a place block, @place mitm { ... }: outside of one a name counts in the whole text"))
			fallthrough
		case st.name != "" || st.what == useWord:
			st.place = main
			names = append(names, st)
		case st.what != "place":
			if main == c.place {
				rules = append(rules, st)
			} else {
				c.elsewhere(st)
			}
			if st.what == "if" || st.what == sequence { // with a name in it, which is refused
				names = append(names, st)
			}
		default:
			n++
			c.placed = true
			c.locals(st.body, global, n, sum)
			for _, in := range st.body {
				named := in.name != "" || in.what == useWord
				if named || in.what == "if" || in.what == sequence {
					names = append(names, in)
				}
				if named {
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
	c.away = append(c.away, st.do...)
	for _, in := range slices.Concat(st.body, st.other) {
		c.elsewhere(in)
	}
}

// locals gives the local names of a block the sign of that block, where they are made
// and where they are used.
func (c *checker) locals(list []*stmt, global map[string]bool, block int, sum [sha256.Size]byte) {
	own := map[string]bool{}
	fns := map[string]bool{}     // of these, what a name without $ can mean
	brought := map[string]bool{} // of these, what a use line brings in: it can also start a rule
	for _, st := range list {
		if !st.local {
			continue
		}
		if global[st.name] { // twice in the block: names tells of it
			c.fail(errAt(token{pos: st.pos, end: st.end}, "there is already something called %s", st.name))
		}
		for _, u := range st.uses {
			if global[u.Name] {
				c.fail(errAt(u.tok, "there is already something called %s", u.Name))
			}
			own[u.Name], fns[u.Name], brought[u.Name] = true, true, true
		}
		if st.name != "" {
			own[st.name], fns[st.name] = true, fns[st.name] || st.what == "fn"
		}
	}
	if len(own) == 0 {
		return
	}
	sign := signOf(sum, block)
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
		case n.Op == OpRef, n.Op == OpFact && fns[n.Text]:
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
				for _, u := range st.uses {
					u.Name += sign
				}
			}
			node(st.target)
			for _, q := range st.parts {
				if node(q.cond); q.on != nil {
					if brought[q.on.name] {
						q.on.name += sign
					}
					node(q.on.of)
				}
			}
			for _, d := range st.do {
				if fns[d.Name] && !brought[d.Name] { // an extension has no actions
					d.Name += sign
				}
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
	o.saved, o.lone, o.rights = map[Error]bool{}, map[*Node]*Node{}, map[*Node]*Node{}
	return &o
}
