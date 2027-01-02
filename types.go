package hiss

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Type is what a parameter takes, as it is written: text, text? (or nothing),
// text[] (one or more, with | between them, each by itself). A ? behind the name of
// the type says that an item can be none, the one at the end that the whole can be
// left out. site<> is one or more in an order, with else between them.
type Type struct {
	Name string // one of TypeNames
	None bool   // text?[]: an item can be none
	Many bool   // text[]
	Left bool   // text?, text[]?: it can be left out
	// Order: site<>, each is tried once those in front of it have failed.
	Order bool
}

func (t Type) String() string {
	s := t.Name
	if t.Many {
		if t.None {
			s += "?"
		}
		s += "[]"
	}
	if t.Order {
		s += "<>"
	}
	if t.Left {
		s += "?"
	}
	return s
}

// TypeNames are the types there are.
func TypeNames() []string { return strings.Split(typeNames, ", ") }

// ParseType reads a type, as of a parameter of a function.
func ParseType(s string) (Type, error) {
	s = strings.ReplaceAll(s, " ", "")
	if name, ok := strings.CutSuffix(s, "<>"); ok && samples[name] != nil {
		if name != "site" {
			return Type{}, fmt.Errorf("only site goes with <>: the one thing that is tried in an order is where redirect leads. For several write %s[]", name)
		}
		return Type{Name: name, Order: true}, nil
	}
	item, rest, many := strings.Cut(s, "[]")
	t := Type{Many: many}
	t.Name, t.Left = strings.CutSuffix(item, "?")
	if samples[t.Name] == nil {
		return Type{}, fmt.Errorf("there is no type %q: write one of %s, with ? for one that can be nothing and [] for several", s, typeNames)
	}
	if many {
		t.None = t.Left
		if t.Left = rest == "?"; rest != "" && rest != "?" {
			return Type{}, fmt.Errorf("there is no type %q: write one of %s, with ? for one that can be nothing and [] for several", s, typeNames)
		}
		if t.Name == "condition" {
			return Type{}, fmt.Errorf("several conditions are one, joined with or: write condition")
		}
	}
	return t, nil
}

var kindNames = map[Kind]string{Bool: "boolean", Long: "duration", Time: "time", Any: "value", Var: "variable"}

// Type is what it takes, in words of the language.
func (q Param) Type() string {
	name := strings.Join(q.Words, " | ")
	if name == "" {
		if name = kindNames[q.Kind]; name == "" {
			name = string(q.Kind)
		}
	}
	if q.Order {
		name = "site" // also addresses, see typed
	}
	return Type{Name: name, None: q.Several, Many: q.Several, Left: !q.Must, Order: q.Order}.String()
}

const (
	opSome Op = "|"    // "A"|"B" as an argument; gone once it is checked
	opNone Op = "none" // nothing, where something can be left out
)

// some reads what follows a value of an argument: |, and another one.
func (p *parser) some(n *Node) (*Node, error) {
	if !p.is("|") {
		return n, nil
	}
	if err := newer(p.old, p.cur()); err != nil {
		return nil, err
	}
	out := &Node{Op: opSome, Kids: []*Node{n}, tok: n.tok}
	for p.eat("|") {
		k, err := p.primary()
		if err != nil {
			return nil, err
		}
		if out.Kids = append(out.Kids, k); len(out.Kids) > maxGroup {
			return nil, errAt(n.tok, "the parentheses stand for more than %d names: write several lines", maxGroup)
		}
	}
	return out, nil
}

// inOrder reads what follows a value of an argument: else, and the next one.
func (p *parser) inOrder(n *Node) (*Node, error) {
	if !p.is("else") {
		return n, nil
	}
	if err := newer(p.old, p.cur()); err != nil {
		return nil, err
	}
	out := &Node{Op: OpElse, Kids: []*Node{n}, tok: n.tok}
	for p.eat("else") {
		k, err := p.primary()
		if err == nil {
			k, err = p.some(k)
		}
		if err != nil {
			return nil, err
		}
		out.Kids = append(out.Kids, k)
	}
	return out, nil
}

// maxElse is how many destinations a redirect can have.
const maxElse = 8

func notInOrder(n *Node) error {
	return errAt(n.tok, "else between two sites goes only where redirect leads, as in redirect(x.example else y.example)")
}

// ordered works out the items of x.example else $b.
func (c *checker) ordered(n *Node, in *scope, depth int) (*Node, error) {
	out := &Node{Op: OpElse, tok: n.tok, m: newMatcher(more{})}
	for _, k := range n.Kids {
		v, err := c.expandValue(k, in, depth)
		switch {
		case err != nil:
			return nil, err
		case v.Op == OpElse:
			out.Kids = append(out.Kids, v.Kids...)
		case isNone(v, Text):
			return nil, errAt(k.tok, "none is no site: leave it out, with its else")
		default:
			out.Kids = append(out.Kids, v)
		}
		if len(out.Kids) > maxElse && !c.trying {
			return nil, errAt(n.tok, "redirect takes up to %d destinations", maxElse)
		}
	}
	return out, c.grow(len(out.Kids), n.tok)
}

// isNone: the word none, or what a parameter without a value stands for. Where any
// value can go, none is a word like others.
func isNone(n *Node, k Kind) bool {
	return n.Op == opNone || k != Any && (n.Op == OpFact || n.Op == OpWord) && n.Text == "none" && len(n.Args) == 0
}

// items are the values of a collection; one value is not a collection. Of too many
// not all are told.
func items(n *Node) (out []*Node, ok bool) {
	switch n.Op {
	case opSome:
		return n.Kids, true
	case OpOr:
		ok = sitesOf(n, &out)
		return out, ok
	}
	return nil, false
}

// sitesOf are the sites that or joins; false: there is something else in it.
func sitesOf(n *Node, out *[]*Node) bool {
	for _, k := range n.Kids {
		switch {
		case len(*out) > maxGroup:
			return true
		case k.Op == OpSite || k.Op == OpAddr || k.Op == OpNet:
			*out = append(*out, k)
		case k.Op != OpOr && k.Op != opSome || !sitesOf(k, out):
			return false
		}
	}
	return true
}

// collect works out the items of "A"|$b. Those that are none are left out.
func (c *checker) collect(n *Node, in *scope, depth int) (*Node, error) {
	out := &Node{Op: opSome, tok: n.tok, late: n.late, m: newMatcher(more{})} // late: an item was none
	for _, k := range n.Kids {
		v, err := c.expandValue(k, in, depth)
		if err != nil {
			return nil, err
		}
		if isNone(v, Text) {
			out.late = true
			continue
		}
		if more, ok := items(v); ok {
			out.Kids, out.late = append(out.Kids, more...), out.late || v.Op == opSome && v.late
		} else {
			out.Kids = append(out.Kids, v)
		}
	}
	if len(out.Kids) > maxGroup {
		return nil, errAt(n.tok, "the parentheses stand for more than %d names: write several lines", maxGroup)
	}
	if len(out.Kids) == 0 {
		return &Node{Op: opNone, Text: "none", tok: n.tok, m: newMatcher(more{})}, nil
	}
	return out, c.grow(len(out.Kids), n.tok)
}

// asOr is a collection of sites in the place of a condition.
func asOr(n *Node) (*Node, error) {
	if n.Op == opNone {
		return nil, errAt(n.tok, "this is none: nothing can be asked for or done with it")
	}
	if slices.ContainsFunc(n.Kids, func(k *Node) bool { return k.Op != OpSite && k.Op != OpAddr && k.Op != OpNet }) {
		return nil, errAt(n.tok, "a site or a condition goes here, not a value")
	}
	if len(n.Kids) == 1 {
		return n.Kids[0], nil
	}
	return &Node{Op: OpOr, Kids: n.Kids, tok: n.tok, m: newMatcher(more{})}, nil
}

// distribute makes one fact of each item: network("A"|"B") is network("A") or
// network("B").
func (c *checker) distribute(n *Node, f *Fact, given []Arg) (*Node, error) {
	to, err := pair(n.Text, f.Params, given)
	if err != nil {
		return nil, err
	}
	all := [][]Arg{nil}
	for i, a := range given {
		of := []*Node{a.Value}
		if many, ok := items(a.Value); ok && to[i].Several {
			of = many
		}
		if len(of) > 1 {
			if err := newer(c.old, a.Value.tok); err != nil {
				return nil, err
			}
		}
		if len(all)*len(of) > maxGroup {
			return nil, errAt(a.Value.tok, "the parentheses stand for more than %d names: write several lines", maxGroup)
		}
		var next [][]Arg
		for _, have := range all {
			for _, v := range of {
				next = append(next, append(slices.Clone(have), Arg{Name: a.Name, Value: v}))
			}
		}
		all = next
	}
	if err := c.grow((len(all)-1)*len(given), n.tok); err != nil {
		return nil, err
	}
	out := &Node{Op: OpOr, tok: n.tok, m: newMatcher(more{})}
	for _, args := range all {
		x := &Node{Op: OpFact, Text: n.Text, tok: n.tok, m: newMatcher(more{fact: f})}
		if x.Args, err = c.args(n.Text, f.Params, args, n.tok, true); err != nil {
			return nil, err
		}
		out.Kids = append(out.Kids, x)
	}
	if len(out.Kids) == 1 {
		return out.Kids[0], nil
	}
	return out, nil
}

// share calls a function once for each of several values: f("A"|"B") is f("A") or
// f("B"), whatever it does with them.
func (c *checker) share(n *Node, fn *stmt, in *scope, depth int) (*Node, error) {
	calls := []*scope{in}
	for _, p := range fn.params {
		of, ok := items(in.vals[p.name])
		if !ok || !p.typ.Many {
			continue
		}
		if len(calls)*len(of) > maxGroup {
			return nil, errAt(n.tok, "the parentheses stand for more than %d names: write several lines", maxGroup)
		}
		var next []*scope
		for _, have := range calls {
			for _, v := range of {
				one := &scope{up: have.up, vals: maps.Clone(have.vals)}
				one.vals[p.name] = v
				next = append(next, one)
			}
		}
		calls = next
	}
	if len(calls) == 1 {
		return c.expand(fn.target, calls[0], depth+1)
	}
	out := &Node{Op: OpOr, tok: n.tok, m: newMatcher(more{asks: true})}
	for _, one := range calls {
		k, err := c.expand(fn.target, one, depth+1)
		if err != nil {
			return nil, err
		}
		out.m.asks = out.m.asks && (k.Op == OpCall || k.m.asks)
		out.Kids = append(out.Kids, k)
	}
	return out, nil
}
