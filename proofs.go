package hiss

import (
	"fmt"
	"slices"
	"strings"
)

// Snake does not guess what a variable is: it looks for a proof. A var is what it starts
// with, or what a set(...) of its text gives it. If all of that is written there, these are
// its values, and a line that asks for another one never counts. A set(...) on a line that
// never counts gives it nothing, so its value is none of them.

// possible is what a variable can be.
type possible struct {
	list []Value
	// open: it can be anything. from is the rule that gives it something from outside, as a
	// part of the request; nil: no single one of this place does.
	open bool
	from *Rule
	much bool // it is open because there was too much to look at
}

// proof are the variables of a text, by their names.
type proof struct {
	vars map[string]*possible
	so   so // the same for those that ask whether a condition can hold
}

// maxProved is how much is looked at to find what the variables can be, maxWays how many
// ways several variables can be at once, and maxAllWays how many of them are looked at for
// all rules together.
const maxProved, maxWays, maxAllWays = 1 << 20, 1 << 12, 1 << 18

func (k *possible) add(v Value) (is bool) {
	if k.open || slices.ContainsFunc(k.list, func(w Value) bool { return v.Text == w.Text && v.Num == w.Num }) {
		return false
	}
	if k.list = append(k.list, v); len(k.list) > maxValues {
		k.open, k.much, k.list = true, true, nil
	}
	return true
}

// opens: the variable can be anything, by this rule. One that is yes or no can be both.
func (k *possible) opens(kind Kind, r *Rule) (is bool) {
	if kind == Bool {
		is = k.add(Yes(true))
		return k.add(Yes(false)) || is
	}
	is = !k.open
	if k.open = true; is {
		k.from = r
	}
	return is
}

// values are those of a variable as conditions compare them. ok false: it can be anything.
func (k *possible) values() (v values, ok bool) {
	for _, x := range k.list {
		if v.number = x.Kind != Text && x.Kind != Word; v.number {
			v.spans = append(v.spans, [2]float64{x.Num, x.Num})
		} else {
			v.texts, v.exact = append(v.texts, x.Text), true
		}
	}
	return v, !k.open
}

// gather has so say what the variables can be.
func (p *proof) gather() {
	p.so = so{deep: true, can: map[string]values{}}
	for name, k := range p.vars {
		if v, ok := k.values(); ok {
			p.so.can["$"+name] = v
		}
	}
}

// holding is where the conditions of these rules are looked at: it knows their variables.
func holding(rules ...*Rule) *so {
	var s *so
	var had []*proof
	for _, r := range rules {
		if r.can != nil && !slices.Contains(had, r.can) {
			had = append(had, r.can)
			s = &so{up: s, deep: true, can: r.can.so.can}
		}
	}
	return &so{up: s, deep: true}
}

// fixed is a value that is written in the text, or what a name there stands for.
func (n *Node) fixed() bool {
	return !n.Fills && n.Op != OpRef && n.Op != OpNot && n.Op != OpCalc && n.m != nil && n.m.value.Kind != ""
}

// prove finds out what the variables of the text can be. It begins with what they start
// with, and adds what the lines give them that can count then, until there is no more.
func (c *checker) prove() {
	if c.old {
		return
	}
	p := &proof{vars: map[string]*possible{}}
	c.set.can = p
	for name, v := range c.set.Vars {
		p.vars[name] = &possible{list: []Value{v}}
	}
	for _, d := range c.away {
		c.given(p, d)
	}
	type gives struct {
		r  *Rule
		do *Do
	}
	var left []gives
	for _, r := range c.set.Rules {
		r.can = p
		for _, d := range r.Do {
			if d.Name == "set" && p.vars[d.Args[0].Value.Text] != nil {
				left = append(left, gives{r, d})
			}
		}
	}
	work := maxProved
	goes := map[string][]string{} // by set($v, $w) from $w to $v
	// hand gives on what a variable got to those that are set to it.
	hand := func(name string) {
		for todo := []string{name}; len(todo) > 0; todo = todo[1:] {
			of := p.vars[todo[0]]
			for _, to := range goes[todo[0]] {
				k, is := p.vars[to], false
				if work < 0 && !of.open {
					is = k.opens(c.set.Vars[to].Kind, nil)
					k.much = k.open
				} else if of.open && !k.open {
					is = k.opens(c.set.Vars[to].Kind, of.from)
					k.much = k.open && of.much
				} else if !k.open {
					for _, v := range of.list {
						work -= 1 + len(k.list)/8
						is = k.add(v) || is
					}
				}
				if is {
					todo = append(todo, to)
				}
			}
		}
	}
	for more := true; more; {
		more = false
		p.gather()
		for _, k := range p.vars {
			work -= 1 + len(k.list)
		}
		left = slices.DeleteFunc(left, func(g gives) bool {
			if work -= size(g.r.Target); work > 0 && holding(g.r).add(g.r.Target) {
				return false
			}
			more = true
			name, to := g.do.Args[0].Value.Text, g.do.Args[1].Value
			switch k := p.vars[name]; {
			case to.fixed():
				k.add(to.m.value)
			case to.Op == OpRef && p.vars[to.Text] != nil:
				if !slices.Contains(goes[to.Text], name) {
					goes[to.Text] = append(goes[to.Text], name)
				}
				hand(to.Text)
			default:
				k.opens(c.set.Vars[name].Kind, g.r)
			}
			hand(name)
			return true
		})
	}
}

// given adds what a line of the other place gives a variable. Whether that line ever
// counts is not looked at here.
func (c *checker) given(p *proof, d *Do) {
	if fn := c.fns[d.Name]; fn != nil {
		for _, x := range fn.do {
			if x.Name == "set" {
				c.given(p, x)
			}
		}
		return
	}
	if d.Name != "set" || len(d.Args) < 2 {
		return
	}
	name, to := d.Args[0].Value, d.Args[1].Value
	for i, a := range d.Args {
		switch {
		case a.Name == "to":
			to = a.Value
		case a.Name == "var" && i > 0:
			name, to = a.Value, d.Args[0].Value
		}
	}
	k := p.vars[name.Text]
	if name.Op != OpRef || k == nil {
		return
	}
	if n, err := c.expandValue(to, c.consts, 0); err == nil && !n.Fills && n.Op != OpRef && n.Op != OpNot {
		if v, err := c.value(n, nil); err == nil && v.Kind == c.set.Vars[name.Text].Kind {
			k.add(v)
			return
		}
	}
	k.opens(c.set.Vars[name.Text].Kind, nil)
}

// Can reports whether a variable can have this value: what it was set to before the text
// was changed may be none of those that it has now.
func (s *Set) Can(name string, v Value) bool {
	if s.can == nil || s.can.vars[name] == nil {
		return true
	}
	k := s.can.vars[name]
	return k.open || slices.ContainsFunc(k.list, func(w Value) bool { return v.Text == w.Text && v.Num == w.Num })
}

// Unknown says why it is not known what a text with a name in it is.
type Unknown struct {
	Name string // as it is written, with $
	From *Rule  // gives it a value that is known only later, nil: no single one does
	Much bool   // there is too much that it can be
}

// Within are the names that stand in a text, or the name that n is.
func (n *Node) Within() (out []string) {
	if n == nil {
		return nil
	}
	if n.Op == OpRef {
		return []string{n.Text}
	}
	if n.Op == OpCalc {
		for _, k := range n.Kids {
			out = append(out, k.Within()...)
		}
		return out
	}
	if n.Fills {
		for _, m := range insideRe.FindAllString(n.Text, -1) {
			if m != "$$" {
				out = append(out, strings.Trim(m, "${}"))
			}
		}
	}
	return out
}

// Ways finds what the names in two texts can be at once. What was asked once is known.
type Ways struct {
	left    int
	sets    []names
	numbers map[string]int // of sets
	targets map[target]int
	of      map[*Rule]int // the number of its target
	had     map[[4]int]*way
	vars    map[*possible]int // the number of a variable
}

// picked is one value of a variable, by its place in the list: a value can be long.
type picked struct {
	of *possible
	at int
}

func (p picked) value() Value { return p.of.list[p.at] }

// names are some that stand in a text, and what they are in each way that was found.
type names struct {
	names   []string
	ways    []map[string]Value
	numbers map[string]int // of ways
}

// target is when a rule fits, and what is known of the variables there.
type target struct {
	key string
	can *proof
}

type way struct {
	both [][2]int
	not  *Unknown
}

func NewWays() *Ways {
	w := &Ways{left: maxAllWays, numbers: map[string]int{}, targets: map[target]int{}, of: map[*Rule]int{}, had: map[[4]int]*way{}, vars: map[*possible]int{}}
	w.Names(nil)
	return w
}

// Names gives some names a number. That of none is 0.
func (w *Ways) Names(list []string) int {
	list = slices.Compact(slices.Sorted(slices.Values(list)))
	k := strings.Join(list, " ")
	n, had := w.numbers[k]
	if !had {
		n = len(w.sets)
		w.numbers[k] = n
		w.sets = append(w.sets, names{names: list, numbers: map[string]int{}})
	}
	return n
}

// Values are what the names with this number are in one way.
func (w *Ways) Values(names, way int) map[string]Value { return w.sets[names].ways[way] }

// Much says that there is too much to look at for these names.
func (w *Ways) Much(a, b int) *Unknown {
	for _, n := range []int{a, b} {
		if list := w.sets[n].names; len(list) > 0 {
			return &Unknown{Name: "$" + list[0], Much: true}
		}
	}
	return nil
}

func (w *Ways) target(r *Rule) int {
	n, had := w.of[r]
	if !had {
		k := target{key(r.Target), r.can}
		if n, had = w.targets[k]; !had {
			n = len(w.targets)
			w.targets[k] = n
		}
		w.of[r] = n
	}
	return n
}

// Both are all ways in which the names a and b can be at once where both rules fit, by
// their numbers for Values. not: that cannot be told.
func (w *Ways) Both(r, o *Rule, a, b int) (both [][2]int, not *Unknown) {
	k := [4]int{w.target(r), w.target(o), a, b}
	x := w.had[k]
	if x == nil {
		if w.left < 0 {
			return nil, w.Much(a, b)
		}
		x = &way{}
		var list []map[string]picked
		if list, x.not = w.find(r, o, slices.Concat(w.sets[a].names, w.sets[b].names)); x.not != nil && x.not.Much {
			x.not = w.Much(a, b)
		}
		had := map[[2]int]bool{}
		for _, v := range list {
			if p := [2]int{w.number(a, v), w.number(b, v)}; !had[p] {
				had[p] = true
				x.both = append(x.both, p)
			}
		}
		w.had[k] = x
	}
	return x.both, x.not
}

// number is that of a way for these names alone.
func (w *Ways) number(names int, way map[string]picked) int {
	s, k := &w.sets[names], []byte(nil)
	for _, name := range s.names {
		p := way[name]
		of, had := w.vars[p.of]
		if !had {
			of = len(w.vars)
			w.vars[p.of] = of
		}
		k = fmt.Appendf(k, "%d.%d ", of, p.at)
	}
	n, had := s.numbers[string(k)]
	if !had {
		own := make(map[string]Value, len(s.names))
		for _, name := range s.names {
			own[name] = way[name].value()
		}
		n = len(s.ways)
		s.numbers[string(k)] = n
		s.ways = append(s.ways, own)
	}
	return n
}

func (w *Ways) find(r, o *Rule, list []string) (out []map[string]picked, not *Unknown) {
	slices.Sort(list)
	list = slices.Compact(list)
	cost := 1 + (size(r.Target)+size(o.Target))/4
	w.left -= cost
	both := holding(r, o)
	if both.add(r.Target) || both.add(o.Target) {
		return nil, nil
	}
	var all []*possible
	for _, name := range list {
		var k *possible
		for _, x := range []*Rule{r, o} {
			if k == nil && x.can != nil {
				k = x.can.vars[name]
			}
		}
		if k == nil || k.open {
			not = &Unknown{Name: "$" + name}
			if k != nil {
				not.From, not.Much = k.from, k.much
			}
			return nil, not
		}
		all = append(all, k)
	}
	out = []map[string]picked{{}}
	asked := false // a condition asks for one of them
	for i, name := range list {
		var fit []picked
		for at, v := range all[i].list {
			one := &possible{list: []Value{v}}
			is, _ := one.values()
			fits := true
			both.has(func(s *so) bool {
				w, had := s.can["$"+name]
				fits = !had || !is.and(w).none()
				return had
			})
			if fits {
				fit = append(fit, picked{all[i], at})
			}
		}
		asked = asked || mentions(r.Target, name) || mentions(o.Target, name)
		if w.left -= len(out) * len(fit); len(out)*len(fit) > maxWays || w.left < 0 {
			return nil, &Unknown{Much: true}
		}
		var next []map[string]picked
		for _, was := range out {
			for _, v := range fit {
				now := map[string]picked{name: v}
				for k, v := range was {
					now[k] = v
				}
				next = append(next, now)
			}
		}
		out = next
	}
	if !asked {
		return out, nil
	}
	if w.left -= len(out) * cost; w.left < 0 {
		return nil, &Unknown{Much: true}
	}
	// Some can rule each other out, as in ($v == "a" and $w == "b") or $v == "c".
	return slices.DeleteFunc(out, func(way map[string]picked) bool {
		x := &so{deep: true, up: holding(r, o), can: map[string]values{}}
		for name, v := range way {
			x.can["$"+name], _ = (&possible{list: []Value{v.value()}}).values()
		}
		return x.add(r.Target) || x.add(o.Target)
	}), nil
}

// mentions: the name stands somewhere in n.
func mentions(n *Node, name string) bool {
	return slices.Contains(n.Within(), name) || slices.ContainsFunc(n.Kids, func(k *Node) bool { return mentions(k, name) })
}
