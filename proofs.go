package hiss

import (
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
}

// proof are the variables of a text, by their names.
type proof struct {
	vars map[string]*possible
	so   so // the same for those that ask whether a condition can hold
}

// maxProved is how many conditions are looked at to find the lines that never count, by
// their parts, maxWays how many ways several variables can be at once, and MaxWays how many of
// them are looked at for all rules together.
const maxProved, maxWays, MaxWays = 1 << 20, 1 << 12, 1 << 15

func (k *possible) add(v Value) (is bool) {
	if k.open || slices.ContainsFunc(k.list, func(w Value) bool { return v.Text == w.Text && v.Num == w.Num }) {
		return false
	}
	if k.list = append(k.list, v); len(k.list) > maxValues {
		k.open = true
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
			v.texts = append(v.texts, x.Text)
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
	return !n.Fills && n.Op != OpRef && n.Op != OpNot && n.m != nil && n.m.value.Kind != ""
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
	type from struct{ to, of string }
	var left []gives
	for _, r := range c.set.Rules {
		r.can = p
		for _, d := range r.Do {
			if d.Name == "set" && p.vars[d.Args[0].Value.Text] != nil {
				left = append(left, gives{r, d})
			}
		}
	}
	var same []from // set($v, $w)
	for work, more := maxProved, true; more; {
		more = false
		p.gather()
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
				same = append(same, from{name, to.Text})
			default:
				k.opens(c.set.Vars[name].Kind, g.r)
			}
			return true
		})
		for again := true; again; {
			again = false
			for _, x := range same {
				k, of := p.vars[x.to], p.vars[x.of]
				if of.open && k.opens(c.set.Vars[x.to].Kind, of.from) {
					again = true
				}
				for _, v := range of.list {
					if !of.open && k.add(v) {
						again = true
					}
				}
			}
			more = more || again
		}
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
	From *Rule  // gives it a value from outside, nil: no single one does
}

// Within are the names that stand in a text, or the name that n is.
func (n *Node) Within() (out []string) {
	if n == nil {
		return nil
	}
	if n.Op == OpRef {
		return []string{n.Text}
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

// Ways are all that these variables can be at once where both rules fit. not: that cannot
// be told. left is how many can still be looked at, for all pairs of rules.
func Ways(r, o *Rule, names []string, left *int) (out []map[string]Value, not *Unknown) {
	slices.Sort(names)
	names = slices.Compact(names)
	both := holding(r, o)
	if both.add(r.Target) || both.add(o.Target) {
		return nil, nil
	}
	out = []map[string]Value{{}}
	for _, name := range names {
		var k *possible
		for _, x := range []*Rule{r, o} {
			if k == nil && x.can != nil {
				k = x.can.vars[name]
			}
		}
		if k == nil || k.open {
			not = &Unknown{Name: "$" + name}
			if k != nil {
				not.From = k.from
			}
			return nil, not
		}
		var list []Value
		for _, v := range k.list {
			one := &possible{list: []Value{v}}
			is, _ := one.values()
			fits := true
			both.has(func(s *so) bool {
				w, had := s.can["$"+name]
				fits = !had || !is.and(w).none()
				return had
			})
			if fits {
				list = append(list, v)
			}
		}
		if *left -= len(out) * len(list); len(out)*len(list) > maxWays || *left < 0 {
			return nil, &Unknown{Name: "$" + name}
		}
		var next []map[string]Value
		for _, was := range out {
			for _, v := range list {
				now := map[string]Value{name: v}
				for k, v := range was {
					now[k] = v
				}
				next = append(next, now)
			}
		}
		out = next
	}
	// A long condition takes longer to look at, once for each way.
	if *left -= len(out) * ((size(r.Target) + size(o.Target)) / 16); *left < 0 && len(names) > 0 {
		return nil, &Unknown{Name: "$" + names[0]}
	}
	// Some can rule each other out, as in ($v == "a" and $w == "b") or $v == "c".
	return slices.DeleteFunc(out, func(way map[string]Value) bool {
		x := &so{deep: true, up: holding(r, o), can: map[string]values{}}
		for name, v := range way {
			x.can["$"+name], _ = (&possible{list: []Value{v}}).values()
		}
		return x.add(r.Target) || x.add(o.Target)
	}), nil
}
