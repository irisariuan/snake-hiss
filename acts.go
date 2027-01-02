package hiss

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"slices"
	"strings"
)

// An action on other sites than the one that started the rule:
//
//	a.example -> route(b.example, for: renewed 10m)
//
// is these rules, with a variable of its own:
//
//	a.example               -> set($x, true, for: renewed 10m)
//	b.example and $x        -> route
//
// What started the rule does not wait for the variable. With ^^ the first line has the action
// too, and where b.example can be what started it, there is also
//
//	a.example and b.example -> route
const (
	opTrigger Op = "^" // ^ or ^^

	triggerSite  = "^"  // the one site that started the rule
	triggerSites = "^^" // all that its trigger names
	sitesWord    = "sites"
)

// onSites is the parameter for the sites of an action. named: it has to be written as
// sites: b.example, as something else stands first there.
func onSites(named bool) Param {
	return Param{Name: sitesWord, Doc: "what it is done to: ^ is the site that started the rule, and goes without saying; ^^ is all that the trigger names", Kind: Target, Several: true, Named: named, New22: true}
}

// forSites is the for: of an action that only takes one together with other sites.
var forSites = Param{Name: "for", Doc: "with other sites: how long it holds, and from when", Kind: Life, Named: true, New22: true}

// params are those of an action that a version of the text has.
func (c *checker) params(a *Action) []Param {
	if !c.pre22 {
		return a.Params
	}
	return before22s(a.Params)
}

// started begins the name of the variable of such a line. It is named by what the line says,
// so it keeps its value when other lines are changed.
const started = "started" + ofBlock + "^"

var aboutTrigger = map[string]string{triggerSite: "the site that started the rule", triggerSites: "all sites that the trigger names"}

func before22s(list []Param) []Param {
	return slices.DeleteFunc(slices.Clone(list), func(q Param) bool { return q.New22 })
}

// toOthers: in the arguments written so far are other sites than ^.
func toOthers(used string) bool {
	_, at, ok := strings.Cut(used, sitesWord+":")
	if !ok {
		at = strings.TrimPrefix(used, "(")
		if name, _, named := strings.Cut(at, ":"); named && nameRe.MatchString(strings.TrimSpace(name)) {
			return false
		}
	}
	at, _, _ = strings.Cut(at, ",")
	return strings.Trim(at, " ^") != "" || strings.Contains(at, triggerSites)
}

// onOthers takes the sites out of the actions of r: what is for other sites becomes
// a set(...) here, and lines of their own in c.others.
func (c *checker) onOthers(r *Rule, whole []*Do) (out []*Do, err error) {
	c.others = nil
	if c.pre22 {
		return whole, nil
	}
	var prio *Do
	for _, d := range whole {
		if d.Name == prioritize {
			prio = d
		}
	}
	for _, d := range whole {
		a := c.action(d.Name)
		if a == nil || d.Name == cutWord || !slices.ContainsFunc(a.Params, func(q Param) bool { return q.Name == sitesWord }) {
			out = append(out, d)
			continue
		}
		to, err := pair(d.Name, a.Params, d.Args)
		if err != nil {
			return nil, err
		}
		var sites, time *Node
		var rest []Arg
		for i, x := range d.Args {
			switch {
			case x.Name == "" && to[i].Kind == Word && (isSite(x.Value) || x.Value.Op == opTrigger || x.Value.Op == opSome):
				return nil, errAt(x.Value.tok, "%s: the sites that it is done to go behind sites:, as in sites: b.example", d.Name)
			case to[i].Name == sitesWord:
				sites = x.Value
			case to[i].Name == "for":
				if time = x.Value; !outlasts(a) {
					continue
				}
				fallthrough
			default:
				x.Name = to[i].Name
				rest = append(rest, x)
			}
		}
		own, all := sites == nil || isNone(sites, Target), false
		var named *Node
		if !own {
			if own, all, named, err = c.sitesOf(r, sites); err != nil {
				return nil, err
			}
		}
		if named == nil && !all && time != nil && !isNone(time, Life) && !outlasts(a) {
			if _, err := c.args(d.Name, a.Params, rest, d.tok, false); err != nil {
				return nil, err
			}
			return nil, errAt(time.tok, "%s holds for its own site as long as the rule fits: for: goes with other sites, as in sites: b.example", d.Name)
		}
		mine := *d
		mine.Args = rest
		if named == nil && !(all && r.Target == nil) {
			out = append(out, &mine)
			continue
		}
		switch {
		case r.Apps:
			return nil, errAt(sites.tok, "here stand only rules for an app: what is done to other sites goes into @place policy { ... }")
		case d.then || d.After != nil || slices.ContainsFunc(whole, func(o *Do) bool { return o.After == d }):
			return nil, errAt(d.tok, "what is for other sites begins with their next connection: write a comma in place of then")
		case time == nil || isNone(time, Life):
			return nil, errAt(sites.tok, "this is not only the site that started the rule, so say how long it holds, as in for: renewed 10m. For as long as another site is connected write connected(b.example) and a.example -> ...")
		}
		life, err := c.expandValue(time, c.consts, 0)
		if err == nil {
			if v, err := c.value(life, nil); err == nil && v.Kind == Life && v.Text == Idle {
				return nil, errAt(time.tok, "idle waits until no connection to its own site is open: for other sites write renewed or fixed")
			}
			life, err = c.lasting("set", life, time)
		}
		if err != nil {
			return nil, err
		}
		if x := slices.IndexFunc(rest, func(x Arg) bool { return x.Name == "share" && !isNone(x.Value, Any) }); x >= 0 {
			return nil, errAt(rest[x].Value.tok, "share: goes with the site that started the rule: for other sites it holds for the device that started it")
		}
		if r.Target == nil { // a fn by itself
			out = append(out, &mine)
			continue
		}
		rest = slices.DeleteFunc(slices.Clone(rest), func(x Arg) bool { return x.Name == "for" || x.Name == "share" })
		then := []*Do{{Name: d.Name, Args: rest, tok: d.tok, end: d.end}}
		if prio != nil {
			then = append(then, prio)
		}
		if at := slices.IndexFunc(whole, func(o *Do) bool { return o != d && o.Name != prioritize }); d.Name == exclude && at >= 0 {
			return nil, errAt(d.tok, "exclude leaves this to others, so nothing else is done in its line: only prioritize goes with it")
		}
		if all && !own && r.Trigger == c.place.Triggers[0].Name { // the first one does not wait for what is set
			own, mine.Args = true, rest
		}
		sum := sha256.Sum256([]byte(r.Trigger + key(r.Target) + d.Name + key(named) + key(life)))
		name := started + hex.EncodeToString(sum[:8])
		c.set.Vars[name] = Yes(false)
		is := &Node{Op: OpRef, Text: name, tok: d.tok}
		out = append(out, &Do{Name: "set", tok: d.tok, Args: []Arg{{Name: "var", Value: is}, {Name: "to", Value: &Node{Op: OpFact, Text: "true", tok: d.tok}}, {Name: "for", Value: life}}})
		c.others = append(c.others, other{named, is, then})
		r.past = d.Name == exclude
		if own && r.past { // in a line of its own
			c.others = append(c.others, other{nil, r.Target, then})
		} else if own {
			out = append(out, &mine)
		} else if r.Trigger == c.place.Triggers[0].Name && !(&so{}).add(both(r.Target, named)) {
			at := named
			if size(r.Target)*size(named) < maxWithin && within(r.Target, named) {
				at = nil
			}
			c.others = append(c.others, other{at, r.Target, then})
		}
	}
	return out, nil
}

// cuts is what cut(...) is given. Nothing: only the site that started the rule.
func (c *checker) cuts(r *Rule, d *Do) ([]Arg, error) {
	if _, err := pair(d.Name, c.action(d.Name).Params, d.Args); err != nil {
		return nil, err
	}
	own, every, named := true, false, (*Node)(nil)
	at := d.tok
	if len(d.Args) > 0 && !isNone(d.Args[0].Value, Target) {
		var err error
		at = d.Args[0].Value.tok
		if own, every, named, err = c.sitesOf(r, d.Args[0].Value); err != nil {
			return nil, err
		}
	}
	if t := c.startOf(r); (own || every) && r.Trigger != "" && t != nil && (t.Of == Text || t.Of == Time) {
		return nil, errAt(at, "on %s there is no site that started the rule: say which connections end, as in cut(a.example), or cut(**) for all sites", t.Name)
	}
	if named == nil {
		return nil, nil
	}
	if r.Apps {
		return nil, errAt(at, "here stand only rules for an app: what is done to other sites goes into @place policy { ... }")
	}
	if own {
		named = &Node{Op: OpOr, any: true, Kids: []*Node{{Op: opTrigger, Text: triggerSite, tok: at, m: newMatcher(more{})}, named}, tok: at, m: newMatcher(more{})}
	}
	return []Arg{{Name: sitesWord, Value: named, first: true}}, nil
}

// Ends reports whether cut(...) ends a connection with these names, to this address. by are
// the names of what started the rule, the site itself first, and addr is its address, which counts
// where it has no name.
func (s *Set) Ends(do *Do, by []string, addr netip.Addr, c *Case) bool {
	sites := do.Arg(sitesWord)
	own := sites == nil
	if !own && sites.Op == OpOr && sites.Kids[0].Op == opTrigger {
		own, sites = true, sites.Kids[1]
	}
	if own && len(by) == 0 && addr.IsValid() && addr == c.Addr {
		return true
	}
	if own && len(by) > 0 && slices.ContainsFunc(c.Names, func(n string) bool { return strings.EqualFold(n, by[0]) }) {
		return true
	}
	return sites != nil && s.Fits(&Rule{Target: sites}, c) == YesSure
}

// outlasts: the action can hold for its own site too, after the rule.
func outlasts(a *Action) bool {
	return slices.ContainsFunc(a.Params, func(q Param) bool { return q.Name == "share" })
}

// other is a line that an action on other sites makes.
type other struct {
	sites, when *Node
	do          []*Do
}

// maxWithin is how many pairs within looks at.
const maxWithin = 1 << 18

// within: what fits a fits b too. false: that is not certain.
func within(a, b *Node) bool {
	in := func(k *Node) bool { return within(k, b) }
	switch {
	case key(a) == key(b):
		return true
	case a.Op == OpOr:
		return !slices.ContainsFunc(a.Kids, func(k *Node) bool { return !in(k) })
	case b.Op == OpOr && slices.ContainsFunc(b.Kids, func(k *Node) bool { return within(a, k) }):
		return true
	}
	return a.Op == OpAnd && slices.ContainsFunc(a.Kids, in)
}

// rulesFor makes the rules for the other sites of the line.
func (c *checker) rulesFor(st *stmt) (out []*Rule, err error) {
	for _, o := range c.others {
		line := &stmt{what: "rule", do: o.do, pos: st.pos, end: st.end}
		x, err := c.rule(line, part{cond: both(o.sites, o.when), tok: o.do[0].tok, end: st.end}, nil, nil)
		if err != nil {
			return nil, err
		}
		x.Apps, x.made = st.apps, true
		out = append(out, x)
	}
	return out, nil
}

// sitesOf reads the sites of an action. own: the site that started the rule is one of
// them. every: ^^ is. named are the others; nil: there are none.
func (c *checker) sitesOf(r *Rule, n *Node) (own, every bool, named *Node, err error) {
	var all []*Node
	var in func(n *Node) error
	in = func(n *Node) error {
		switch {
		case n.Op == opSome:
			for _, k := range n.Kids {
				if err := in(k); err != nil {
					return err
				}
			}
		case n.Op == opTrigger && n.Text == triggerSite:
			own = true
		case n.Op == opTrigger:
			if every = true; r.Target == nil {
				return nil
			}
			list := triggered(c.starting)
			if len(list) == 0 {
				return errAt(n.tok, "the trigger names no site, so ^^ stands for none: ^ is the one that started the rule")
			}
			all = append(all, list...)
		default:
			x, err := c.expand(n, c.consts, 0)
			if err != nil {
				return err
			}
			if !only(x, true) {
				return errAt(n.tok, "here go the sites that it is done to, with | between them")
			}
			all = append(all, x)
		}
		return nil
	}
	if err := in(n); err != nil || len(all) == 0 {
		return own, every, nil, err
	}
	if len(all) == 1 {
		return own, every, all[0], nil
	}
	return own, every, &Node{Op: OpOr, any: true, Kids: all, tok: n.tok, m: newMatcher(more{})}, nil
}

// triggered are the sites that a trigger names. What it leaves out with not is none of
// them.
func triggered(n *Node) (out []*Node) {
	if n == nil {
		return nil
	}
	x, names := narrowed(n)
	if names {
		return []*Node{x}
	}
	if n.Op == OpAnd || n.Op == OpOr {
		for _, k := range n.Kids {
			out = append(out, triggered(k)...)
		}
	}
	if x != nil && n.Op == OpAnd && len(out) > 0 { // what is left out stays so
		if len(out) > 1 {
			out = []*Node{{Op: OpOr, any: true, Kids: out, tok: n.tok, m: newMatcher(more{})}}
		}
		out = []*Node{{Op: OpAnd, Kids: []*Node{out[0], x}, tok: n.tok, m: newMatcher(more{})}}
	}
	return out
}

// narrowed is what n says of sites alone: each site that fits n fits it too. nil: n can fit
// any. names: it names some, and does not only leave others out.
func narrowed(n *Node) (sites *Node, names bool) {
	switch n.Op {
	case OpSite, OpAddr, OpNet:
		return n, true
	case OpNot:
		if only(n, true) {
			return n, false
		}
		if of := n.Kids[0]; of.Op == OpOr { // not (a or b) is not a and not b
			out := &Node{Op: OpAnd, tok: n.tok, m: newMatcher(more{})}
			for _, k := range of.Kids {
				out.Kids = append(out.Kids, &Node{Op: OpNot, Kids: []*Node{k}, tok: k.tok, m: newMatcher(more{})})
			}
			sites, _ = narrowed(out)
			return sites, false
		}
		return nil, false
	case OpAnd, OpOr:
	default:
		return nil, false
	}
	var kids []*Node
	all := n.Op == OpOr
	for _, k := range n.Kids {
		x, is := narrowed(k)
		switch {
		case x == nil && n.Op == OpOr:
			return nil, false
		case x == nil:
			continue
		}
		if kids = append(kids, x); n.Op == OpOr {
			all = all && is
		} else {
			all = all || is
		}
	}
	switch len(kids) {
	case 0:
		return nil, false
	case 1:
		return kids[0], all
	}
	return &Node{Op: n.Op, any: n.any, Kids: kids, tok: n.tok, m: newMatcher(more{})}, all
}
