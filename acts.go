package hiss

import (
	"crypto/sha256"
	"encoding/hex"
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
// What started the rule does not wait for the variable: where it can be one of the sites
// itself, as in (a|b) -> route(^^, ...), there is also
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
func (c *checker) onOthers(r *Rule, all []*Do) (out []*Do, err error) {
	c.others = nil
	if c.pre22 {
		return all, nil
	}
	var prio *Do
	for _, d := range all {
		if d.Name == prioritize {
			prio = d
		}
	}
	for _, d := range all {
		a := c.action(d.Name)
		if a == nil || !slices.ContainsFunc(a.Params, func(q Param) bool { return q.Name == sitesWord }) {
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
		own := sites == nil
		if own && time != nil && !isNone(time, Life) && !outlasts(a) {
			if _, err := c.args(d.Name, a.Params, rest, d.tok, false); err != nil {
				return nil, err
			}
			return nil, errAt(time.tok, "%s holds for its own site as long as the rule fits: for: goes with other sites, as in sites: b.example", d.Name)
		}
		var named *Node
		if !own {
			if own, named, err = c.sitesOf(r, sites); err != nil {
				return nil, err
			}
		}
		mine := *d
		mine.Args = rest
		if named == nil {
			out = append(out, &mine)
			continue
		}
		switch {
		case r.Apps:
			return nil, errAt(sites.tok, "here stand only rules for an app: what is done to other sites goes into @place policy { ... }")
		case d.then || d.After != nil || slices.ContainsFunc(all, func(o *Do) bool { return o.After == d }):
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
		sum := sha256.Sum256([]byte(r.Trigger + key(r.Target) + d.Name + key(named) + key(life)))
		name := started + hex.EncodeToString(sum[:8])
		c.set.Vars[name] = Yes(false)
		is := &Node{Op: OpRef, Text: name, tok: d.tok}
		out = append(out, &Do{Name: "set", tok: d.tok, Args: []Arg{{Name: "var", Value: is}, {Name: "to", Value: &Node{Op: OpFact, Text: "true", tok: d.tok}}, {Name: "for", Value: life}}})
		c.others = append(c.others, other{named, is, then})
		if own && d.Name == exclude { // in a line of its own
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
// them. named are the others; nil: there are none.
func (c *checker) sitesOf(r *Rule, n *Node) (own bool, named *Node, err error) {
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
			if r.Target == nil {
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
		return own, nil, err
	}
	if len(all) == 1 {
		return own, all[0], nil
	}
	return own, &Node{Op: OpOr, any: true, Kids: all, tok: n.tok, m: newMatcher(more{})}, nil
}

// triggered are the sites that a trigger names. What it leaves out with not is none of
// them.
func triggered(n *Node) (out []*Node) {
	if n == nil {
		return nil
	}
	switch n.Op {
	case OpAnd:
		return sitesAmong(n)
	case OpOr:
		for _, k := range n.Kids {
			out = append(out, triggered(k)...)
		}
	case OpSite, OpAddr, OpNet:
		return []*Node{n}
	}
	return out
}

// sitesAmong: of conditions that all have to hold, each that names sites narrows the others
// down, so they stay together.
func sitesAmong(n *Node) []*Node {
	var kids []*Node
	some := false
	for _, k := range n.Kids {
		if only(k, true) {
			kids = append(kids, k)
			some = some || len(triggered(k)) > 0
		} else if x := triggered(k); len(x) > 0 {
			some = true
			kids = append(kids, &Node{Op: OpOr, any: true, Kids: x, tok: k.tok, m: newMatcher(more{})})
		}
	}
	switch {
	case !some:
		return nil
	case len(kids) == 1:
		return kids
	}
	return []*Node{{Op: OpAnd, Kids: kids, tok: n.tok, m: newMatcher(more{})}}
}
