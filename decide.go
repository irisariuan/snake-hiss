package hiss

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-hiss/match"
)

// Sure is what is known of a condition: a connection that has just begun has
// no method yet, and a request no status.
type Sure int8

const (
	No Sure = iota
	Maybe
	YesSure
)

// Case is what the rules are asked about.
type Case struct {
	// Trigger is what happened; "": what the place's rules mean without one.
	Trigger string
	// With is the text that a trigger of an extension came with.
	With string
	// Names of the destination: the one asked for, then those it is an alias of.
	// In small letters, others than a to z as xn--.
	Names []string
	Addr  netip.Addr
	// NoAddr: there is no address, as when a name is only looked up, so what
	// asks for one does not fit. Else no Addr is one that is not known yet.
	NoAddr bool
	// NoVars: what variables are is not known either.
	NoVars bool
	// NoOuts: the lines with ! do not count. LeavesOut asks them by themselves.
	NoOuts bool
	// Outs are lines with ! that are known to fit, as LeavesOut tells them. They are
	// compared with the others, also with NoOuts.
	Outs []*Rule
	// CouldLeave are those that could fit once more is known: one of exclude(route) takes
	// away the route that stands above a drop.
	CouldLeave []*Rule
	// Without leaves the rules out that do this, as drop.
	Without string
	// Path of the request, without escapes such as %20; "": not known yet.
	Path string
	// Ask tells a fact. in has the arguments by name. ok false: not known yet,
	// which is never taken for a no. The zero Value with ok true: it is known
	// that there is none, as of a header that was not sent. It says the same
	// for as long as one Decide takes.
	Ask func(fact string, in map[string]*Node) (v Value, ok bool)
	// Call tells what an extension answers; ok false: not known yet, or it does not
	// answer. nil: none does.
	Call func(q *Call) (v Value, ok bool)
	// Silent: nothing that goes by what q answers makes a rule fit, as for an extension
	// that only watches, or one that has no answer where nothing more will be known. A
	// rule that fits without it, or could, still does. nil: a rule could fit by it.
	Silent func(q *Call) bool
	// Var tells a variable that was set; ok false: it is as it was written.
	Var func(name string) (v Value, ok bool)
	// Network: the address belongs to AS13335. ok false: that is not known.
	Network func(as string, a netip.Addr) (in, ok bool)
}

// Site is a pattern of an argument, as connected(example.com) has.
func (n *Node) Site(name string) bool {
	switch {
	case n.m == nil:
		return false
	case n.m.named != nil:
		return n.m.named.names(name)
	}
	return n.m.has(name)
}

// Value of an argument.
func (n *Node) Value() Value { return n.m.value }

// Text of an argument, with what "$name" stands for now. part tells the parts
// of the request (Place.Parts), made safe for where they go. ok false: not
// known yet.
func (s *Set) Text(n *Node, c *Case, part func(name string) (string, bool)) (out string, ok bool) {
	if !n.Fills {
		return n.Text, true
	}
	ok = true
	return insideRe.ReplaceAllStringFunc(n.Text, func(m string) string {
		if m == "$$" {
			return "$"
		}
		name := strings.Trim(m, "${}")
		v, isVar := s.Vars[name]
		if !isVar {
			t, known := part(name)
			ok = ok && known
			return t
		}
		if c.Var != nil {
			if now, set := c.Var(name); set {
				v = now
			}
		}
		return v.String()
	}), ok
}

// String is the value as it stands in a text.
func (v Value) String() string {
	switch v.Kind {
	case Text, Word, Site:
		return v.Text
	case Bool:
		return strconv.FormatBool(v.Num != 0)
	case Time:
		return fmt.Sprintf("%02d:%02d", int(v.Num)/60, int(v.Num)%60)
	}
	n := strconv.FormatFloat(v.Num, 'f', -1, 64)
	if v.Kind == Life {
		return v.Text + " " + n + "s"
	}
	return n
}

// ParseValue reads a value as it stands in a rule; a text has no quotation
// marks.
func ParseValue(s string, k Kind) (Value, error) {
	if k == Text {
		return Value{Kind: Text, Text: s}, nil
	}
	if s == "" {
		return Value{}, fmt.Errorf("a %s goes here", k)
	}
	v, err := (&checker{old: k != Number}).wordValue(&Node{Text: s}, nil)
	if err == nil && (v.Range || k != "" && v.Kind != k) {
		err = fmt.Errorf("%q does not read as %s", s, k)
	}
	return v, err
}

func not(s Sure) Sure { return YesSure - s }

// asking is one Decide. Rules can share a part, as the condition of an if or a
// const: what takes long in it is worked out once for all of them.
type asking struct {
	*Case
	done map[answer]bool
	// facts are those with arguments that were asked for.
	facts map[*Node]told
	hope  bool // extensions answer what makes a rule fit
}

type told struct {
	v  Value
	ok bool
}

type answer struct {
	n    *Node
	name string // of the site; "/": the path; "": a text
}

func (c *asking) once(n *Node, name string, f func() bool) bool {
	k := answer{n, name}
	ok, done := c.done[k]
	if !done {
		if c.done == nil {
			c.done = map[answer]bool{}
		}
		ok = f()
		c.done[k] = ok
	}
	return ok
}

// names is what * stands for, one node for all of them.
func (c *asking) names(s *Set, name string) bool {
	return c.once(nil, name, func() bool { return s.names(name) })
}

func (c *asking) site(n *Node, name string) bool {
	if k := n.m.site.Kind; k != match.Regex && (k != match.Glob || len(n.m.site.Value) < 64) { // else it is quick
		return n.m.has(name)
	}
	return c.once(n, name, func() bool { return n.m.has(name) })
}

func (c *Case) noAddr() Sure {
	if c.NoAddr {
		return No
	}
	return Maybe
}

// is works a node out for one of the names. What not leaves out, it leaves out
// for all names of an answer: neg says that the node is under one.
func (s *Set) is(n *Node, c *asking, name string, neg bool) Sure {
	switch n.Op {
	case OpNot:
		return not(s.is(n.Kids[0], c, name, !neg))
	case OpAnd:
		out := YesSure
		for _, k := range n.Kids {
			if out = min(out, s.is(k, c, name, neg)); out == No {
				break
			}
		}
		return out
	case OpOr:
		out := No
		for _, k := range n.Kids {
			if out = max(out, s.is(k, c, name, neg)); out == YesSure {
				break
			}
		}
		return out
	case OpSite:
		ok := false
		switch {
		case n.m.named != nil && neg:
			ok = slices.ContainsFunc(c.Names, func(x string) bool { return c.names(s, x) })
		case n.m.named != nil:
			ok = name != "" && c.names(s, name)
		case neg:
			ok = slices.ContainsFunc(c.Names, func(x string) bool { return c.site(n, x) })
		default:
			ok = name != "" && c.site(n, name)
		}
		switch {
		case !ok:
			return No
		case n.m.path == "":
			return YesSure
		case c.Path == "":
			return Maybe
		}
		if !strings.Contains(n.m.path, "*") {
			return sure(inPath(n.m.path, c.Path))
		}
		return sure(c.once(n, "/", func() bool {
			if n.m.two {
				return inPathOf2(n.m.path, c.Path)
			}
			return inPath(n.m.path, c.Path)
		}))
	case OpAddr:
		if !c.Addr.IsValid() {
			return c.noAddr()
		}
		return sure(n.m.net.Contains(c.Addr.Unmap().WithZone("")))
	case OpNet:
		if !c.Addr.IsValid() {
			return c.noAddr()
		}
		if c.Network == nil {
			return Maybe
		}
		in, ok := c.Network(n.Text, c.Addr.Unmap())
		if !ok {
			return Maybe
		}
		return sure(in)
	case OpStart:
		return sure(c.With == n.m.value.Text)
	case OpFact, OpRef, OpCall:
		v, ok := s.fact(n, c)
		if !ok {
			return c.unknown(n, neg)
		}
		return sure(v.Kind != "" && (v.Kind != Bool || v.Num != 0)) // param("id"): it is there
	case OpCalc: // neither yes nor no, so no rule has one: see bare
		return Maybe
	case OpCompare:
		v, ok := s.fact(n.Kids[0], c)
		if !ok {
			return c.unknown(n.Kids[0], neg)
		}
		if n.Text != "matches" && n.Text != "contains" {
			return sure(compare(v, n.Text, n.m.value))
		}
		return sure(c.once(n, "", func() bool { return compare(v, n.Text, n.m.value) }))
	}
	return No
}

// unknown is a fact or an answer that is not known. What neg turns round counts the
// other way.
func (c *asking) unknown(n *Node, neg bool) Sure {
	q := n.Call()
	switch {
	case q == nil:
	case c.hope:
		return sure(!neg)
	case c.Silent != nil && c.Silent(q):
		return sure(neg)
	}
	return Maybe
}

// names: a rule of the policy names the site. That is what * stands for,
// wherever it is: neither "*" and "**" nor what "!" and "not" leave out are
// names, nor is what a policy only blocks (Place.Names).
func (s *Set) names(site string) bool {
	if s.whole != nil {
		s = s.whole
	}
	return s.name(site) || slices.ContainsFunc(s.Also, func(o *Set) bool { return o.name(site) })
}

// names: * stands for the sites of the rule too.
func (p *Place) names(r *Rule) bool {
	return p.Names == nil || slices.ContainsFunc(r.Do, func(d *Do) bool { return slices.Contains(p.Names, d.Name) })
}

// Naming is what of the rules says which sites * stands for, for the Also of
// other sets. It takes less room than all of them: a policy can have long lists
// of what it blocks. (With * in a rule that stays, all of them stay in memory.)
func (s *Set) Naming() *Set {
	out := &Set{place: s.place, old: s.old, contest: s.contest}
	for _, r := range s.Rules {
		if r.Out || s.place.names(r) {
			out.Rules = append(out.Rules, r)
		}
	}
	return out
}

func (s *Set) name(site string) bool {
	s.once.Do(func() {
		var list []*Rule
		var of *Rule
		var walk func(n *Node)
		walk = func(n *Node) {
			switch {
			case n.Op == OpSite && n.m.named == nil && strings.Trim(n.m.site.Value, "*.") != "":
				list = append(list, &Rule{Target: n})
				s.namedBy = append(s.namedBy, of)
			case n.Op == OpAnd || n.Op == OpOr:
				for _, k := range n.Kids {
					walk(k)
				}
			}
		}
		for _, r := range s.Rules {
			if r.Out {
				s.outs = append(s.outs, r)
			} else if s.place.names(r) {
				of = r
				walk(r.Target)
			}
		}
		s.sites = newIndex(list)
		s.named = list
		s.out = newIndex(s.outs)
	})
	for _, i := range s.sites.near([]string{site}) {
		if ok, _ := may(s.namedBy[i].Target, site); ok && s.named[i].Target.m.has(site) {
			left := slices.ContainsFunc(s.out.near([]string{site}), func(j int32) bool {
				ok, _ := may(s.outs[j].Target, site)
				return ok && (!s.contest || s.over(s.outs[j], s.namedBy[i]) > 0)
			})
			if !left || !s.contest {
				return !left
			}
		}
	}
	return false
}

// may says whether a node can be for a site, whatever its facts are. what
// alone knows no site is about none: !app("curl").
func may(n *Node, site string) (ok, about bool) {
	return mayBe(n, func(m *matcher) bool { return m.named == nil && m.has(site) })
}

func mayBe(n *Node, has func(m *matcher) bool) (ok, about bool) {
	switch n.Op {
	case OpSite:
		return has(n.m), true
	case OpAddr:
		return false, true
	case OpNot:
		ok, about = mayBe(n.Kids[0], has)
		return !ok, about
	case OpAnd, OpOr:
		ok = n.Op == OpAnd
		for _, k := range n.Kids {
			if yes, on := mayBe(k, has); on {
				about = true
				if n.Op == OpAnd {
					ok = ok && yes
				} else {
					ok = ok || yes
				}
			}
		}
	}
	return ok && about, about
}

func sure(b bool) Sure {
	if b {
		return YesSure
	}
	return No
}

func (s *Set) fact(n *Node, c *asking) (Value, bool) {
	if n.Op == OpRef {
		if c.NoVars {
			return Value{}, false
		}
		if c.Var != nil {
			if v, ok := c.Var(n.Text); ok {
				return v, true
			}
		}
		return s.Vars[n.Text], true
	}
	if n.Op == OpCalc {
		t, had := c.facts[n]
		if !had {
			t.v, t.ok = s.calculated(n, c)
			c.keep(n, t)
		}
		return t.v, t.ok
	}
	if n.Op == OpCall {
		if c.Call == nil {
			return Value{}, false
		}
		t, had := c.facts[n]
		if !had {
			if t.v, t.ok = c.Call(n.m.call); !n.m.call.Takes(t.v) {
				t = told{}
			}
			c.keep(n, t)
		}
		return t.v, t.ok
	}
	if c.Ask == nil {
		return Value{}, false
	}
	if len(n.Args) == 0 {
		return c.Ask(n.Text, nil)
	}
	t, had := c.facts[n]
	if !had {
		t.v, t.ok = c.Ask(n.Text, named(n.Args))
		c.keep(n, t)
	}
	return t.v, t.ok
}

func (c *asking) keep(n *Node, t told) {
	if c.facts == nil {
		c.facts = map[*Node]told{}
	}
	c.facts[n] = t
}

func named(args []Arg) map[string]*Node {
	if len(args) == 0 {
		return nil
	}
	m := make(map[string]*Node, len(args))
	for _, a := range args {
		m[a.Name] = a.Value
	}
	return m
}

func compare(v Value, op string, w Value) bool {
	if v.List != nil && op == "!=" { // the same as not ==
		return !compare(v, "==", w)
	}
	if v.List != nil { // several headers with this name: one of them is enough
		return slices.ContainsFunc(v.List, func(x Value) bool { return compare(x, op, w) })
	}
	if v.Kind == "" { // there is none
		return op == "!="
	}
	same := func(w Value) bool {
		if w.Range {
			if w.Num > w.To { // 22:00..07:00
				return v.Num >= w.Num || v.Num <= w.To
			}
			return v.Num >= w.Num && v.Num <= w.To
		}
		if v.Kind == Text || v.Kind == Word {
			return v.Text == w.Text || v.Fold && strings.EqualFold(v.Text, w.Text)
		}
		return v.Num == w.Num
	}
	switch op {
	case "==":
		return same(w)
	case "!=":
		return !same(w)
	case "contains":
		if len(w.Text) > 5*len(v.Text) { // no letter gets that much longer or shorter
			return false
		}
		return strings.Contains(strings.ToLower(v.Text), strings.ToLower(w.Text))
	case "matches":
		return w.re.MatchString(v.Text)
	case "in":
		if w.Range {
			return same(w)
		}
		return slices.ContainsFunc(w.List, same)
	case "<":
		return v.Num < w.Num
	case "<=":
		return v.Num <= w.Num
	case ">":
		return v.Num > w.Num
	case ">=":
		return v.Num >= w.Num
	}
	return false
}

// names are those that count for a rule.
func (r *Rule) names(c *Case) []string {
	if r.asked && len(c.Names) > 1 {
		return c.Names[:1]
	}
	return c.Names
}

func (s *Set) fits(r *Rule, c *asking) Sure {
	out := No
	for _, n := range r.names(c.Case) {
		if out = max(out, s.is(r.Target, c, n, false)); out == YesSure {
			return out
		}
	}
	if len(c.Names) == 0 {
		return s.is(r.Target, c, "", false)
	}
	return out
}

// Decision is what the rules say.
type Decision struct {
	Left *Rule // this line leaves it out: nothing else counts
	One  *Rule // the rule that decides, of the actions that exclude each other
	// With are the rules that say the same as One or go together with it, One too.
	// Against is one that says something else, where nothing tells which of the two
	// counts: what they are about is then blocked. It can be only where a list has
	// changed by itself, as it is refused when rules are saved.
	With    []*Rule
	Against *Rule
	All     []*Rule // those that are all done, from top to bottom
	// Open are rules that could still fit once more is known: ask again then.
	// While one of them would come before One, One is not certain.
	Open []*Rule
	// waiting are those of them that could come before One.
	stopped func(r *Rule) bool
	waiting []*Rule
	args    map[string]*Node
	not     map[*Do]bool // of All: another line gives the variable its value
}

// Arg is an argument of what One does, also if another line of With says it.
func (d *Decision) Arg(name string) *Node {
	if n := d.args[name]; n != nil || d.One == nil {
		return n
	}
	for _, do := range d.One.Do {
		if n := do.Arg(name); n != nil && do.Name == d.One.does {
			return n
		}
	}
	return nil
}

// Cuts: what One blocks also ends where it is open already. In version 2.2 a drop does so
// unless a line says cut: false; before that it only blocked new connections.
func (d *Decision) Cuts() bool {
	switch {
	case d.One == nil || d.One.does != "drop":
		return false
	case d.Against != nil: // each has to say so by itself
		return d.One.Cuts() && d.Against.Cuts()
	}
	if n := d.Arg(cutWord); n != nil {
		return n.Value().Num != 0
	}
	return !d.One.pre22 || slices.ContainsFunc(d.With, func(r *Rule) bool { return !r.pre22 })
}

// Cuts: the rule blocks, and ends what is open already.
func (r *Rule) Cuts() bool {
	do := r.Does("drop")
	if do == nil {
		return false
	}
	if n := do.Arg(cutWord); n != nil {
		return n.Value().Num != 0
	}
	return !r.pre22
}

// Cuts: a connection that is open can end because of a rule (Decision.Cuts).
func (s *Set) Cuts() bool {
	return slices.ContainsFunc(s.Rules, (*Rule).Cuts)
}

// Stopped: what left the connection out comes before this rule too.
func (d *Decision) Stopped(r *Rule) bool { return d.stopped != nil && d.stopped(r) }

// Waiting are the rules of Open that could change what One says.
func (d *Decision) Waiting() []*Rule { return d.waiting }

// order says which rule stands first; 0: they are of the same line.
func (r *Rule) order(o *Rule) int { return cmp.Or(r.Part-o.Part, r.Pos-o.Pos) }

// Sure: nothing that is still open can change what One says. Until then a
// place waits or stops the traffic; it never goes on as if the answer were no.
func (d *Decision) Sure() bool { return len(d.waiting) == 0 }

// CouldChange: r, of which it is not known whether it fits, could change what One says.
func (s *Set) CouldChange(r *Rule, d *Decision, c *Case) bool { return s.waits(r, d, &asking{Case: c}) }

// waits: r is not known yet, and could come before what was found.
func (s *Set) waits(r *Rule, d *Decision, ask *asking) bool {
	if d.One == nil || r.Out && !s.contest {
		return r.number > 0
	}
	if r.Out {
		return d.Against != nil || slices.ContainsFunc(d.With, func(o *Rule) bool { return s.Stops(r, o) })
	}
	if r.number == 0 {
		return false
	}
	if d.Against != nil {
		return true
	}
	said := claims(r)
	if len(said) == 1 && !slices.ContainsFunc(d.With, func(o *Rule) bool { return s.over(r, o) > 0 }) { // of those that say the same one for a smaller site is enough
		could := s.could(r, ask)
		if slices.ContainsFunc(d.With, func(o *Rule) bool {
			at := s.here(o, ask)
			return s.over(r, o) == 0 && claimOf(o, said[0].name).value != "" && !at.unsure && at.smaller(could)
		}) {
			return false
		}
	}
	return slices.ContainsFunc(d.With, func(o *Rule) bool {
		n := s.over(r, o)
		if n != 0 || r.order(o) == 0 {
			return n > 0
		}
		// Both count, so it matters only if it says something else, and not for a
		// larger site.
		return slices.ContainsFunc(said, func(c claim) bool {
			x := claimOf(o, c.name)
			if x.value == c.value {
				return false
			}
			at := s.here(o, ask)
			return x.value == "" || at.unsure || !at.smaller(s.could(r, ask))
		})
	})
}

// could is here for a rule that is not known to fit: all that it names and that could.
func (s *Set) could(r *Rule, ask *asking) here {
	all := alternatives(r.Target)
	h := here{name: -1, unknown: all == nil}
	for i, name := range append(slices.Clone(r.names(ask.Case)), "") {
		for _, a := range all {
			if !slices.ContainsFunc(a, func(n *Node) bool { return s.is(n, ask, name, false) == No }) {
				if h.sites = append(h.sites, a); h.name < 0 && name != "" && len(a) > 0 && a[0].Op == OpSite {
					h.name = i
				}
			}
		}
		if h.name >= 0 {
			break
		}
	}
	return h
}

// Settled: nothing is open, so asking again brings nothing new. A decision can
// be Sure and not Settled: what decides is certain, and rules of which all are
// done, as inspect, replace or set, still wait. What they say is then unknown,
// not no. A place asks again once it knows more, or as it must go on.
func (d *Decision) Settled() bool { return len(d.Open) == 0 }

// Step is one thing to do, and the rule that says so.
type Step struct {
	Rule *Rule
	Do   *Do
}

// same: each trigger of a line has a rule of its own, but the line is done once.
func (s Step) same(o Step) bool {
	return s.Rule.order(o.Rule) == 0 && slices.Index(s.Rule.Do, s.Do) == slices.Index(o.Rule.Do, o.Do)
}

// Steps are all that is to be done, from top to bottom and in a line from left
// to right. Of a rule that another one beats, what does not exclude the other
// is still done: a.example -> drop, set($seen, true). Nothing, while the
// decision is not Sure. When a place asks again about the same connection or
// request, before are the steps it did already: they are not told again, or a
// set($n, not $n) would switch twice.
func (s *Set) Steps(d *Decision, before ...Step) (out []Step) {
	if d.Left != nil && d.Left.only == "" || !d.Sure() {
		return nil
	}
	rules := slices.Clone(d.All)
	if d.One != nil && !slices.Contains(rules, d.One) {
		rules = append(rules, d.One)
	}
	slices.SortStableFunc(rules, (*Rule).order)
	for _, r := range rules {
		for _, a := range r.Do {
			if x := find(s.place.Actions, a.Name, func(x Action) string { return x.Name }); (r == d.One || x != nil && x.All) && !d.not[a] && !slices.ContainsFunc(before, Step{r, a}.same) {
				out = append(out, Step{r, a})
			}
		}
	}
	return out
}

func (s *Set) trigger(c *Case) string {
	if c.Trigger == "" {
		return s.place.Triggers[0].Name
	}
	return c.Trigger
}

// starts: the rule is for what happened. ! counts for all of it.
func (s *Set) starts(r *Rule, c *Case) bool {
	return r.Trigger == s.trigger(c) || r.Out && r.Trigger == s.place.Triggers[0].Name
}

// Decide asks the rules.
func (s *Set) Decide(c *Case) (d Decision) {
	ask := &asking{Case: c}
	var list, fitting []*Rule
	for _, i := range s.index.near(c.Names) {
		r := s.Rules[i]
		if !s.starts(r, c) || r.Out && c.NoOuts || c.Without != "" && r.Does(c.Without) != nil {
			continue
		}
		switch s.fits(r, ask) {
		case No:
		case Maybe:
			d.Open = append(d.Open, r)
		default:
			if r.Out && !s.contest {
				return Decision{Left: r}
			}
			if r.all {
				fitting = append(fitting, r)
			}
			// A line with several triggers is done once, however many fit.
			if k := len(d.All); r.all && (k == 0 || d.All[k-1].order(r) != 0) {
				d.All = append(d.All, r)
			}
			if r.number > 0 {
				list = append(list, r)
			}
		}
	}
	d.not = s.beaten(fitting, ask)
	all := append(list, c.Outs...)
	list, by := s.withoutStopped(all)
	v := s.choose(list, ask)
	if v.one == nil && by != nil || v.one != nil && v.one.Out {
		if d.Left = v.one; v.one == nil {
			d.Left = by
		} else {
			d.All, d.not = nil, nil
		}
		d.stopped = func(r *Rule) bool {
			return slices.ContainsFunc(all, func(o *Rule) bool { return o.Out && s.Stops(o, r) })
		}
		for _, r := range d.Open {
			if r.Excludes() && !d.stopped(r) {
				d.waiting = append(d.waiting, r)
			}
		}
		return d
	}
	d.One, d.With, d.Against, d.args = v.one, v.with, v.against, v.args
	for _, r := range d.Open {
		if s.waits(r, &d, ask) {
			d.waiting = append(d.waiting, r)
		}
	}
	if v.waits {
		d.waiting = append(d.waiting, d.One)
	}
	if s.contest && d.One != nil {
		could := slices.DeleteFunc(slices.Concat(c.CouldLeave, d.Open), func(o *Rule) bool { return o.only == "" || !s.Stops(o, d.One) })
		if len(could) > 0 {
			rest, _ := s.withoutStopped(append(could, all...))
			w := s.choose(rest, ask)
			below := Decision{One: w.one, With: w.with, Against: w.against}
			for _, r := range d.Open {
				if r.does != "" && r.does != d.One.does && s.waits(r, &below, ask) {
					d.waiting = append(d.waiting, r)
				}
			}
			switch {
			case w.against != nil:
				d.One, d.With, d.Against, d.args = w.one, w.with, w.against, w.args
			case w.one != nil && w.one.does != d.One.does:
				d.waiting = append(d.waiting, w.one)
			}
		}
	}
	return d
}

// index finds the rules that a name can fit without asking all: most lines of
// a long list are plain names.
type index struct {
	by   rulesOf
	rest []int32
}

// What a rule takes of a name that stands in it.
const (
	itself = 1 << iota
	under
)

// rulesOf are the rules of each name. A slice for each would take more memory than the
// names, and nearly every name has one rule.
type rulesOf struct {
	last map[string]int32 // in all; that of the name's last rule
	all  []ruleOf
}

type ruleOf struct {
	rule int32 // its number times 4, and itself and under
	prev int32 // in all, another one of the same name; -1: none
}

func (b *rulesOf) add(name string, rule int, part int32) {
	prev, ok := b.last[name]
	if !ok {
		prev = -1
	} else if b.all[prev].rule>>2 == int32(rule) { // it has the name twice
		b.all[prev].rule |= part
		return
	}
	b.last[name] = int32(len(b.all))
	b.all = append(b.all, ruleOf{int32(rule)<<2 | part, prev})
}

func (b *rulesOf) of(out []int32, name string, part int32) []int32 {
	at, ok := b.last[name]
	for ; ok && at >= 0; at = b.all[at].prev {
		if b.all[at].rule&part != 0 {
			out = append(out, b.all[at].rule>>2)
		}
	}
	return out
}

func newIndex(rules []*Rule) index {
	x := index{by: rulesOf{last: map[string]int32{}}}
	for i, r := range rules {
		keys, ok := anchors(r.Target)
		if !ok {
			x.rest = append(x.rest, int32(i))
			continue
		}
		for _, k := range keys {
			v := k.m.site.Value
			part := int32(itself | under)
			switch k.m.site.Kind {
			case match.Exact:
				part = itself
			case match.Subdomains:
				part = under
			}
			x.by.add(v, i, part)
		}
	}
	x.by.all = append(make([]ruleOf, 0, len(x.by.all)), x.by.all...)
	return x
}

// anchors are plain names of which one has to fit for the node to.
func anchors(n *Node) ([]*Node, bool) {
	switch n.Op {
	case OpSite:
		k := n.m.site.Kind
		return []*Node{n}, n.m.named == nil && (k == match.Suffix || k == match.Exact || k == match.Subdomains)
	case OpAnd:
		for _, k := range n.Kids {
			if a, ok := anchors(k); ok {
				return a, true
			}
		}
	case OpOr:
		var out []*Node
		for _, k := range n.Kids {
			a, ok := anchors(k)
			if !ok {
				return nil, false
			}
			out = append(out, a...)
		}
		return out, true
	}
	return nil, false
}

func (x *index) near(names []string) []int32 {
	out := slices.Clone(x.rest)
	n := len(out)
	for _, name := range names {
		out = x.by.of(out, name, itself)
		for rest := name; ; {
			i := strings.IndexByte(rest, '.')
			if i < 0 {
				break
			}
			rest = rest[i+1:]
			out = x.by.of(out, rest, under)
		}
	}
	if len(out) > n {
		slices.Sort(out)
		out = slices.Compact(out)
	}
	return out
}

// Does is what the rule does by this name, nil if it does not.
func (r *Rule) Does(action string) *Do {
	for _, d := range r.Do {
		if d.Name == action {
			return d
		}
	}
	return nil
}

// Arg is an argument of what is done, nil if it was left out.
func (d *Do) Arg(name string) *Node {
	for _, a := range d.Args {
		if a.Name == name {
			return a.Value
		}
	}
	return nil
}

// Leads are where a redirect leads, in the order in which they are tried, and the port
// there; 0: as the app asks for.
func (d *Do) Leads() (to []string, port int) {
	n := d.Arg("to")
	if d.Name != "redirect" || n == nil {
		return nil, 0
	}
	of := []*Node{n}
	if n.Op == OpElse {
		of = n.Kids
	}
	for _, k := range of {
		if k.Op == OpAddr {
			to = append(to, k.m.net.Addr().String())
		} else {
			to = append(to, strings.TrimPrefix(k.Text, "="))
		}
	}
	if n := d.Arg("port"); n != nil {
		port = int(n.Value().Num)
	}
	return to, port
}

// Fitting are the rules that certainly fit and do this action, from top to
// bottom, also those that another one beats. Lines with ! are not looked at.
func (s *Set) Fitting(c *Case, action string) (out []*Rule) {
	ask := &asking{Case: c}
	for _, i := range s.index.near(c.Names) {
		if r := s.Rules[i]; s.starts(r, c) && r.Does(action) != nil && s.fits(r, ask) == YesSure {
			out = append(out, r)
		}
	}
	return out
}

// LeavesOut asks the lines with ! alone: the one that certainly fits, and those
// that could once more is known. The place can ask them with less that is known
// than the others (Case), for a line that leaves out opens a way.
//
// fit are those that certainly fit, where another line could come before them: for that
// Decide gets them as Case.Outs, and left is nil then.
func (s *Set) LeavesOut(c *Case) (left *Rule, open, fit []*Rule) {
	ask := &asking{Case: c}
	for _, i := range s.outside.near(c.Names) {
		r := s.leaving[i]
		switch s.fits(r, ask) {
		case YesSure:
			if !s.contest {
				return r, nil, nil
			}
			fit = append(fit, r)
		case Maybe:
			open = append(open, r)
		}
	}
	return nil, open, fit
}

// Could are the rules that do this action ("": any) and could fit, whatever
// starts them. Lines with ! are not among them.
func (s *Set) Could(c *Case, action string) (out []*Rule) {
	ask := &asking{Case: c}
	for _, i := range s.index.near(c.Names) {
		if r := s.Rules[i]; !r.Out && (action == "" || r.Does(action) != nil) && s.fits(r, ask) != No {
			out = append(out, r)
		}
	}
	return out
}

// Fits says how sure it is that one rule fits.
func (s *Set) Fits(r *Rule, c *Case) Sure { return s.fits(r, &asking{Case: c}) }

// CouldFit is Fits, but for No.
func (s *Set) CouldFit(r *Rule, c *Case) bool { return s.fits(r, &asking{Case: c}) != No }

// Walk shows f each condition that a rule asks, with those that it has in it, and
// what set(...) works out. One that several rules share is shown once.
func (s *Set) Walk(f func(n *Node)) {
	seen := map[*Node]bool{}
	var walk func(n *Node)
	walk = func(n *Node) {
		if seen[n] {
			return
		}
		seen[n] = true
		f(n)
		for _, k := range n.Kids {
			walk(k)
		}
	}
	for _, r := range s.Rules {
		walk(r.Target)
		for _, do := range r.Do {
			if at := do.Arg(sitesWord); at != nil {
				walk(at)
			}
			if to := do.Arg("to"); do.Name == "set" && (to.Op == OpFact || to.Op == OpNot || to.Op == OpCalc) {
				walk(to)
			}
		}
	}
}

// Key is the same text for rules that say the same, with all that stands around
// them and what names stand for.
func (r *Rule) Key() string {
	var b strings.Builder
	b.WriteString(r.Trigger + key(r.Target))
	for _, d := range r.Do {
		if d.After != nil { // of several behind one each says so
			b.WriteString(" " + d.After.String() + " " + thenWord)
		}
		b.WriteString(" " + d.String())
	}
	if r.Out && r.priority <= MaxPriority { // else it stands above all, as before 2.2
		b.WriteString(" " + exclude + " " + r.only)
	}
	if r.priority != 0 && r.priority <= MaxPriority {
		b.WriteString(" " + strconv.Itoa(r.priority))
	}
	return b.String()
}

// Eval is the value of an argument now, as of "not $n" in set($n, not $n). ok
// false: not known yet.
func (s *Set) Eval(n *Node, c *Case) (v Value, ok bool) {
	ask := &asking{Case: c}
	switch n.Op {
	case OpFact, OpRef, OpCalc:
		if n.Op != OpFact || n.m.fact != nil {
			return s.fact(n, ask)
		}
	case OpNot:
		x := s.is(n, ask, "", false)
		return Yes(x == YesSure), x != Maybe
	}
	return n.m.value, true
}

// Asks reports whether it asks for a fact; else one without arguments can be a word, as the
// yes in set($work, yes).
func (n *Node) Asks() bool { return n.Op == OpFact && n.m != nil && n.m.fact != nil }

// Names says whether the rule can be for the site, by what it says of sites,
// whatever its conditions are. One that says nothing of any is about none.
func (r *Rule) Names(site string) bool {
	ok, _ := may(r.Target, site)
	return ok
}

// Covers is Names, and * counts for the sites it stands for.
func (r *Rule) Covers(site string) bool {
	ok, _ := mayBe(r.Target, func(m *matcher) bool {
		if m.named != nil {
			return m.named.names(site)
		}
		return m.has(site)
	})
	return ok
}

// Path is that of a site, as the path of a request is compared with it; "": it
// has none.
func (n *Node) Path() string {
	if n.Op != OpSite || n.m == nil {
		return ""
	}
	return n.m.path
}
