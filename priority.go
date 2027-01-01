package hiss

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/irisariuan/snake-hiss/match"
)

// Who wins. The actions that have a number (Action.Number) exclude each other, and so do
// two values for the same thing. In a text in version 2 the higher number counts, then the
// line that stands first. From 2.1 on lines have no order:
//
//	prioritize(N) ─▶ number of the action ─▶ the smaller site ─▶ else an error (collide)
//
// A text and its lists have no order either. Each finds the lines that count in it, and
// these are compared, where the numbers of a list count as 0.

// actions are those that a text has.
func (p *Place) actions(old bool) []Action {
	if !old {
		return p.Actions
	}
	return slices.DeleteFunc(slices.Clone(p.Actions), func(a Action) bool { return a.New })
}

// prioritize is the action that gives its line a number.
const prioritize = "prioritize"

// MaxPriority is the highest number of prioritize, and -MaxPriority the lowest.
const MaxPriority = 1000

// claim is one thing that a rule says, of which there can be only one.
type claim struct {
	name  string // of the argument, "": all that the action says
	value string
	node  *Node
}

// claims are those of a rule. Each argument of drop and route counts by itself: what one
// line leaves out, another one can say. Of two lengths of time the longer one counts in
// any case.
func claims(r *Rule) (out []claim) {
	for _, d := range r.Do {
		switch d.Name {
		case "drop", "route":
			for _, a := range d.Args {
				if a.Name != "for" {
					out = append(out, claim{a.Name, key(a.Value), a.Value})
				}
			}
		case "redirect", "fake", "rewrite":
			out = append(out, claim{value: d.key()})
		}
	}
	return out
}

func (d *Do) key() string {
	var b strings.Builder
	b.WriteString(d.Name)
	for _, a := range d.Args {
		b.WriteString(";" + a.Name + "=" + key(a.Value))
	}
	return b.String()
}

// ordered: the lines of this text count from top to bottom.
func (s *Set) ordered(part int) bool { return part >= len(s.old) || s.old[part] }

// over compares two rules by their numbers: above 0, if r comes before o.
func (s *Set) over(r, o *Rule) int {
	if r.Part == o.Part {
		if !s.ordered(r.Part) {
			return cmp.Or(r.priority-o.priority, r.number-o.number)
		}
		return cmp.Or(r.number-o.number, o.order(r))
	}
	rp, rn := s.Weight(r)
	op, on := s.Weight(o)
	if s.ordered(0) { // the policy's own text says that there is an order
		return cmp.Or(rn-on, o.Part-r.Part)
	}
	return cmp.Or(rp-op, rn-on)
}

// Weight are the numbers of a rule as they count outside of its text: that of
// prioritize, and that of its action.
func (s *Set) Weight(r *Rule) (priority, number int) {
	if r.Part > 0 || s.ordered(0) {
		return 0, r.number
	}
	return r.priority, r.number
}

// verdict is what comes of the rules that fit and exclude each other.
type verdict struct {
	one     *Rule
	with    []*Rule // those that say the same or go together with it, one too
	against *Rule   // one that says something else, and nothing tells which counts
	args    map[string]*Node
}

// choose finds it. list is in the order of the text.
func (s *Set) choose(list []*Rule, ask *asking) (v verdict) {
	// Those of a text that no other one of it comes before, and then those of all.
	top := list
	if len(list) > 1 {
		top = nil
		best := map[int]*Rule{}
		for _, r := range list {
			if o := best[r.Part]; o == nil || s.over(r, o) > 0 {
				best[r.Part] = r
			}
		}
		for _, r := range list {
			if s.over(r, best[r.Part]) == 0 && !slices.ContainsFunc(list, func(o *Rule) bool { return best[o.Part] == o && o.Part != r.Part && s.over(o, r) > 0 }) {
				top = append(top, r)
			}
		}
	}
	if len(top) == 0 {
		return v
	}
	v.one, v.with = top[0], top
	if len(top) == 1 {
		return v
	}
	by := map[string][]*Rule{}
	said := map[string]map[string]*Node{}
	for _, r := range top {
		for _, c := range claims(r) {
			if by[c.name] = append(by[c.name], r); said[c.name] == nil {
				said[c.name] = map[string]*Node{}
			}
			said[c.name][c.value] = c.node
		}
	}
	v.args = map[string]*Node{}
	for name, rules := range by {
		if len(said[name]) > 1 {
			rules = s.smallest(rules, ask)
		}
		first := claimOf(rules[0], name)
		v.args[name] = first.node
		for _, r := range rules[1:] {
			if claimOf(r, name).value != first.value && v.against == nil {
				v.against = r
			}
		}
		if name == "" {
			v.one, v.with = rules[0], rules
		}
		if v.against != nil {
			v.one = rules[0]
			break
		}
	}
	return v
}

func claimOf(r *Rule, name string) claim {
	for _, c := range claims(r) {
		if c.name == name {
			return c
		}
	}
	return claim{}
}

// smallest are the rules of which no other one is for a smaller site that fits now.
func (s *Set) smallest(list []*Rule, ask *asking) (out []*Rule) {
	for _, r := range list {
		if !slices.ContainsFunc(list, func(o *Rule) bool { return o != r && s.smaller(o, r, ask) }) {
			out = append(out, r)
		}
	}
	return out
}

// smaller: what r names of what is asked for is in what o names of it. Of several names,
// the one that was asked for comes before those that it is an alias of.
func (s *Set) smaller(r, o *Rule, c *asking) bool {
	ri, rs := s.sitesNow(r, c)
	oi, os := s.sitesNow(o, c)
	if ri >= 0 && oi >= 0 && ri != oi {
		return ri < oi
	}
	return slices.ContainsFunc(rs, func(a []*Node) bool {
		return !slices.ContainsFunc(os, func(b []*Node) bool { return relate(a, b) != relIn })
	})
}

// beaten are what gives a variable a value, or turns a policy on or off, where another
// line that fits comes before it. Of a policy that is turned on and off without a number
// that tells, both stay: then it is on.
func (s *Set) beaten(list []*Rule, ask *asking) (out map[*Do]bool) {
	type one struct {
		r  *Rule
		do *Do
	}
	by := map[string][]one{}
	for _, r := range list {
		if s.ordered(r.Part) {
			continue
		}
		for _, d := range r.Do {
			switch d.Name {
			case "set":
				by["$"+d.Args[0].Value.Text] = append(by["$"+d.Args[0].Value.Text], one{r, d})
			case "turn_on", "turn_off":
				by[d.Args[0].Value.Text] = append(by[d.Args[0].Value.Text], one{r, d})
			}
		}
	}
	for name, list := range by {
		if !slices.ContainsFunc(list, func(x one) bool { return x.do.key() != list[0].do.key() }) {
			continue
		}
		for _, x := range list {
			if slices.ContainsFunc(list, func(y one) bool {
				p, _ := s.Weight(x.r)
				q, _ := s.Weight(y.r)
				if name[0] == '$' { // those of one text
					p, q = x.r.priority, y.r.priority
				}
				return q > p || q == p && name[0] == '$' && x.do.key() != y.do.key() && s.smaller(y.r, x.r, ask)
			}) {
				if out == nil {
					out = map[*Do]bool{}
				}
				out[x.do] = true
			}
		}
	}
	return out
}

// sitesNow are the sites of a rule that fit now, and the first name that one fits; -1: it
// is for an address or names no site.
func (s *Set) sitesNow(r *Rule, c *asking) (int, [][]*Node) {
	names := r.names(c.Case)
	if len(names) == 0 {
		names = []string{""}
	}
	all := alternatives(r.Target)
	for i, name := range names {
		if s.is(r.Target, c, name, false) == No {
			continue
		}
		var out [][]*Node
		byName := false
		for _, a := range all {
			if !slices.ContainsFunc(a, func(n *Node) bool { return s.is(n, c, name, false) == No }) {
				out = append(out, a)
				byName = byName || slices.ContainsFunc(a, func(n *Node) bool { return n.Op == OpSite })
			}
		}
		if !byName {
			i = -1
		}
		return i, out
	}
	return -1, all
}

// Rivals are the rules that can come before r in what do does, where the order in which
// they are carried out does not tell it already. For a place that carries its rules out
// one by one; with Beats it asks about each case.
func (s *Set) Rivals(r *Rule, do *Do) (out []*Rule) {
	for _, o := range s.Rules {
		if o == r || o.Out || o.Trigger != r.Trigger || s.ordered(o.Part) && (o.Part == r.Part || s.ordered(0)) || s.ordered(0) && o.Part != r.Part || apart(r, o) {
			continue
		}
		if do.Name == "set" {
			if o.Part == r.Part && o.priority >= r.priority && slices.ContainsFunc(o.Do, func(d *Do) bool {
				return d.Name == "set" && d.Args[0].Value.Text == do.Args[0].Value.Text && d.key() != do.key()
			}) {
				out = append(out, o)
			}
			continue
		}
		if r.number == 0 || o.number == 0 {
			continue
		}
		p, _ := s.Weight(o)
		q, _ := s.Weight(r)
		if o.Part == r.Part {
			p, q = o.priority, r.priority
		}
		if p > q || s.over(o, r) == 0 && !slices.Equal(claimed(o), claimed(r)) {
			out = append(out, o)
		}
	}
	return out
}

// Beats reports whether the rival o comes before r in this case, and whether both fit and
// nothing tells which one counts.
func (s *Set) Beats(o, r *Rule, do *Do, c *Case) (before, against bool) {
	ask := &asking{Case: c}
	if s.fits(o, ask) != YesSure {
		return false, false
	}
	n := o.priority - r.priority
	if do.Name != "set" {
		n = s.over(o, r)
	}
	if n != 0 {
		return n > 0, false
	}
	before = s.smaller(o, r, ask)
	return before, !before && !s.smaller(r, o, ask)
}

// claimed are the values of the claims of a rule.
func claimed(r *Rule) (out []string) {
	for _, c := range claims(r) {
		out = append(out, c.name+"="+c.value)
	}
	return out
}

// apart: no site of the one is one of the other.
func apart(r, o *Rule) bool {
	a, b := alternatives(r.Target), alternatives(o.Target)
	return a != nil && b != nil && !slices.ContainsFunc(a, func(x []*Node) bool {
		return slices.ContainsFunc(b, func(y []*Node) bool { return relate(x, y) != relNone })
	})
}

// maxAlternatives bounds them for one rule.
const maxAlternatives = 64

// alternatives are the sites that a condition names: one of these lists has to fit, all
// of it. An empty one is for every site. nil: there are too many to tell.
func alternatives(n *Node) [][]*Node {
	switch n.Op {
	case OpSite, OpAddr, OpNet:
		return [][]*Node{{n}}
	case OpOr:
		var out [][]*Node
		for _, k := range n.Kids {
			x := alternatives(k)
			if out = append(out, x...); x == nil || len(out) > maxAlternatives {
				return nil
			}
		}
		return out
	case OpAnd:
		out := [][]*Node{{}}
		for _, k := range n.Kids {
			x := alternatives(k)
			if x == nil || len(x)*len(out) > maxAlternatives {
				return nil
			}
			var next [][]*Node
			for _, a := range out {
				for _, b := range x {
					next = append(next, slices.Concat(a, b))
				}
			}
			out = next
		}
		return out
	}
	return [][]*Node{{}} // a condition, and not: every site
}

// rel is how two sets of connections lie.
type rel int

const (
	relCross rel = iota // they can have some in common, or it is not known
	relNone             // nothing in common
	relSame
	relIn  // the first is a part of the second
	relHas // the second is a part of the first
)

func (r rel) turned() rel {
	switch r {
	case relIn:
		return relHas
	case relHas:
		return relIn
	}
	return r
}

// relate compares two lists of sites of which all have to fit.
func relate(a, b []*Node) rel {
	in := func(a, b []*Node) bool { // for each of b one of a is in it
		return !slices.ContainsFunc(b, func(y *Node) bool {
			return !slices.ContainsFunc(a, func(x *Node) bool { r := relateSites(x, y); return r == relIn || r == relSame })
		})
	}
	for _, x := range a {
		for _, y := range b {
			if relateSites(x, y) == relNone {
				return relNone
			}
		}
	}
	switch ab, ba := in(a, b), in(b, a); {
	case ab && ba:
		return relSame
	case ab:
		return relIn
	case ba:
		return relHas
	}
	return relCross
}

func relateSites(a, b *Node) rel {
	if a == b {
		return relSame
	}
	switch {
	case a.Op == OpAddr && b.Op == OpAddr:
		switch p, q := a.m.net, b.m.net; {
		case p == q:
			return relSame
		case !p.Overlaps(q):
			return relNone
		case p.Bits() > q.Bits():
			return relIn
		}
		return relHas
	case a.Op == OpNet && b.Op == OpNet && a.Text == b.Text:
		return relSame
	case a.Op != OpSite || b.Op != OpSite:
		return relCross
	}
	h, p := relateHosts(a.m, b.m), relatePaths(a.m.path, b.m.path)
	in := func(r rel) bool { return r == relIn || r == relSame }
	switch {
	case h == relNone || p == relNone:
		return relNone
	case h == relSame && p == relSame:
		return relSame
	case in(h) && in(p):
		return relIn
	case in(h.turned()) && in(p.turned()):
		return relHas
	}
	return relCross
}

// every: it is ** or the like.
func (m *matcher) every() bool {
	return m.named == nil && m.site.Kind == match.Glob && m.site.Value == "**"
}

func relateHosts(a, b *matcher) rel {
	switch {
	case a.named != nil && b.named != nil, a.every() && b.every():
		return relSame
	case b.every():
		return relIn
	case a.every():
		return relHas
	case b.named != nil: // * has each site that a rule names
		return relIn
	case a.named != nil:
		return relHas
	}
	p, q := a.site, b.site
	if p.Kind == q.Kind && p.Value == q.Value {
		return relSame
	}
	switch ab, ba := hostIn(p, b), hostIn(q, a); {
	case ab && ba:
		return relSame
	case ab:
		return relIn
	case ba:
		return relHas
	}
	// Names that lie in no other: what they end with tells it.
	e, whole := ending(p)
	f, all := ending(q)
	switch {
	case p.Kind == match.Exact && !b.has(p.Value), q.Kind == match.Exact && !a.has(q.Value):
		return relNone
	case whole && all, e != "" && f != "" && !strings.HasSuffix(e, f) && !strings.HasSuffix(f, e):
		return relNone
	}
	return relCross
}

// ending is what all names of a pattern end with, with a dot in front where one begins
// there. whole: nothing but that is asked of them.
func ending(p match.Pattern) (end string, whole bool) {
	switch p.Kind {
	case match.Suffix, match.Exact, match.Subdomains:
		return "." + p.Value, true
	case match.Glob:
		return p.Value[strings.LastIndexAny(p.Value, "*?")+1:], false
	}
	return "", false
}

// hostIn: all names of p are among those of m.
func hostIn(p match.Pattern, m *matcher) bool {
	q := m.site
	switch p.Kind {
	case match.Exact:
		return m.has(p.Value)
	case match.Suffix, match.Subdomains:
		switch q.Kind {
		case match.Suffix:
			return p.Value == q.Value || strings.HasSuffix(p.Value, "."+q.Value)
		case match.Subdomains:
			return p.Kind == q.Kind && p.Value == q.Value || strings.HasSuffix(p.Value, "."+q.Value)
		case match.Keyword:
			return strings.Contains(p.Value, q.Value)
		case match.Glob: // ** in front takes more in front too
			return strings.HasPrefix(q.Value, "**") && m.has(p.Value)
		}
	case match.Keyword:
		return q.Kind == match.Keyword && strings.Contains(p.Value, q.Value)
	case match.Glob:
		parts := strings.FieldsFunc(p.Value, func(r rune) bool { return r == '*' || r == '?' })
		switch q.Kind {
		case match.Suffix, match.Subdomains:
			end, _ := ending(p)
			return strings.HasSuffix(end, "."+q.Value)
		case match.Keyword:
			return slices.ContainsFunc(parts, func(s string) bool { return strings.Contains(s, q.Value) })
		}
	}
	return false
}

func relatePaths(p, q string) rel {
	switch {
	case p == q:
		return relSame
	case q == "":
		return relIn
	case p == "":
		return relHas
	case pathIn(p, q):
		return relIn
	case pathIn(q, p):
		return relHas
	}
	a, _, _ := strings.Cut(p, "*")
	b, _, _ := strings.Cut(q, "*")
	if !strings.HasPrefix(a, b) && !strings.HasPrefix(b, a) {
		return relNone
	}
	if !strings.Contains(p+q, "*") { // /ab and /a
		return relNone
	}
	return relCross
}

// pathIn: all that is below p is below q.
func pathIn(p, q string) bool {
	begin, _, star := strings.Cut(p, "*")
	switch {
	case !star:
		return inPathOf2(q, p)
	case !strings.Contains(q, "*"):
		return begin == q || strings.HasPrefix(begin, q+"/")
	}
	// /a/x* in /a/*
	end := strings.TrimRight(q, "*")
	return !strings.Contains(end, "*") && strings.HasPrefix(begin, end)
}

// ---- what a fact can be ----

// values are what a fact can be at some place in the rules: numbers in spans, or some
// texts, or all texts but some.
type values struct {
	number bool
	spans  [][2]float64 // both ends are in it
	but    bool
	texts  []string
}

// maxValues bounds them: what has more is not looked at.
const maxValues = 256

// valuesOf is what a comparison says of one fact that has one value. ok false: nothing
// that is looked at here.
func valuesOf(n *Node) (of string, v values, ok bool) {
	if n.Op == OpNot {
		if of, v, ok = valuesOf(n.Kids[0]); ok {
			v = v.others()
		}
		return of, v, ok
	}
	if n.Op == OpOr {
		for i, k := range n.Kids {
			on, w, isOne := valuesOf(k)
			if !isOne || i > 0 && (on != of || w.number != v.number) {
				return "", v, false
			}
			if i == 0 {
				of, v = on, w
			} else {
				v = v.others().and(w.others()).others()
			}
		}
		return of, v, len(n.Kids) > 0
	}
	if n.Op != OpCompare || n.Kids[0].Op != OpFact && n.Kids[0].Op != OpRef || slices.Contains(severalOf, n.Kids[0].Text) {
		return "", v, false
	}
	w := n.m.value
	list := w.List
	if list == nil {
		list = []Value{w}
	}
	if len(list) > maxValues {
		return "", v, false
	}
	switch v.number = list[0].Kind != Text && list[0].Kind != Word; n.Text {
	case "==", "!=", "in":
		for _, x := range list {
			switch {
			case !v.number:
				v.texts = append(v.texts, x.Text)
			case x.Range && x.Num > x.To: // 22:00..07:00
				v.spans = append(v.spans, [2]float64{x.Num, math.Inf(1)}, [2]float64{math.Inf(-1), x.To})
			case x.Range:
				v.spans = append(v.spans, [2]float64{x.Num, x.To})
			default:
				v.spans = append(v.spans, [2]float64{x.Num, x.Num})
			}
		}
		if n.Text == "!=" {
			v = v.others()
		}
	case "<":
		v.spans = [][2]float64{{math.Inf(-1), math.Nextafter(w.Num, math.Inf(-1))}}
	case "<=":
		v.spans = [][2]float64{{math.Inf(-1), w.Num}}
	case ">":
		v.spans = [][2]float64{{math.Nextafter(w.Num, math.Inf(1)), math.Inf(1)}}
	case ">=":
		v.spans = [][2]float64{{w.Num, math.Inf(1)}}
	default: // contains, matches
		return "", v, false
	}
	return key(n.Kids[0]), v, true
}

// severalOf are the facts that can have several values, or none.
var severalOf = []string{"request_header", "response_header", "param", "request_headers", "response_headers"}

// others are all that v does not have.
func (v values) others() values {
	if !v.number {
		v.but = !v.but
		return v
	}
	spans := slices.Clone(v.spans)
	slices.SortFunc(spans, func(a, b [2]float64) int { return cmp.Compare(a[0], b[0]) })
	out := values{number: true}
	from := math.Inf(-1)
	for _, s := range spans {
		if s[0] > from {
			out.spans = append(out.spans, [2]float64{from, math.Nextafter(s[0], math.Inf(-1))})
		}
		if math.IsInf(s[1], 1) {
			return out
		}
		from = max(from, math.Nextafter(s[1], math.Inf(1)))
	}
	out.spans = append(out.spans, [2]float64{from, math.Inf(1)})
	return out
}

// and is what both have. Of texts it is at least that.
func (v values) and(w values) values {
	if v.number {
		out := values{number: true}
		for _, a := range v.spans {
			for _, b := range w.spans {
				if x := [2]float64{max(a[0], b[0]), min(a[1], b[1])}; x[0] <= x[1] {
					out.spans = append(out.spans, x)
				}
			}
		}
		return out
	}
	switch {
	case v.but && w.but:
		v.texts = slices.Concat(v.texts, w.texts)
	case v.but:
		return w.and(v)
	default:
		v.texts = slices.DeleteFunc(slices.Clone(v.texts), func(s string) bool {
			if w.but {
				return slices.Contains(w.texts, s)
			}
			return !slices.ContainsFunc(w.texts, func(t string) bool { return strings.EqualFold(s, t) })
		})
	}
	return v
}

func (v values) none() bool {
	if v.number {
		return len(v.spans) == 0
	}
	return !v.but && len(v.texts) == 0
}

// size is how much there is to look at.
func (v values) size() int { return len(v.spans) + len(v.texts) }

// ---- two lines that say different things ----

// Clash are two rules that can fit at the same time and say different things, and nothing
// tells which one counts.
type Clash struct{ One, Other *Rule }

// maxPairs is how many pairs of lines are compared.
const maxPairs = 1 << 20

// group is a thing that only one rule can say, as where a connection goes.
type group struct {
	trigger, what string
	priority      int
}

type said struct {
	r     *Rule
	value string
}

// sayings are what a rule says in each group.
func (s *Set) sayings(r *Rule, outside bool) map[group]string {
	out := map[group]string{}
	p := r.priority
	if outside {
		p, _ = s.Weight(r)
	}
	for _, c := range claims(r) {
		out[group{r.Trigger, r.kind() + " " + c.name, p}] = c.value
	}
	if !outside { // no two texts have a variable with the same name
		for _, d := range r.Do {
			if d.Name == "set" {
				out[group{r.Trigger, "set " + d.Args[0].Value.Text, p}] = d.key()
			}
		}
	}
	return out
}

// kind is the action of a rule that excludes others.
func (r *Rule) kind() string {
	for _, d := range r.Do {
		if d.Name != "set" && d.Name != prioritize {
			return d.Name
		}
	}
	return ""
}

// clashes finds the lines that collide. outside: only those of different texts. full
// false: there were too many to compare.
func (s *Set) clashes(outside bool) (out []Clash, full bool) {
	groups := map[group][]said{}
	values := map[group]string{}
	differ := map[group]bool{}
	var order []group
	for _, r := range s.Rules {
		if r.Out || !outside && s.ordered(r.Part) {
			continue
		}
		for g, v := range s.sayings(r, outside) {
			if was, had := values[g]; !had {
				values[g] = v
				order = append(order, g)
			} else if was != v {
				differ[g] = true
			}
			groups[g] = append(groups[g], said{r, v})
		}
	}
	full = true
	pairs := 0
	had := map[*Rule]bool{}
	for _, g := range order {
		if !differ[g] {
			continue
		}
		list := groups[g]
		rules := make([]*Rule, len(list))
		for i, x := range list {
			rules[i] = x.r
		}
		near := newIndex(rules)
		for i, x := range list {
			if had[x.r] {
				continue
			}
			var names []string
			keys, _ := anchors(x.r.Target)
			for _, k := range keys {
				v := k.m.site.Value
				if names = append(names, v); k.m.site.Kind != match.Exact {
					names = append(names, "x."+v)
				}
			}
			for _, j := range near.near(names) {
				y := list[j]
				if int(j) == i || x.value == y.value || outside == (x.r.Part == y.r.Part) || len(keys) == 0 && int(j) > i {
					continue // of two without a name each pair comes once
				}
				if pairs++; pairs > maxPairs {
					return out, false
				}
				if meet(x.r, y.r) {
					had[x.r] = true
					out = append(out, Clash{x.r, y.r})
					break
				}
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Clash) int { return a.One.order(b.One) })
	return out, full
}

// meet: both can fit at once, and none is for a smaller site than the other.
func meet(r, o *Rule) bool {
	a, b := alternatives(r.Target), alternatives(o.Target)
	apart := a != nil && b != nil
	for _, x := range a {
		for _, y := range b {
			if k := relate(x, y); k == relSame || k == relCross {
				apart = false
			}
		}
	}
	if apart {
		return false
	}
	for _, both := range [][2]*Node{{r.Target, o.Target}, {o.Target, r.Target}} {
		x := &so{deep: true}
		if x.add(both[0]) || x.add(both[1]) {
			return false
		}
	}
	return true
}

// collide tells of the lines that can both fit, and say different things.
func (c *checker) collide() {
	list, full := c.set.clashes(false)
	if !full {
		r := c.set.Rules[0]
		c.fail(&Error{r.Pos, r.End, "there are too many lines here that could fit together and say different things"})
	}
	for _, x := range list {
		at, line := x.One, x.Other
		if at.order(line) < 0 {
			at, line = line, at
		}
		if at.order(line) == 0 {
			c.fail(&Error{at.Pos, at.End, "this line says two different things for the same"})
			continue
		}
		c.fail(&Error{at.Pos, at.End, fmt.Sprintf("this line and line %d can both fit, and they say different things. Write a condition that only one of them has, or prioritize(10) behind the one that counts", 1+strings.Count(c.src[:line.Pos], "\n"))})
	}
}

// Clashes are the lines of a policy and its lists of which nothing tells which one
// counts. To save such a policy is refused; where a list has changed by itself, what they
// are both for is blocked (Decision.Against).
func (s *Set) Clashes() []Clash {
	if len(s.old) < 2 || s.ordered(0) {
		return nil
	}
	out, _ := s.clashes(true)
	return out
}
