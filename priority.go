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
func (p *Place) actions(old, pre22 bool) []Action {
	return slices.DeleteFunc(slices.Clone(p.Actions), func(a Action) bool { return old && a.New || pre22 && a.New22 })
}

// facts are those that a text has.
func (p *Place) facts(old bool) []Fact {
	if !old {
		return p.Facts
	}
	return slices.DeleteFunc(slices.Clone(p.Facts), func(f Fact) bool { return f.New })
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

// claims are those of a rule. Each argument of drop counts by itself: what one line
// leaves out, another one can say. Of two lengths of time (for:) the longer one counts,
// and what is shared is shared with all that the lines name.
func claims(r *Rule) (out []claim) {
	for _, d := range r.Do {
		switch d.Name {
		case "drop": // of route the longest time and all that share it count
			for _, a := range d.Args {
				if a.Name == "reply" || a.Name == "dns" || a.Name == cutWord {
					out = append(out, claim{a.Name, key(a.Value), a.Value})
				}
			}
		case "redirect", "fake":
			out = append(out, claim{value: d.key()})
		case "rewrite": // it takes the place of the path that its line names
			out = append(out, claim{value: d.key() + "\x00" + strings.Join(slices.Compact(slices.Sorted(slices.Values(pathsOf(r.Target)))), "\x00")})
		}
	}
	return out
}

// pathsOf are the paths of the sites in a condition.
func pathsOf(n *Node) (out []string) {
	if n.Op == OpSite && n.m.path != "" {
		out = append(out, n.m.path)
	}
	for _, k := range n.Kids {
		if n.Op != OpNot {
			out = append(out, pathsOf(k)...)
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

// Over compares two rules that exclude each other by their numbers, and by their order in
// version 2: above 0, if r comes before o.
func (s *Set) Over(r, o *Rule) int { return s.over(r, o) }

// Weight are the numbers of a rule as they count outside of its text: that of
// prioritize, and that of its action.
func (s *Set) Weight(r *Rule) (priority, number int) {
	if r.priority < -MaxPriority || r.priority > MaxPriority { // see Weakest and leaving
		return r.priority, r.number
	}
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
	waits   bool // which site is the smaller one is not certain yet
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
			if s.over(r, best[r.Part]) != 0 {
				continue
			}
			beaten := false
			for part, o := range best {
				beaten = beaten || part != r.Part && s.over(o, r) > 0
			}
			if !beaten {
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
		one := rules[0]
		if len(said[name]) > 1 {
			value := func(r *Rule) string { return claimOf(r, name).value }
			var against *Rule
			var unsure bool
			one, against, unsure = s.smallest(rules, value, ask)
			v.waits = v.waits || unsure
			rules = saying(rules, value, value(one))
			if against != nil && v.against == nil {
				v.against = against
			}
		}
		v.args[name] = claimOf(one, name).node
		if name == "" {
			v.one, v.with = one, rules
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

// maxSmaller is how many sites are compared for one connection. A list could have
// thousands that all fit: what they are about is then blocked, as it is not known.
const maxSmaller = 1 << 16

// smallest is a rule of which no other one is for a smaller site that fits now. against is
// one for which that is so too, and that has another value. unsure: that can change once
// more is known.
func (s *Set) smallest(list []*Rule, value func(*Rule) string, ask *asking) (one, against *Rule, unsure bool) {
	at := make([]here, len(list))
	m := 0
	for i, r := range list {
		at[i] = s.here(r, ask)
		unsure = unsure || at[i].unsure
		if i > 0 && at[i].smaller(at[m]) {
			m = i
		}
	}
	is := value(list[m])
	found := []int{m} // what others are above
	left := maxSmaller
	for i, r := range list {
		if value(r) == is || slices.ContainsFunc(found, func(j int) bool { left--; return at[j].smaller(at[i]) }) {
			continue
		}
		j := slices.IndexFunc(at, func(x here) bool { left--; return x.smaller(at[i]) })
		if j < 0 || left < 0 {
			return list[m], r, unsure
		}
		found = append(found, j)
	}
	return list[m], nil, unsure
}

// here is what a rule names of what is asked for.
type here struct {
	name    int // the first one of the names that fits; -1: an address, or no site
	sites   [][]*Node
	unknown bool // there are too many to compare
	unsure  bool // one of them could still fit
}

// Smaller reports whether the site that r names is in the one that o names, whatever is
// asked for. false also if that is not known.
func Smaller(r, o *Rule) bool {
	a, b := alternatives(r.Target), alternatives(o.Target)
	return a != nil && b != nil && here{sites: a}.smaller(here{sites: b})
}

// smaller: what h names is in what o names. Of several names, the one that was asked for
// comes before those that it is an alias of.
func (h here) smaller(o here) bool {
	if h.unknown || o.unknown {
		return false
	}
	if h.name >= 0 && o.name >= 0 && h.name != o.name {
		return h.name < o.name
	}
	return slices.ContainsFunc(h.sites, func(a []*Node) bool {
		return !slices.ContainsFunc(o.sites, func(b []*Node) bool { return relate(a, b) != relIn })
	})
}

func (s *Set) here(r *Rule, c *asking) here {
	names := r.names(c.Case)
	if len(names) == 0 {
		names = []string{""}
	}
	all := alternatives(r.Target)
	h := here{name: -1, unknown: all == nil}
	for i, name := range names {
		if k := s.is(r.Target, c, name, false); k != YesSure {
			h.unsure = h.unsure || k == Maybe
			continue
		}
		for _, a := range all {
			fits := YesSure
			for _, n := range a {
				fits = min(fits, s.is(n, c, name, false))
			}
			switch fits {
			case Maybe:
				h.unsure = true
			case YesSure:
				h.sites = append(h.sites, a)
				if slices.ContainsFunc(a, func(n *Node) bool { return n.Op == OpSite }) {
					h.name = i
				}
			}
		}
		return h
	}
	return h
}

// beaten are what gives a variable a value, or turns a policy on or off, where another
// line that fits comes before it. Of a policy that is turned on and off without a number
// that tells, both stay: then it is on. list has each trigger of a line that fits.
func (s *Set) beaten(list []*Rule, ask *asking) (out map[*Do]bool) {
	type one struct {
		r  *Rule
		do *Do
		at int // in its line
	}
	by := map[string][]one{}
	for _, r := range list {
		if s.ordered(r.Part) {
			continue
		}
		for i, d := range r.Do {
			if on := gives(d); on != "" {
				by[on] = append(by[on], one{r, d, i})
			}
		}
	}
	for on, list := range by {
		// Of those in one sequence the last one stays.
		var last []one
		for _, x := range list {
			if on[0] == '$' && slices.ContainsFunc(list, func(y one) bool {
				return inOrder(x.r, y.r) && y.r.Pos > x.r.Pos
			}) {
				if out == nil {
					out = map[*Do]bool{}
				}
				out[x.do] = true
			} else {
				last = append(last, x)
			}
		}
		list = last
		if !slices.ContainsFunc(list, func(x one) bool { return x.do.key() != list[0].do.key() }) {
			continue
		}
		isVar := on[0] == '$'
		number := func(r *Rule) int {
			if isVar { // all of them are in one text
				return r.priority
			}
			n, _ := s.Weight(r)
			return n
		}
		top := slices.MaxFunc(list, func(x, y one) int { return number(x.r) - number(y.r) })
		var rules []*Rule
		for _, x := range list {
			if number(x.r) == number(top.r) {
				rules = append(rules, x.r)
			}
		}
		if isVar {
			value := func(r *Rule) string { return valueOf(r, on[1:]) }
			one, _, _ := s.smallest(rules, value, ask)
			rules = saying(rules, value, value(one)) // of these the longest time counts
		}
		wins := map[*Rule]bool{}
		for _, r := range rules {
			wins[r] = true
		}
		long := -1.0
		if isVar {
			for _, x := range list {
				if wins[x.r] {
					long = max(long, lasts(x.do))
				}
			}
		}
		type place struct {
			part, pos, at int
		}
		stays := map[place]bool{} // a line is done once, for whichever of its triggers
		for _, x := range list {
			if wins[x.r] && (!isVar || lasts(x.do) == long) {
				stays[place{x.r.Part, x.r.Pos, x.at}] = true
			}
		}
		for _, x := range list {
			if !stays[place{x.r.Part, x.r.Pos, x.at}] {
				if out == nil {
					out = map[*Do]bool{}
				}
				out[x.do] = true
			}
		}
	}
	return out
}

// gives is what an action gives a value of which there is only one; "": nothing.
func gives(d *Do) string {
	switch d.Name {
	case "set":
		return "$" + d.Args[0].Value.Text
	case "turn_on", "turn_off":
		return " " + d.Args[0].Value.Text
	}
	return ""
}

// valueOf is what a rule gives a variable.
func valueOf(r *Rule, name string) string {
	for _, d := range r.Do {
		if gives(d) == "$"+name {
			return key(d.Args[1].Value)
		}
	}
	return ""
}

// saying are the rules with this value.
func saying(list []*Rule, value func(*Rule) string, is string) (out []*Rule) {
	for _, r := range list {
		if value(r) == is {
			out = append(out, r)
		}
	}
	return out
}

// lasts is for how long a set(...) holds. Of two with the same time the one that is renewed
// has more.
func lasts(d *Do) float64 {
	if n := d.Arg("for"); n != nil && n.Value().Num >= 0 {
		if v := n.Value(); v.Kind == Life && v.Text == Fixed {
			return v.Num - 1e-6
		} else {
			return v.Num
		}
	}
	return math.Inf(1)
}

// Counts tells a place that carries its rules out one by one what counts of those that
// certainly fit, as Decide does: which rules with an action that excludes others, and
// what gives a variable its value. against: two rules of different texts say different
// things, and nothing tells which counts. one is then the first of the two.
func (s *Set) Counts(fitting []*Rule, c *Case) (does func(r *Rule, do *Do) bool, one, against *Rule) {
	ask := &asking{Case: c}
	var list []*Rule
	for _, r := range fitting {
		if r.number > 0 {
			list = append(list, r)
		}
	}
	v, not := s.choose(list, ask), s.beaten(fitting, ask)
	return func(r *Rule, do *Do) bool {
		if do.Name == r.does {
			return v.against == nil && slices.Contains(v.with, r)
		}
		return !not[do]
	}, v.one, v.against
}

// inOrder: both are in the same sequence, in two lines of it.
func inOrder(r, o *Rule) bool {
	return r.Seq > 0 && r.Seq == o.Seq && r.Part == o.Part && r.Pos != o.Pos
}

// Weakest is a copy of the rule that counts after all that say something else, whichever
// text they are in.
func (r *Rule) Weakest() *Rule {
	x := *r
	x.priority = -MaxPriority - 1
	return &x
}

// Priority is what prioritize says of the rule inside of its text.
func (r *Rule) Priority() int { return r.priority }

// InOrder reports whether the lines of one of the texts have an order.
func (s *Set) InOrder(part int) bool { return s.ordered(part) }

// Meet reports whether both rules can fit the same; true also if that is not known.
func Meet(r, o *Rule) bool {
	if r.Trigger != o.Trigger {
		return false
	}
	x := holding(r, o)
	return !x.add(r.Target) && !x.add(o.Target)
}

// DoKey is the same for two actions that are the same one, with the same arguments.
// What stands in front of then is a part of it.
func DoKey(d *Do) string {
	if d.After != nil {
		return DoKey(d.After) + "\x00then " + d.key()
	}
	return d.key()
}

// NodeKey is the same for two that are written the same. nil: "".
func NodeKey(n *Node) string {
	if n == nil {
		return ""
	}
	return key(n)
}

// Excludes: no other action that excludes others can be done with what r does.
func (r *Rule) Excludes() bool { return !r.Out && r.number > 0 }

// OldPolicy: the policy's own text is in version 2.
func (s *Set) OldPolicy() bool { return s.ordered(0) }

// Ordered reports whether all lines have an order, as in version 2.
func (s *Set) Ordered() bool { return !slices.Contains(s.old, false) }

// Apart reports whether no site of the one rule is one of the other.
func Apart(r, o *Rule) bool {
	a, b := alternatives(r.Target), alternatives(o.Target)
	return a != nil && b != nil && !slices.ContainsFunc(a, func(x []*Node) bool {
		return slices.ContainsFunc(b, func(y []*Node) bool { return relate(x, y) != relNone })
	})
}

// maxAlternatives bounds them for one rule.
const maxAlternatives = 1 << 10

// alternatives are the sites that a condition names: one of these lists has to fit, all
// of it. An empty one is for every site. nil: there are too many to tell.
func alternatives(n *Node) [][]*Node {
	switch n.Op {
	case OpSite, OpAddr, OpNet:
		return [][]*Node{{n}}
	case OpOr:
		var out [][]*Node
		every := false // one that names no site is there once: app("A"|"B"|...) asks for none
		for _, k := range n.Kids {
			x := alternatives(k)
			if x == nil {
				return nil
			}
			for _, a := range x {
				if len(a) > 0 || !every {
					out = append(out, a)
				}
				every = every || len(a) == 0
			}
			if len(out) > maxAlternatives {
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
	case p.Kind == match.Glob && q.Kind == match.Glob && !begin(p, q) && !begin(q, p):
		return relNone
	case whole && all, e != "" && f != "" && !strings.HasSuffix(e, f) && !strings.HasSuffix(f, e):
		return relNone
	}
	return relCross
}

// begin: p can begin as q does.
func begin(p, q pattern) bool {
	return strings.HasPrefix(p.Value[:strings.IndexAny(p.Value, "*?")], q.Value[:strings.IndexAny(q.Value, "*?")])
}

// ending is what all names of a pattern end with, with a dot in front where one begins
// there. whole: nothing but that is asked of them.
func ending(p pattern) (end string, whole bool) {
	switch p.Kind {
	case match.Suffix, match.Exact, match.Subdomains:
		return "." + p.Value, true
	case match.Glob:
		return p.Value[strings.LastIndexAny(p.Value, "*?")+1:], false
	}
	return "", false
}

// hostIn: all names of p are among those of m.
func hostIn(p pattern, m *matcher) bool {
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
		case match.Glob:
			return globIn(p.Value, q.Value)
		}
	}
	return false
}

// globIn: each name that fits p fits q.
func globIn(p, q string) bool {
	if len(p)*len(q) > 1<<12 {
		return false
	}
	type at struct {
		i, j int
		some bool // the ** at j has a letter
	}
	done := map[at]bool{}
	var in func(i, j int, some bool) bool
	in = func(i, j int, some bool) bool {
		k := at{i, j, some}
		if done[k] {
			return false
		}
		done[k] = true
		two := func(s string, i int) bool { return strings.HasPrefix(s[i:], "**") }
		next, letter, dots := i, true, false // what stands at i of p
		switch {
		case i == len(p):
			letter = false
		case two(p, i):
			next, dots = i+2, true
		case p[i] == '*':
			next, letter = i+1, false
		default:
			next, dots = i+1, p[i] == '.'
		}
		switch {
		case j == len(q):
			return i == len(p)
		case two(q, j):
			return some && in(i, j+2, false) || i < len(p) && in(next, j, some || letter)
		case q[j] == '*':
			return in(i, j+1, false) || i < len(p) && !dots && in(next, j, false)
		case i == len(p) || p[i] == '*':
			return false
		case q[j] == '?':
			return p[i] != '.' && in(next, j+1, false)
		}
		return p[i] == q[j] && in(next, j+1, false)
	}
	return in(0, 0, false)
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
		return strings.HasPrefix(begin, q+"/")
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
	exact  bool // capital letters are other ones, as in variables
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
	if n.Op == OpRef { // it stands alone, so it is yes or no
		return "$" + n.Text, values{number: true, spans: [][2]float64{{1, 1}}}, true
	}
	if n.Op == OpStart {
		return "on", values{texts: []string{n.m.value.Text}}, true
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
	if n.Kids[0].Op == OpRef {
		v.exact = true
		return "$" + n.Kids[0].Text, v, true
	}
	return key(n.Kids[0]), v, true
}

// severalOf are the facts that can have several values, or none.
var severalOf = []string{"extension", "request_header", "response_header", "param", "request_headers", "response_headers"}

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
			if w.but || v.exact {
				return w.but == slices.Contains(w.texts, s)
			}
			return !slices.ContainsFunc(w.texts, func(t string) bool { return strings.EqualFold(s, t) })
		})
	}
	return v
}

// apart: they have nothing in common.
func (v *values) apart(w *values) bool {
	if !v.number {
		return v.and(*w).none()
	}
	for _, a := range v.spans {
		for _, b := range w.spans {
			if a[0] <= b[1] && b[0] <= a[1] {
				return false
			}
		}
	}
	return true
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
type Clash struct {
	One, Other *Rule
	// Change: they change the same, and it depends on the order what comes of it. Back:
	// both are in a sequence, and the later one changes what was passed on already.
	Change, Back bool
	// Unknown, with Change: it would go together if it were known what this is.
	Unknown *Unknown
}

// maxCompared is how many pairs of sites are compared.
const maxCompared = 1 << 24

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
		out[group{r.Trigger, r.does + " " + c.name, p}] = c.value
	}
	if !outside { // no two texts have a variable with the same name
		for _, d := range r.Do {
			if d.Name == "set" {
				out[group{r.Trigger, "set " + d.Args[0].Value.Text, p}] = key(d.Args[1].Value)
			}
		}
	}
	return out
}

// lying is where the sites of a rule lie, kept while many are compared.
type lying struct {
	sites [][]*Node // nil: too many to tell
	only  bool      // nothing but these decides
	facts *so       // what it says of facts
	can   []canBe   // the same, sorted by fact
	never bool
}

type canBe struct {
	fact string
	values
}

func (c *comparing) of(r *Rule) *lying {
	l := c.made[r]
	if l == nil {
		l = &lying{sites: alternatives(r.Target), only: positive(r.Target), facts: holding(r)}
		kids := []*Node{r.Target}
		for len(kids) > 0 {
			k := kids[0]
			if kids = kids[1:]; k.Op == OpAnd {
				kids = append(kids, k.Kids...)
			} else if _, _, ok := valuesOf(k); ok {
				l.never = l.never || l.facts.add(k)
			}
		}
		for fact, v := range l.facts.can {
			l.can = append(l.can, canBe{fact, v})
		}
		slices.SortFunc(l.can, func(a, b canBe) int { return cmp.Compare(a.fact, b.fact) })
		c.made[r] = l
	}
	return l
}

// positive: there are only sites in it, and nothing that it leaves out.
func positive(n *Node) bool {
	switch n.Op {
	case OpAnd, OpOr:
		return !slices.ContainsFunc(n.Kids, func(k *Node) bool { return !positive(k) })
	case OpSite, OpAddr, OpNet:
		return true
	}
	return false
}

// comparing is one look for lines that collide.
type comparing struct {
	*Set
	made map[*Rule]*lying
	left int
	// strong are the rules that can come before others: see lost.
	strong []*Rule
	gone   map[*Rule]bool
	first  map[*Rule]bool
	quick  int
}

// skips counts what takes next to no time.
func (c *comparing) skips(n int) {
	if c.quick += n; c.quick >= 32 {
		c.left--
		c.quick -= 32
	}
}

// relations calls f with how each site of the one lies to each of the other, until f
// says that it is enough. ok false: that is not known.
func (c *comparing) relations(r, o *lying, f func(rel) bool) (ok bool) {
	if r.sites == nil || o.sites == nil {
		c.left--
		return false
	}
	for _, x := range r.sites {
		for _, y := range o.sites {
			if c.left--; c.left < 0 {
				return false
			}
			if f(relate(x, y)) {
				return true
			}
		}
	}
	return true
}

// meet: both can fit at once, and none is for a smaller site than the other.
func (c *comparing) meet(r, o *Rule) bool {
	x, y := c.of(r), c.of(o)
	if x.never || y.never {
		return false
	}
	c.skips(8)
	for i, j := 0, 0; i < len(x.can) && j < len(y.can); { // the quick way
		v, w := &x.can[i], &y.can[j]
		switch k := cmp.Compare(v.fact, w.fact); {
		case k < 0:
			i++
		case k > 0:
			j++
		case v.number == w.number && v.apart(&w.values):
			return false
		default:
			i, j = i+1, j+1
		}
	}
	apart := true
	if ok := c.relations(x, y, func(k rel) bool { apart = k != relSame && k != relCross; return !apart }); ok && apart {
		return false
	}
	for _, both := range [][2]*Node{{r.Target, o.Target}, {o.Target, r.Target}} {
		c.left -= (len(x.sites)+1)*(len(y.sites)+1) + size(r.Target)*size(o.Target)/4
		x := holding(r, o)
		if x.add(both[0]) || x.add(both[1]) {
			return false
		}
	}
	return true
}

// lost: wherever r fits, a line that comes before it does too.
func (c *comparing) lost(r *Rule) bool {
	is, had := c.gone[r]
	if had {
		return is
	}
	is = slices.ContainsFunc(c.strong, func(o *Rule) bool {
		if c.skips(1); c.left < 0 || o == r || o.Trigger != r.Trigger || c.over(o, r) <= 0 {
			return false
		}
		return c.covers(o, r) && (o.Part == 0 || o.Part == r.Part || c.leads(o)) // the numbers of the policy count outside of it too
	})
	c.gone[r] = is
	return is
}

// covers: o fits wherever r does.
func (c *comparing) covers(o, r *Rule) bool {
	x, y := c.of(r), c.of(o)
	if o.asked && !r.asked || !y.only || x.sites == nil || y.sites == nil {
		return false
	}
	return !slices.ContainsFunc(x.sites, func(a []*Node) bool {
		return !slices.ContainsFunc(y.sites, func(b []*Node) bool {
			c.left--
			k := relate(a, b)
			return (k == relIn || k == relSame) && !slices.ContainsFunc(b, func(n *Node) bool { return n.Op == OpSite && n.m.named != nil })
		})
	})
}

// leads: no other line of its own text comes before it. Else it may not be what its text
// says, and so not come before one of another text. (Two sites can be names of one.)
func (c *comparing) leads(r *Rule) bool {
	is, had := c.first[r]
	if !had {
		is = !slices.ContainsFunc(c.strong, func(o *Rule) bool {
			c.skips(1)
			return o.Part == r.Part && o.Trigger == r.Trigger && c.over(o, r) > 0
		})
		c.first[r] = is
	}
	return is
}

// single are the values of which a fact can have only one, for the fact that most of the
// rules compare, as where each line is for another port. 0: none.
func (c *comparing) single(rules []*Rule) (of []int, with map[int][]int32) {
	type at struct{ fact, value string }
	count := map[string]int{}
	most := ""
	one := func(r *Rule, f func(at)) {
		for fact, v := range c.of(r).facts.can {
			if v.number && len(v.spans) == 1 && v.spans[0][0] == v.spans[0][1] || !v.number && !v.but && len(v.texts) == 1 {
				f(at{fact, fmt.Sprint(v.spans, v.texts)})
			}
		}
	}
	for _, r := range rules {
		one(r, func(x at) {
			if count[x.fact]++; count[x.fact] > count[most] || count[x.fact] == count[most] && x.fact < most {
				most = x.fact
			}
		})
	}
	of, with = make([]int, len(rules)), map[int][]int32{}
	ids := map[string]int{}
	for i, r := range rules {
		one(r, func(x at) {
			if x.fact == most {
				if ids[x.value] == 0 {
					ids[x.value] = len(ids) + 1
				}
				of[i] = ids[x.value]
			}
		})
		with[of[i]] = append(with[of[i]], int32(i))
	}
	return of, with
}

// clashes finds the lines that collide. outside: only those of different texts. much is
// where there were too many to compare; nil: all were.
func (s *Set) clashes(outside bool) (out []Clash, much *Rule) {
	groups := map[group][]said{}
	values := map[group]string{}
	differ := map[group]bool{}
	var order []group
	c := &comparing{Set: s, made: map[*Rule]*lying{}, left: maxCompared, gone: map[*Rule]bool{}, first: map[*Rule]bool{}}
	for _, r := range s.Rules {
		if r.Out || !outside && s.ordered(r.Part) {
			continue
		}
		if r.number > 0 {
			c.strong = append(c.strong, r)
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
		of, with := c.single(rules)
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
			var others []int32
			if n := len(with[0]) + len(with[of[i]]); of[i] > 0 && n < 100 {
				others = slices.Concat(with[of[i]], with[0])
			} else {
				others = near.near(names)
			}
			for _, j := range others {
				y := list[j]
				if c.skips(1); of[i] > 0 && of[j] > 0 && of[i] != of[j] {
					continue
				}
				if int(j) == i || x.value == y.value || outside == (x.r.Part == y.r.Part) || len(keys) == 0 && int(j) > i {
					continue // of two without a name each pair comes once
				}
				if c.left < 0 {
					return out, x.r
				}
				if c.meet(x.r, y.r) {
					isVar := strings.HasPrefix(g.what, "set ")
					if isVar && inOrder(x.r, y.r) {
						continue // the last one that fits stays
					}
					if !isVar && c.lost(x.r) {
						break
					} else if !isVar && c.lost(y.r) {
						continue
					}
					had[x.r] = true
					out = append(out, Clash{One: x.r, Other: y.r})
					break
				}
			}
		}
	}
	if s.place.Changes != nil {
		out = append(out, s.place.Changes(s, outside)...)
	}
	slices.SortStableFunc(out, func(a, b Clash) int { return a.One.order(b.One) })
	return out, nil
}

// collide tells of the lines that can both fit, and say different things.
func (c *checker) collide() {
	list, r := c.set.clashes(false)
	if r != nil {
		c.fail(&Error{r.Pos, r.End, "there are too many lines here that could fit together and say different things"})
	}
	for _, x := range list {
		at, line := x.One, x.Other
		if at.order(line) < 0 {
			at, line = line, at
		}
		tell := c.fail
		if c.asksCall(at.Target) || c.asksCall(line.Target) { // see wrong
			tell = c.onSave
		}
		n := 1 + strings.Count(c.src[:line.Pos], "\n")
		var of string // a name of which it is not known what it is, and the line because of which
		from := 0
		if u := x.Unknown; u != nil {
			if of = shown(u.Name); u.From != nil {
				from = 1 + strings.Count(c.src[:u.From.Pos], "\n")
			}
		}
		switch {
		case x.Back && (at.Does("slow") != nil || line.Does("slow") != nil):
			tell(&Error{at.Pos, at.End, "slow has a place of its own: behind the body of a request, and between the headers and the body of an answer. Write it in that order, or outside of the sequence"})
			continue
		case x.Back:
			tell(&Error{at.Pos, at.End, fmt.Sprintf("a request goes before its answer, and in both an extension is asked first, then come the headers and then the body. So line %d of this sequence comes behind this line in any case: swap the two", n)})
			continue
		case of != "" && x.Unknown.Much && at.order(line) == 0:
			tell(&Error{at.Pos, at.End, fmt.Sprintf("there is too much that %s can be to tell whether two changes of this line go together. Write a sequence { } with a line for each", of)})
			continue
		case of != "" && x.Unknown.Much:
			tell(&Error{at.Pos, at.End, fmt.Sprintf("there is too much that %s can be to tell whether this line and line %d go together. Write both in one sequence { }, a condition that only one of them has, or prioritize(10) behind the one that counts", of, n)})
			continue
		case of != "" && at.order(line) == 0 && from > 0:
			tell(&Error{at.Pos, at.End, fmt.Sprintf("two changes of this line do not go together unless it is sure what %s is, and line %d gives it a value that is known only later. Write a sequence { } with a line for each", of, from)})
			continue
		case of != "" && at.order(line) == 0:
			tell(&Error{at.Pos, at.End, fmt.Sprintf("two changes of this line do not go together unless it is sure what %s is, and it can be anything. Write a sequence { } with a line for each", of)})
			continue
		case of != "" && from > 0:
			tell(&Error{at.Pos, at.End, fmt.Sprintf("this line and line %d do not go together unless it is sure what %s is, and line %d gives it a value that is known only later. Write both in one sequence { }, a condition that only one of them has, or prioritize(10) behind the one that counts", n, of, from)})
			continue
		case of != "":
			tell(&Error{at.Pos, at.End, fmt.Sprintf("this line and line %d do not go together unless it is sure what %s is, and it can be anything. Write both in one sequence { }, a condition that only one of them has, or prioritize(10) behind the one that counts", n, of)})
			continue
		case x.Change && at.order(line) == 0:
			tell(&Error{at.Pos, at.End, "two changes of this line do not go together, as nothing says which one is made first. Write a sequence { } with a line for each"})
			continue
		case x.Change:
			tell(&Error{at.Pos, at.End, fmt.Sprintf("this line and line %d can both change the same text, and nothing says which one is made first. Write both in one sequence { }, a condition that only one of them has, or prioritize(10) behind the one that counts", n)})
			continue
		case at.order(line) == 0:
			tell(&Error{at.Pos, at.End, "this line says two different things for the same"})
			continue
		}
		tell(&Error{at.Pos, at.End, fmt.Sprintf("this line and line %d can both fit, and they say different things. Write a condition that only one of them has, or prioritize(10) behind the one that counts", n)})
	}
}

// Clashes are the lines of a policy and its lists of which nothing tells which one
// counts. To save such a policy is refused; where a list has changed by itself, what they
// are both for is blocked (Decision.Against).
//
// much is not nil where there were too many to compare: then it is not known whether there
// are more, and the policy is not to be saved either.
func (s *Set) Clashes() (list []Clash, much *Rule) {
	if len(s.old) < 2 || s.ordered(0) {
		return nil, nil
	}
	return s.clashes(true)
}
