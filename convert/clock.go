package convert

import (
	"cmp"
	"slices"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// What time it is is the same for the whole router. So its rules are written for the time
// that it is now, and written again when that changes which of them count:
//
//	~ads and time in 22:00..07:00 -> drop       at 21:59  (nothing)
//	                                            at 22:00  drop:~ads
//
// A way is which of the conditions on the time hold.

// Times are the conditions of rules on the time.
type Times struct {
	set   *hiss.Set
	conds []*hiss.Node
	at    map[string]int // by hiss.NodeKey
	of    map[*hiss.Node]int
}

// Unset is the way as long as the clock of the router is not set. Then no rule is known
// not to count: what blocks does, and what routes does too. What leads elsewhere blocks,
// and a line with ! leaves nothing out. Nothing is remembered (for:), as it would last
// longer than the clock is not set.
const Unset = "?"

// TimesOf finds them. nil: what the rules do does not depend on the time. The rules that
// the clock starts are not among them.
func TimesOf(s *hiss.Set) *Times {
	t := &Times{at: map[string]int{}, of: map[*hiss.Node]int{}}
	var find func(n *hiss.Node)
	find = func(n *hiss.Node) {
		if n == nil {
			return
		}
		if !timely(n) {
			for _, k := range n.Kids {
				find(k)
			}
			return
		}
		key := hiss.NodeKey(n)
		i, had := t.at[key]
		if !had {
			i = len(t.conds)
			t.at[key] = i
			t.conds = append(t.conds, n)
		}
		t.of[n] = i
	}
	for _, r := range s.Rules {
		if r.Trigger != "time" {
			find(r.Target)
		}
	}
	if len(t.conds) == 0 {
		return nil
	}
	t.set = s.Having(nil)
	return t
}

// timely: it asks what time it is.
func timely(n *hiss.Node) bool {
	return n.Op == hiss.OpCompare && n.Kids[0].Op == hiss.OpFact && isTime(n.Kids[0].Text)
}

func isTime(fact string) bool { return fact == "time" || fact == "weekday" || fact == "night_of" }

// Way is the way at this moment.
func (t *Times) Way(now time.Time) string {
	if t == nil {
		return ""
	}
	out := make([]byte, len(t.conds))
	c := &hiss.Case{Ask: func(fact string, _ map[string]*hiss.Node) (hiss.Value, bool) { return ruleset.TimeFact(now, fact) }}
	for i, n := range t.conds {
		out[i] = '0'
		if t.set.Fits(&hiss.Rule{Target: n}, c) == hiss.YesSure {
			out[i] = '1'
		}
	}
	return string(out)
}

// Ways are all that there are in a week, each once, up to most and one more.
func (t *Times) Ways(most int) (out []string) {
	if t == nil {
		return nil
	}
	minutes := []int{0, 12 * 60} // when the day changes, and the night
	for _, n := range t.conds {
		v := n.Value()
		for _, v := range append(v.List, v) {
			if v.Kind == hiss.Time {
				minutes = append(minutes, int(v.Num), int(v.Num)+1)
				if v.Range {
					minutes = append(minutes, int(v.To), int(v.To)+1)
				}
			}
		}
	}
	slices.Sort(minutes)
	minutes = slices.Compact(minutes)
	had := map[string]bool{}
	for day := 1; day <= 7; day++ {
		for _, m := range minutes {
			if m >= 24*60 {
				continue
			}
			w := t.Way(time.Date(2024, 1, day, m/60, m%60, 0, 0, time.UTC))
			if !had[w] {
				had[w] = true
				if out = append(out, w); len(out) > most {
					return out
				}
			}
		}
	}
	return out
}

// Rules are those of s that can count in this way, without what they say of the time. s is
// what TimesOf was given, or has the same conditions.
func (t *Times) Rules(s *hiss.Set, way string) *hiss.Set {
	if t == nil {
		return s
	}
	var rules []*hiss.Rule
	for _, r := range s.Rules {
		if r.Trigger == "time" || r.Target == nil {
			rules = append(rules, r)
			continue
		}
		n, is := t.cut(r.Target, way, r.Out)
		switch {
		case n == r.Target:
			rules = append(rules, r)
			continue
		case is == hiss.No:
			continue
		}
		x := *r
		if x.Target = n; n == nil { // it is for no site, and ForRouter tells
			x.Target = t.conds[0]
		}
		if way == Unset {
			x.Do = unset(r)
		}
		if way == Unset && r.Does("route") != nil { // it opens nothing that another one blocks
			x = *x.Weakest()
		}
		rules = append(rules, &x)
	}
	return s.Having(rules)
}

// unset is what a rule does until the clock is set.
func unset(r *hiss.Rule) []*hiss.Do {
	if r.Does("redirect") != nil {
		return []*hiss.Do{{Name: "drop"}}
	}
	var out []*hiss.Do
	for _, d := range r.Do {
		x := *d
		x.Args = slices.DeleteFunc(slices.Clone(d.Args), func(a hiss.Arg) bool { return a.Name == "for" || a.Name == "share" })
		out = append(out, &x)
	}
	return out
}

// cut works out what n says of the time. nil: nothing else is left, and it is that.
func (t *Times) cut(n *hiss.Node, way string, neg bool) (*hiss.Node, hiss.Sure) {
	sure := func(b bool) hiss.Sure {
		if b {
			return hiss.YesSure
		}
		return hiss.No
	}
	switch {
	case timely(n):
		i, ok := t.of[n]
		if !ok {
			i, ok = t.at[hiss.NodeKey(n)]
		}
		if way == Unset || !ok || i >= len(way) {
			return nil, sure(!neg)
		}
		return nil, sure(way[i] == '1')
	case n.Op == hiss.OpNot:
		k, is := t.cut(n.Kids[0], way, !neg)
		switch {
		case k == n.Kids[0]:
			return n, hiss.Maybe
		case k == nil:
			return nil, hiss.YesSure - is
		}
		return &hiss.Node{Op: hiss.OpNot, Kids: []*hiss.Node{k}}, hiss.Maybe
	case n.Op == hiss.OpAnd || n.Op == hiss.OpOr:
		end := sure(n.Op == hiss.OpOr) // one of these is enough
		var kids []*hiss.Node
		same := true
		for _, k := range n.Kids {
			x, is := t.cut(k, way, neg)
			if x == nil && is == end {
				return nil, end
			}
			same = same && x == k
			if x != nil {
				kids = append(kids, x)
			}
		}
		switch {
		case same:
			return n, hiss.Maybe
		case len(kids) == 0:
			return nil, hiss.YesSure - end
		case len(kids) == 1:
			return kids[0], hiss.Maybe
		}
		return &hiss.Node{Op: n.Op, Kids: kids}, hiss.Maybe
	}
	return n, hiss.Maybe
}

// started says why a router cannot carry out a rule that the clock starts.
func started(r *hiss.Rule) (why string) {
	set, _ := sets(r)
	for _, do := range r.Do {
		if do.Name != "turn_on" && do.Name != "turn_off" && do.Name != "set" && do.Name != "cut" {
			return "on a router on time(...) sets variables, ends connections and turns policies on and off, and nothing else: for a time of day write a condition, as in ads.example and time in 22:00..07:00 -> drop"
		}
	}
	if r.Target != nil {
		if err := canAsk(r.Target); err != nil {
			return err.Error()
		}
	}
	if len(set) > 0 {
		if err := canSet(r, set); err != nil {
			return err.Error()
		}
	}
	return ""
}

const (
	// maxTimes is how many different conditions on the time there can be.
	maxTimes = 100
	// maxWritten is how much is looked at when a policy is checked, for all its ways, and
	// fewWays is how many there can be in any case.
	maxWritten, fewWays = 1 << 19, 8
)

// ForRouterAll checks the rules for every time of the week. The rules are all that one of
// these times has, or that count until the clock is set, each once: how they count at one
// time says ForRouter of Times.Rules. times is nil if it is always the same.
//
// What ForRouter says of Times.Rules for Unset is not checked: lines for different times
// count together then, which the router cannot always do. Who uses it blocks in that case.
func ForRouterAll(s *hiss.Set) (rules []RouterRule, times *Times, errs []RouterError) {
	times = TimesOf(s)
	if times == nil {
		rules, errs = ForRouter(s)
		return rules, nil, errs
	}
	var ways []string
	near := times.near(s)
	most := max(fewWays, maxWritten/max(1, size(near)))
	if len(times.conds) <= maxTimes {
		ways = times.Ways(most)
	}
	if ways == nil || len(ways) > most {
		at := s.Rules[slices.IndexFunc(s.Rules, func(r *hiss.Rule) bool { return r.Target != nil && r.Trigger != "time" && asksTime(r.Target) })]
		return nil, times, []RouterError{{at.Pos, at.End, at.Part, "on a router the rules of a policy ask for too many different times for so many lines: use fewer times, or put these lines into a policy of their own"}}
	}
	type said struct {
		line string
		port int
	}
	had, failed := map[said]bool{}, map[RouterError]bool{}
	c := &toRouter{ports: map[string]int{}}
	pairs, read := 2*maxOrdered, map[string]error{} // for all ways
	write := func(s *hiss.Set, way string) (list []RouterRule, wrong []RouterError) {
		left := min(maxOrdered, pairs)
		pairs -= left
		list, wrong = forRouterUpTo(times.Rules(s, way), &left, read)
		pairs += max(0, left)
		return list, wrong
	}
	add := func(list []RouterRule, wrong []RouterError) {
		for _, r := range list {
			if k := (said{r.Line, r.Port}); !had[k] {
				had[k] = true
				rules = append(rules, r)
				if p, err := match.Parse(r.Line); err == nil && p.To != "" {
					if why := c.samePort(p.To, r.Port); why != "" {
						wrong = append(wrong, RouterError{r.Pos, r.End, r.Part, why})
					}
				}
			}
		}
		for _, e := range wrong {
			if !failed[e] {
				failed[e] = true
				errs = append(errs, e)
			}
		}
	}
	for i, w := range ways {
		if i > 0 {
			add(write(near, w))
		} else {
			add(write(s, w))
		}
	}
	if list, wrong := write(s, Unset); len(wrong) == 0 {
		add(list, nil)
	}
	slices.SortStableFunc(errs, func(a, b RouterError) int { return cmp.Or(a.Part-b.Part, a.Pos-b.Pos) })
	return rules, times, errs
}

// near is s without the lines that are written the same whatever time it is, and that say
// nothing of the others: those for sites alone, and without a number of their own, that no
// line of another kind can meet.
func (t *Times) near(s *hiss.Set) *hiss.Set {
	var plain, other []*hiss.Rule
	leave := map[*hiss.Rule]bool{}
	for _, r := range s.Rules {
		switch {
		case r.Target == nil || r.Trigger == "time":
		case r.Trigger == "connect" && (class(r) == 1 || class(r) == 3) && r.Priority() == 0 && !lasting(r) && onlySites(r.Target):
			plain = append(plain, r)
			leave[r] = true
		default:
			other = append(other, r)
		}
	}
	at := newNearby(plain)
	var find func(n *hiss.Node)
	find = func(n *hiss.Node) {
		if n == nil || len(leave) == 0 || timely(n) {
			return
		}
		switch n.Op {
		case hiss.OpSite, hiss.OpAddr, hiss.OpNet:
			for _, i := range at.near(&hiss.Rule{Target: n}) {
				delete(leave, plain[i])
			}
		}
		for _, k := range n.Kids {
			find(k)
		}
		for _, a := range n.Args {
			find(a.Value)
		}
	}
	for _, r := range other {
		if placed(r.Target) == nil {
			return s // it can be for any name
		}
		find(r.Target)
	}
	if len(leave) == 0 {
		return s
	}
	return s.Having(slices.DeleteFunc(slices.Clone(s.Rules), func(r *hiss.Rule) bool { return leave[r] }))
}

func onlySites(n *hiss.Node) bool {
	return n.Op == hiss.OpSite || n.Op == hiss.OpOr && !slices.ContainsFunc(n.Kids, func(k *hiss.Node) bool { return !onlySites(k) })
}

// size is how much there is to look at.
func size(s *hiss.Set) (n int) {
	for _, r := range s.Rules {
		n += 1 + weigh(r.Target)
	}
	return n
}

func weigh(n *hiss.Node) int {
	if n == nil {
		return 0
	}
	out := 1
	for _, k := range n.Kids {
		out += weigh(k)
	}
	for _, a := range n.Args {
		out += weigh(a.Value)
	}
	return out
}

func asksTime(n *hiss.Node) bool {
	return timely(n) || slices.ContainsFunc(n.Kids, asksTime)
}
