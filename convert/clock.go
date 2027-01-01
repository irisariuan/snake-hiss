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
}

// Unset is the way as long as the clock of the router is not set. Then no rule is known
// not to count: what blocks does, and what routes does too. What leads elsewhere blocks,
// and a line with ! leaves nothing out.
const Unset = "?"

// TimesOf finds them. nil: what the rules do does not depend on the time. The rules that
// the clock starts are not among them.
func TimesOf(s *hiss.Set) *Times {
	t := &Times{at: map[string]int{}}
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
		if _, had := t.at[key]; !had {
			t.at[key] = len(t.conds)
			t.conds = append(t.conds, n)
		}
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
		if way == Unset && r.Does("redirect") != nil {
			x.Do = []*hiss.Do{{Name: "drop"}}
		}
		if way == Unset && r.Does("route") != nil { // it opens nothing that another one blocks
			x = *x.Weakest()
		}
		rules = append(rules, &x)
	}
	return s.Having(rules)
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
		i, ok := t.at[hiss.NodeKey(n)]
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
	for _, do := range r.Do {
		if do.Name != "turn_on" && do.Name != "turn_off" {
			return "on a router on time(...) turns policies on and off, and nothing else yet: for a time of day write a condition, as in ads.example and time in 22:00..07:00 -> drop"
		}
	}
	if r.Target != nil {
		if err := canAsk(r.Target); err != nil {
			return err.Error()
		}
	}
	return ""
}

// maxWritten is how many rules are looked at when a policy is checked, for all its ways.
const maxWritten = 1 << 20

// ForRouterAll checks the rules for every time of the week. The rules are all that one of
// these times has, each once: how they count at one time says ForRouter of Times.Rules. times
// is nil if it is always the same.
func ForRouterAll(s *hiss.Set) (rules []RouterRule, times *Times, errs []RouterError) {
	times = TimesOf(s)
	if times == nil {
		rules, errs = ForRouter(s)
		return rules, nil, errs
	}
	most := max(2, maxWritten/max(1, len(s.Rules)))
	ways := times.Ways(most)
	if len(ways) > most {
		at := s.Rules[slices.IndexFunc(s.Rules, func(r *hiss.Rule) bool { return r.Target != nil && r.Trigger != "time" && asksTime(r.Target) })]
		return nil, times, []RouterError{{at.Pos, at.End, at.Part, "on a router the rules of a policy ask for too many different times for so many lines: use fewer times, or put these lines into a policy of their own"}}
	}
	type said struct {
		line string
		port int
	}
	had, failed := map[said]bool{}, map[RouterError]bool{}
	c := &toRouter{ports: map[string]int{}}
	for _, w := range ways {
		list, wrong := ForRouter(times.Rules(s, w))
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
	slices.SortStableFunc(errs, func(a, b RouterError) int { return cmp.Or(a.Part-b.Part, a.Pos-b.Pos) })
	return rules, times, errs
}

func asksTime(n *hiss.Node) bool {
	return timely(n) || slices.ContainsFunc(n.Kids, asksTime)
}
