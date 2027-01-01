package interception

import (
	"cmp"
	"slices"
	"unicode"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/content"
)

// What lines change has no order in a text in version 2.1. So two changes of the same
// place go together only if it makes no difference which one comes first: each looks at
// what came, and none at what the other one made of it. All else is refused, or the one
// with the higher number of prioritize is made alone.
//
// In a sequence { } and in a text in version 2 they are made from top to bottom.

// change is something that a rule changes at one place of a request or an answer.
type change struct {
	rule *hiss.Rule
	part *part
	w    *content.Rule
	// at is its place in the line.
	at int
	// looks: it changes nothing and only looks for a text. That matters where the lines
	// have an order.
	looks bool
	// chained: another change of its sequence, or of its text in version 2, can come
	// before or behind it.
	chained bool
	// against are the changes that do not go together with it. like are those above that
	// do the same, so it is done once.
	against, like []*change
}

// stages are the places in the order in which a message goes through them.
var stages = [][3]string{
	{content.Upload, content.Whole, content.Extension}, {content.Upload, content.URL}, {content.Upload, content.Headers}, {content.Upload, content.Body}, {content.Upload, content.Whole, content.Slow},
	{content.Download, content.Whole, content.Extension}, {content.Download, content.Headers}, {content.Download, content.Whole, content.Slow}, {content.Download, content.Body},
	{content.Upload, content.InMessage}, {content.Download, content.InMessage},
}

// stage is the number of the place where a rule for contents changes something; -1: it
// changes nothing, or stands for itself, as what fake and drop do.
func stage(w *content.Rule) int {
	switch w.Action {
	case content.Replace, content.Append, content.Header, content.Extension, content.Slow:
	default:
		return -1
	}
	return slices.IndexFunc(stages, func(s [3]string) bool {
		return s[0] == w.Direction && s[1] == w.Where && (s[2] == "" || s[2] == w.Action)
	})
}

// changesOf are the changes of a rule. looks: with what looks for a text.
func changesOf(x *rule, looks bool) (out []*change) {
	for i := range x.parts {
		p := &x.parts[i]
		for _, w := range p.rules {
			if stage(w) >= 0 {
				out = append(out, &change{rule: x.Rule, part: p, w: w, at: i})
			} else if looks && p.atom != nil {
				out = append(out, &change{rule: x.Rule, part: p, w: w, at: i, looks: true})
			}
		}
	}
	return out
}

// order says which one stands first.
func (c *change) order(o *change) int {
	return cmp.Or(c.rule.Part-o.rule.Part, c.rule.Pos-o.rule.Pos, c.at-o.at)
}

// ordered: something says which of the two is made first.
func ordered(s *hiss.Set, a, b *hiss.Rule) bool {
	if a.Part != b.Part {
		return s.OldPolicy()
	}
	return s.InOrder(a.Part) || a.Seq > 0 && a.Seq == b.Seq
}

// maxMet is how many pairs of rules are asked whether both can fit. Of more than that it is
// taken that they can.
const maxMet = 1 << 17

// compare finds which changes do not go together, and which are the same one. saving: of
// those that can both fit. Else that is asked for each request.
func compare(s *hiss.Set, rules []*rule, saving bool) (all []*change) {
	by := map[[2]string][]*change{}
	for _, x := range rules {
		for _, c := range changesOf(x, s.InOrder(x.Part) && !s.OldPolicy()) {
			all = append(all, c)
			k := [2]string{c.w.Direction, c.w.Where}
			by[k] = append(by[k], c)
		}
	}
	type two struct{ a, b *hiss.Rule }
	met := map[two]bool{}
	meet := func(a, b *change) bool {
		k := two{a.rule, b.rule}
		if !saving || len(met) >= maxMet {
			return true
		}
		is, had := met[k]
		if !had {
			is = hiss.Meet(a.rule, b.rule)
			met[k] = is
		}
		return is
	}
	for _, list := range by {
		slices.SortStableFunc(list, (*change).order)
		for i, a := range list {
			for _, b := range list[:i] {
				if a.rule.Part == b.rule.Part && !b.looks && ordered(s, a.rule, b.rule) && hiss.Meet(a.rule, b.rule) {
					a.chained, b.chained = true, true
				}
			}
		}
		for i, a := range list {
			for _, b := range list[:i] {
				switch {
				case a.looks || b.looks || ordered(s, a.rule, b.rule):
				case same(a, b):
					a.like = append(a.like, b)
				case collide(a, b) && meet(a, b):
					a.against, b.against = append(a.against, b), append(b.against, a)
				}
			}
		}
	}
	return all
}

// same: both do the same, so to do it twice is a mistake.
func same(a, b *change) bool {
	x, y := a.w, b.w
	if stage(x) != stage(y) || x.Action != y.Action || a.chained || b.chained {
		return false
	}
	if hiss.SameDo(a.part.do, b.part.do) {
		return true
	}
	if fills(a.part.do) || fills(b.part.do) {
		return false
	}
	switch {
	case x.Action == content.Header:
		return x.Header.Same(y.Header)
	case x.Action == content.Slow:
		return *x.Slow == *y.Slow
	case x.Action == content.Extension:
		return *x.Run == *y.Run
	case x.Field != nil || y.Field != nil:
		return false
	}
	return x.Replace == y.Replace && x.Pattern == y.Pattern && x.Regex == y.Regex
}

// collide: what comes of two changes of the same place depends on their order.
func collide(a, b *change) bool {
	x, y := a.w, b.w
	switch {
	case stage(x) != stage(y):
		return false
	case x.Action == content.Extension, x.Action == content.Slow:
		return true
	case x.Action == content.Header && y.Action == content.Header:
		return fillsName(a) || fillsName(b) || x.Header.Of(y.Header.Name)
	case x.Action == content.Header || y.Action == content.Header:
		return true
	case x.Into != nil && y.Into != nil: // one of them counts, as of two redirects
		return false
	case x.Into != nil || y.Into != nil:
		return true
	case x.Field != nil && y.Field != nil:
		return fillsField(a) || fillsField(b) || !x.Field.Apart(*y.Field)
	case x.Action == content.Append && y.Action == content.Append:
		return true
	case x.Action == content.Append && !b.chained, y.Action == content.Append && !a.chained:
		return false // what is added is not searched
	case x.Field != nil || y.Field != nil, a.chained || b.chained, x.Regex || y.Regex:
		return true
	case hiss.SameNode(a.part.do.Arg("to"), b.part.do.Arg("to")):
		return false // the one that begins first counts, and what is put there is the same
	case a.part.do.Arg("text").Fills || b.part.do.Arg("text").Fills:
		return true // it could be any text
	}
	return overlap(x.Pattern, y.Pattern)
}

func fillsName(c *change) bool  { return c.part.do.Arg("name").Fills }
func fillsField(c *change) bool { return c.part.do.Arg("field").Fills }

// overlap: there is a text in which one of them is found where the other one is too.
// Capital letters make no difference.
func overlap(a, b string) bool {
	x, y := folded(a), folded(b)
	if len(x) < len(y) {
		x, y = y, x
	}
	// y stands in x, or begins before it or ends behind it.
	for i := 1 - len(y); i < len(x); i++ {
		from, to := max(i, 0), min(i+len(y), len(x))
		if slices.Equal(x[from:to], y[from-i:to-i]) {
			return true
		}
	}
	return false
}

// folded has one letter for all that differ only in being a capital one.
func folded(s string) []rune {
	out := []rune(s)
	for i, r := range out {
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			out[i] = min(out[i], f)
		}
	}
	return out
}

// clashes is Place.Changes.
func clashes(s *hiss.Set, outside bool) (out []hiss.Clash) {
	var rules []*rule
	for _, r := range s.Rules {
		if x, err := make1(s, r, ""); err == nil && !r.Out {
			rules = append(rules, x)
		}
	}
	all := compare(s, rules, true)
	had := map[*hiss.Rule]bool{}
	for _, a := range all {
		for _, b := range a.against {
			if (a.rule.Part == b.rule.Part) == outside || had[a.rule] || weight(s, a, outside) != weight(s, b, outside) || a.order(b) < 0 {
				continue
			}
			had[a.rule] = true
			out = append(out, hiss.Clash{One: a.rule, Other: b.rule, Change: true})
		}
	}
	if !outside {
		out = append(out, back(rules)...)
	}
	return out
}

// back finds the lines of a sequence that change what an earlier one has let go already.
func back(rules []*rule) (out []hiss.Clash) {
	type span struct {
		r           *hiss.Rule
		least, most int
	}
	by := map[int][]span{}
	for _, x := range rules {
		if x.Seq == 0 {
			continue
		}
		now := span{r: x.Rule, least: len(stages), most: -1}
		for _, c := range changesOf(x, false) {
			n := stage(c.w)
			now.least, now.most = min(now.least, n), max(now.most, n)
		}
		if now.most < 0 {
			continue
		}
		for _, was := range by[x.Seq] {
			if now.most < was.least && hiss.Meet(was.r, now.r) {
				out = append(out, hiss.Clash{One: now.r, Other: was.r, Change: true, Back: true})
				break
			}
		}
		by[x.Seq] = append(by[x.Seq], now)
	}
	return out
}

// weight is what prioritize says of a change, in its text or outside of it.
func weight(s *hiss.Set, c *change, outside bool) int {
	if outside {
		n, _ := s.Weight(c.rule)
		return n
	}
	return c.rule.Priority()
}

// kept are those of the changes that are made, for the rules that fit. against: two of
// different texts do not go together, and nothing tells which one counts.
func kept(s *hiss.Set, all []*change, fits func(*hiss.Rule) bool) (out map[*content.Rule]bool, one, against *hiss.Rule) {
	var list []*change
	for _, c := range all {
		if fits(c.rule) {
			list = append(list, c)
		}
	}
	for _, outside := range []bool{false, true} {
		strong := slices.Clone(list)
		slices.SortStableFunc(strong, func(a, b *change) int { return weight(s, b, outside) - weight(s, a, outside) })
		gone := map[*change]bool{}
		for i, a := range strong {
			for _, b := range strong[:i] {
				if gone[b] || (a.rule.Part == b.rule.Part) == outside || !slices.Contains(a.against, b) {
					continue
				}
				if gone[a] = true; weight(s, a, outside) == weight(s, b, outside) {
					if gone[b] = true; against == nil {
						one, against = b.rule, a.rule
					}
				}
			}
		}
		list = slices.DeleteFunc(list, func(c *change) bool { return gone[c] })
	}
	out = map[*content.Rule]bool{}
	for _, c := range list {
		if !slices.ContainsFunc(c.like, func(o *change) bool { return out[o.w] }) {
			out[c.w] = true
		}
	}
	return out, one, against
}

// place says where a change stands among those of its place, see content.Rule.Together:
// what only looks comes first, then what has no order, and what is added at the end last.
func (d *Rules) place(x *rule, w *content.Rule, c *change) (rank, together int) {
	old := d.set.OldPolicy()
	switch {
	case old && d.set.InOrder(x.Part), c != nil && c.chained:
		rank = 2
	case c == nil || c.looks:
		return 0, 0
	case w.Action == content.Append && w.Field == nil:
		rank = 3
	case w.Action == content.Replace && w.Field == nil && w.Into == nil:
		if old { // the texts have an order
			return 1, 1 + x.Part
		}
		return 1, 1
	default:
		rank = 1
	}
	return rank, 0
}
