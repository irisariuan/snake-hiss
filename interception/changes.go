package interception

import (
	"cmp"
	"fmt"
	"iter"
	mathbits "math/bits"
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
	rule  *hiss.Rule
	part  *part
	w     *content.Rule
	stage int
	// fills: something in it is known only when a request comes.
	fills bool
	// at is its place in the line, and line the number of that among all lines.
	at, line int
	// looks: it changes nothing and only looks for a text. That matters where the lines
	// have an order.
	looks bool
	// chained: the change of another line of its sequence, or of its text in version 2,
	// can come before or behind it. looked: something looks at what it made.
	chained, looked bool
	// step is how many actions stand in front of it with then, and behind are their numbers.
	// up is that of the nearest one that changes the same text, and side is the same for
	// those of a line that are made at once.
	step, up, side int
	leads          bool // something waits for it
	// also are the keys of those that do the same and lead: one of them is done for all.
	also   []string
	behind []int
	// does, to and text are numbers for what it does in all, puts there and looks for:
	// the same number is the same thing. fold is the text to look for, see folded, and
	// next has where the search for it goes on.
	does, to, text int
	fold           []rune
	next           []int
	// names is the number of the names in what it looks for, and named what it is in each
	// of their ways.
	names int
	named map[int]*change
	// weight is what prioritize says inside of the text, and among texts.
	weight [2]int
	// against are the changes that do not go together with it, and like those above that do
	// the same, so it is done once. before are those that what looks sees.
	against, like, before bits
}

// bits is a set of changes, by their number.
type bits []uint64

func (b bits) has(i int) bool { return b != nil && b[i/64]>>(i%64)&1 == 1 }

func (b *bits) put(i, n int) {
	if *b == nil {
		*b = make(bits, (n+63)/64)
	}
	(*b)[i/64] |= 1 << (i % 64)
}

func (b bits) drop(i int) { b[i/64] &^= 1 << (i % 64) }

// meets: some are in both.
func (b bits) meets(o bits) bool {
	for i := range min(len(b), len(o)) {
		if b[i]&o[i] != 0 {
			return true
		}
	}
	return false
}

// both gives the numbers of those that are in both, from the lowest on.
func (b bits) both(o bits) iter.Seq[int] {
	return func(yield func(int) bool) {
		for i := range min(len(b), len(o)) {
			for x := b[i] & o[i]; x != 0; x &= x - 1 {
				if !yield(i*64 + mathbits.TrailingZeros64(x)) {
					return
				}
			}
		}
	}
}

// changes are those of all texts that decide together.
type changes struct {
	set   *hiss.Set
	all   []*change
	texts []bits // of each text
	// strong are the numbers of all, those that prioritize lifts first: in their text, and
	// among texts.
	strong [2][]int
	// tangled: what is made of them differs by what fits.
	tangled bool
	lines   int
	// ways are what the names in what they look for can be, and letters how many can still
	// be put there for them.
	ways    *hiss.Ways
	letters int
}

// stages are the places in the order in which a message goes through them.
var stages = [][3]string{
	{content.Upload, content.Whole, content.Extension}, {content.Upload, content.URL}, {content.Upload, content.Headers}, {content.Upload, content.Body}, {content.Upload, content.Whole, content.Slow},
	{content.Download, content.Whole, content.Extension}, {content.Download, content.Headers}, {content.Download, content.Whole, content.Slow}, {content.Download, content.Body},
	{content.Upload, content.InMessage}, {content.Download, content.InMessage},
}

const slowRequest, firstOfAnswer = 4, 5 // in stages

func ofMessages(n int) bool { return stages[n][1] == content.InMessage }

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
			} else if looks && p.atom != nil && w.Action != Set { // which comes first in any case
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

// ordered: something says which of the two is made first. What one line of a sequence
// says has no order, as elsewhere.
func ordered(s *hiss.Set, a, b *hiss.Rule) bool {
	if a.Part != b.Part {
		return s.OldPolicy()
	}
	return s.InOrder(a.Part) || a.Seq > 0 && a.Seq == b.Seq && a.Pos != b.Pos
}

// maxMet is how many pairs of rules are asked whether both can fit, and maxFolded how many
// letters are compared to find out whether two texts overlap. Of more than that it is taken
// that they do. maxNamed is how long a text can be with what its names stand for, and
// maxLetters how long all of them together.
const maxMet, maxFolded, maxNamed, maxLetters = 1 << 17, 1 << 28, 1 << 13, 1 << 22

// compare finds which changes do not go together, and which are the same one.
func compare(s *hiss.Set, rules []*rule) *changes {
	d := &changes{set: s, ways: hiss.NewWays(), letters: maxLetters}
	by := map[[2]string][]int{}
	keys := map[string]int{"": 0}
	number := func(k string) int {
		n, had := keys[k]
		if !had {
			n = len(keys)
			keys[k] = n
		}
		return n
	}
	var was *hiss.Rule
	for _, x := range rules {
		if was == nil || was.Part != x.Part || was.Pos != x.Pos {
			d.lines++
		}
		was = x.Rule
		for _, c := range changesOf(x, s.InOrder(x.Part) && !s.OldPolicy()) {
			c.line, c.stage, c.fills = d.lines, stage(c.w), fills(c.part.do)
			c.does, c.to, c.text = number("do "+hiss.DoKey(c.part.do)), number(hiss.NodeKey(c.part.do.Arg("to"))), number("text "+c.w.Pattern)
			if c.w.Action == content.Replace && c.w.Field == nil && !c.w.Regex && !c.looks {
				c.fold = folded(c.w.Pattern)
				c.next = nexts(c.fold)
			}
			if x := finder(c.part.do); x != nil && x.Fills {
				c.names = d.ways.Names(x.Within())
			}
			for o := c.part.do.After; o != nil; o = o.After {
				c.step, c.behind = c.step+1, append(c.behind, number("do "+hiss.DoKey(o)))
			}
			c.leads = slices.ContainsFunc(c.rule.Do, func(o *hiss.Do) bool { return leadOf(o) == c.part.do })
			c.weight[0] = c.rule.Priority()
			c.weight[1], _ = s.Weight(c.rule)
			k := [2]string{c.w.Direction, c.w.Where}
			by[k] = append(by[k], len(d.all))
			d.all = append(d.all, c)
		}
	}
	n := len(d.all)
	for i, c := range d.all {
		for len(d.texts) <= c.rule.Part {
			d.texts = append(d.texts, make(bits, (n+63)/64))
		}
		d.texts[c.rule.Part].put(i, n)
	}
	hit := func(a, b *change, left *int) bool { is, _ := d.collides(a, b, left); return is }
	type two struct{ a, b *hiss.Rule }
	met := map[two]bool{}
	meet := func(a, b *change) bool {
		k := two{a.rule, b.rule}
		is, had := met[k]
		if !had {
			if len(met) >= maxMet {
				return true
			}
			is = hiss.Meet(a.rule, b.rule)
			met[k] = is
		}
		return is
	}
	for _, list := range by {
		slices.SortStableFunc(list, func(i, j int) int { return d.all[i].order(d.all[j]) })
		for k, i := range list {
			for _, j := range list[:k] {
				a, b := d.all[i], d.all[j]
				if a.rule.Part == b.rule.Part && !b.looks && ordered(s, a.rule, b.rule) && meet(a, b) {
					a.chained, b.chained = true, true
					if a.looks {
						a.before.put(j, n)
						b.looked, d.tangled = true, true
					}
				}
				if a.follows(b) || b.follows(a) {
					a.chained, b.chained = true, true
					a.goesUp(b)
					b.goesUp(a)
				}
			}
		}
		for _, i := range list {
			c := d.all[i]
			c.side = number(fmt.Sprint("side ", c.line, " ", c.up))
		}
		left := maxFolded
		for k, i := range list {
			for _, j := range list[:k] {
				a, b := d.all[i], d.all[j]
				switch {
				case a.looks || b.looks || ordered(s, a.rule, b.rule) || a.follows(b) || b.follows(a):
				case same(a, b):
					a.like.put(j, n)
					if b.leads {
						a.also = append(a.also, b.part.key)
					}
					if a.leads {
						b.also = append(b.also, a.part.key)
					}
					d.tangled = true
				case hit(a, b, &left) && meet(a, b):
					a.against.put(j, n)
					b.against.put(i, n)
					d.tangled = true
				}
			}
		}
	}
	for k := range d.strong {
		for i := range d.all {
			d.strong[k] = append(d.strong[k], i)
		}
		slices.SortStableFunc(d.strong[k], func(i, j int) int { return d.all[j].weight[k] - d.all[i].weight[k] })
	}
	return d
}

// oneLine: both are in the same line, where a comma gives no order, and behind the same then.
func oneLine(a, b *change) bool { return a.line == b.line && a.up == b.up }

// follows: then stands between the two, in the same line and for the same place.
func (c *change) follows(o *change) bool {
	return c.step > o.step && c.stage == o.stage && c.line == o.line && !c.looks && !o.looks && slices.Contains(c.behind, o.does)
}

// goesUp notes the one that it follows, if it is the nearest one so far.
func (c *change) goesUp(o *change) {
	if c.follows(o) && (c.up == 0 || slices.Index(c.behind, o.does) < slices.Index(c.behind, c.up)) {
		c.up = o.does
	}
}

// same: both do the same, so to do it twice is a mistake. Of two that rewrite the address
// one counts, as of two redirects.
func same(a, b *change) bool {
	x, y := a.w, b.w
	if a.stage != b.stage || x.Action != y.Action || (a.chained || b.chained) && !oneLine(a, b) || x.Into != nil || y.Into != nil {
		return false
	}
	if a.does == b.does {
		return true
	}
	if a.fills || b.fills || a.step > 0 || b.step > 0 { // one behind then may not be made
		return false
	}
	switch {
	case x.Action == content.Header:
		return x.Header.Same(y.Header)
	case x.Action == content.Slow:
		return *x.Slow == *y.Slow
	case x.Action == content.Extension:
		return *x.Run == *y.Run
	case x.Field != nil && y.Field != nil:
		return x.Remove == y.Remove && x.Replace == y.Replace && slices.Equal(*x.Field, *y.Field)
	case x.Field != nil || y.Field != nil:
		return false
	}
	return x.Replace == y.Replace && a.text == b.text && x.Regex == y.Regex
}

// collide: what comes of two changes of the same place depends on their order. left is how
// many letters can still be compared.
func collide(a, b *change, left *int) bool {
	x, y := a.w, b.w
	a_, b_ := a.chained && !oneLine(a, b), b.chained && !oneLine(a, b)
	switch {
	case a.stage != b.stage:
		return false
	case a.looked && b_, b.looked && a_:
		return true // of two texts: what looks sees only what its own one made
	case x.Action == content.Extension, x.Action == content.Slow:
		return true
	case x.Action == content.Header && y.Action == content.Header:
		return x.Header.Of(y.Header.Name)
	case x.Action == content.Header || y.Action == content.Header:
		return true
	case x.Into != nil && y.Into != nil: // one of them counts, as of two redirects
		return false
	case x.Into != nil || y.Into != nil:
		return true
	case x.Field != nil && y.Field != nil:
		return !x.Field.Apart(*y.Field)
	case x.Action == content.Append && y.Action == content.Append:
		return true
	case !a_ && !b_ && (x.Action == content.Append || y.Action == content.Append):
		return false // what is added is not searched
	case x.Field != nil || y.Field != nil, a_ || b_, x.Regex || y.Regex:
		return true
	case a.to == b.to && !a.leads && !b.leads: // else the one that does not count has not succeeded
		return false // the one that begins first counts, and what is put there is the same
	}
	*left -= len(a.fold) + len(b.fold)
	return *left < 0 || reaches(a, b) || reaches(b, a)
}

// finder is the argument that says what place or text an action changes; nil: it has none.
func finder(d *hiss.Do) *hiss.Node {
	switch d.Name {
	case "replace", "remove":
		return d.Arg("text")
	case "set_field", "append_field", "remove_field":
		return d.Arg("field")
	}
	return nil
}

// where is c with what its finder is in this way; nil: it finds nothing then. ok false:
// that is too long.
func (d *changes) where(c *change, way int) (is *change, ok bool) {
	n := finder(c.part.do)
	if !n.Fills {
		return c, true
	}
	if is, had := c.named[way]; had {
		return is, true
	}
	values, long := d.ways.Values(c.names, way), len(n.Text)
	for _, name := range n.Within() {
		long += len(values[name].String())
	}
	if d.letters -= long; long > maxNamed || d.letters < 0 {
		return nil, false
	}
	if c.named == nil {
		c.named = map[int]*change{}
	}
	c.named[way] = nil
	x := &hiss.Case{Var: func(name string) (hiss.Value, bool) { v, ok := values[name]; return v, ok }}
	t, ok := d.set.Text(n, x, func(string) (string, bool) { return "", false })
	if !ok || t == "" {
		return nil, true
	}
	w, out := *c.w, *c
	out.w = &w
	if w.Field == nil {
		out.fold = folded(t)
		out.next = nexts(out.fold)
	} else if f, err := content.ParseField(t); err != nil {
		return nil, true
	} else {
		w.Field = &f
	}
	c.named[way] = &out
	return &out, true
}

// collides is collide for what names can stand for. Where it is not known what one is, it
// takes it that they collide, and not says why.
func (d *changes) collides(a, b *change, left *int) (is bool, not *hiss.Unknown) {
	x, y := finder(a.part.do), finder(b.part.do)
	switch {
	case x == nil || y == nil || !later(x) && !later(y) || a.stage != b.stage || (a.w.Field == nil) != (b.w.Field == nil):
		return collide(a, b, left), nil
	case later(x) && !x.Fills || later(y) && !y.Fills:
		return true, nil
	case a.w.Field == nil && (a.to == b.to && !a.leads && !b.leads || (a.chained || b.chained) && !oneLine(a, b)):
		return collide(a, b, left), nil // whatever it is that they look for
	case *left < 0:
		return true, d.ways.Much(a.names, b.names)
	}
	both, not := d.ways.Both(a.rule, b.rule, a.names, b.names)
	if not != nil {
		return true, not
	}
	for _, way := range both {
		x, short := d.where(a, way[0])
		y, short2 := d.where(b, way[1])
		if *left -= 8; *left < 0 || !short || !short2 {
			return true, d.ways.Much(a.names, b.names)
		}
		if x != nil && y != nil && collide(x, y, left) {
			if *left < 0 {
				return true, d.ways.Much(a.names, b.names)
			}
			return true, nil
		}
	}
	return false, nil
}

// reaches: the text of b stands in that of a, or begins as that one ends.
func reaches(a, b *change) bool {
	n := 0
	for _, r := range a.fold {
		for n > 0 && b.fold[n] != r {
			n = b.next[n-1]
		}
		if b.fold[n] == r {
			n++
		}
		if n == len(b.fold) {
			return true
		}
	}
	return n > 0
}

// nexts is, for each place in s, how much of its beginning also ends there.
func nexts(s []rune) []int {
	out := make([]int, len(s))
	n := 0
	for i := 1; i < len(s); i++ {
		for n > 0 && s[n] != s[i] {
			n = out[n-1]
		}
		if s[n] == s[i] {
			n++
		}
		out[i] = n
	}
	return out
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
	d, k := compare(s, rules), 0
	left := maxFolded
	if outside {
		k = 1
	}
	for _, a := range d.all {
		for o, text := range d.texts {
			if (o == a.rule.Part) == outside {
				continue
			}
			for j := range a.against.both(text) {
				if b := d.all[j]; a.weight[k] == b.weight[k] && a.order(b) >= 0 {
					is, not := d.collides(a, b, &left)
					if !is { // there was no more time for these two
						not = d.ways.Much(a.names, b.names)
					}
					out = append(out, hiss.Clash{One: a.rule, Other: b.rule, Change: true, Unknown: not})
					break
				}
			}
			if n := len(out); n > 0 && out[n-1].One == a.rule {
				break
			}
		}
	}
	// One for each line is enough.
	out = slices.CompactFunc(out, func(a, b hiss.Clash) bool { return a.One == b.One })
	if !outside {
		out = append(out, back(rules)...)
	}
	return out
}

// orders is Place.Orders.
func orders(s *hiss.Set) (out []hiss.Order) {
	var list []*change
	by := map[[2]string][]*change{}
	given := map[string][]*hiss.Rule{} // the lines that set a variable
	var rules []*rule
	for _, r := range s.Rules {
		x, err := make1(s, r, "")
		if err != nil || r.Out {
			continue
		}
		rules = append(rules, x)
		for _, d := range r.Do {
			if d.Name == "set" {
				given[d.Arg("var").Text] = append(given[d.Arg("var").Text], r)
			}
		}
		for _, c := range changesOf(x, true) {
			c.stage = stage(c.w)
			k := [2]string{c.w.Direction, c.w.Where}
			by[k] = append(by[k], c)
			list = append(list, c)
		}
	}
	met := 0
	meet := func(a, b *hiss.Rule) bool {
		met++
		return a == b || met > maxMet || hiss.Meet(a, b)
	}
	for _, b := range list {
		for _, a := range by[[2]string{b.w.Direction, b.w.Where}] {
			if b.looks || a.order(b) <= 0 || a.looks && a.rule == b.rule {
				continue
			}
			same := !a.looks && !counts(a, b)
			if same && hiss.DoKey(a.part.do) != hiss.DoKey(b.part.do) {
				continue
			}
			if meet(a.rule, b.rule) {
				out = append(out, hiss.Order{One: b.rule, Other: a.rule, First: b.part.do, Then: a.part.do, Sees: a.looks, Same: same})
			}
		}
	}
	// In version 2 these see what a line before them has just set.
	for _, x := range rules {
		for _, d := range x.Do {
			for _, n := range []*hiss.Node{finder(d), d.Arg("to")} {
				if n == nil || n == d.Arg("to") && d.Name != "set" {
					continue
				}
				for _, name := range namesIn(n) {
					for _, r := range given[name] {
						if (d.Name != "set" || d.Arg("var").Text != name || r != x.Rule || r.Does("set") != d) && meet(r, x.Rule) {
							out = append(out, hiss.Order{One: r, Other: x.Rule, Sees: true, Var: name})
						}
					}
				}
			}
		}
	}
	return out
}

// namesIn are the variables that a value is made of.
func namesIn(n *hiss.Node) []string {
	if n.Op == hiss.OpNot {
		n = n.Kids[0]
	}
	return n.Within()
}

// counts: of two changes of the same place it makes a difference which one is made first,
// or whether both are made.
func counts(a, b *change) bool {
	x, y := a.w, b.w
	switch {
	case a.stage != b.stage:
		return false
	case x.Action == content.Header && y.Action == content.Header:
		return x.Header.Of(y.Header.Name) && !(hiss.DoKey(a.part.do) == hiss.DoKey(b.part.do) && a.part.do.Name != "add_header")
	case x.Into != nil && y.Into != nil:
		return false // one of them counts
	case x.Field != nil && y.Field != nil:
		return !x.Field.Apart(*y.Field)
	}
	return true
}

// back finds the lines of a sequence that change what an earlier one has let go already.
func back(rules []*rule) (out []hiss.Clash) {
	type line struct {
		r  *hiss.Rule
		at []int
	}
	by := map[int][]line{}
	for _, x := range rules {
		if x.Seq == 0 {
			continue
		}
		now := line{r: x.Rule}
		for _, c := range changesOf(x, false) {
			now.at = append(now.at, stage(c.w))
		}
		if now.at == nil {
			continue
		}
		for _, was := range by[x.Seq] {
			if was.r.Pos != now.r.Pos && tooLate(was.at, now.at) && hiss.Meet(was.r, now.r) {
				out = append(out, hiss.Clash{One: now.r, Other: was.r, Change: true, Back: true})
				break
			}
		}
		by[x.Seq] = append(by[x.Seq], now)
	}
	return out
}

// tooLate: some of what the later line changes goes before what the earlier one does. was and
// now are numbers of stages. An extension that is asked about the request and the answer
// goes around what is between. Messages go both ways at any time.
func tooLate(was, now []int) bool {
	upload := func(n int) bool { return stages[n][0] == content.Upload }
	message := ofMessages
	for _, n := range now {
		for _, m := range was {
			if n < m && upload(n) == upload(m) {
				return true
			}
		}
		if upload(n) && !message(n) && !slices.ContainsFunc(was, func(m int) bool { return upload(m) || message(m) }) {
			return true
		}
	}
	return false
}

// kept are those of the changes that are made, for the rules that fit. against: two of
// different texts do not go together, and nothing tells which one counts. messages: only
// those of messages.
func (d *changes) kept(messages bool, fits func(*hiss.Rule) bool) (out bits, one, against *hiss.Rule) {
	n := len(d.all)
	left := make(bits, (n+63)/64)
	var was *hiss.Rule
	yes := false
	for i, c := range d.all {
		if messages && c.w.Where != content.InMessage {
			continue
		}
		if c.rule != was {
			was, yes = c.rule, fits(c.rule)
		}
		if yes && !c.looks {
			left.put(i, n)
		}
	}
	for k, strong := range d.strong {
		stand := make(bits, len(left)) // of those that were looked at, what is not gone
		for _, i := range strong {
			if !left.has(i) {
				continue
			}
			a, gone := d.all[i], false
			for o, text := range d.texts {
				if (o == a.rule.Part) == (k == 1) {
					continue
				}
				for j := range a.against.both(stand) {
					if !text.has(j) {
						continue
					}
					gone = true
					if b := d.all[j]; a.weight[k] == b.weight[k] {
						if stand.drop(j); against == nil {
							one, against = b.rule, a.rule
						}
					}
				}
			}
			if !gone {
				stand.put(i, n)
			}
		}
		left = stand
	}
	out = make(bits, len(left))
	for i, c := range d.all {
		if left.has(i) && !c.like.meets(out) {
			out.put(i, n)
		}
	}
	return out, one, against
}

// spot is where a change stands among those of its place. together: see
// content.Rule.Together.
type spot struct{ part, rank, line, step, end, together int }

func (a spot) order(b spot) int {
	return cmp.Or(a.part-b.part, a.rank-b.rank, a.line-b.line, a.step-b.step, a.end-b.end, a.together-b.together)
}

// place is that spot: what only looks comes first, as it sees what came. Then those that
// have an order, then those that have none, and last what is added at the end.
func (d *Rules) place(x *rule, p *part, w *content.Rule, c *change) (s spot) {
	end := w.Action == content.Append && w.Field == nil
	group := w.Action == content.Replace && w.Field == nil && w.Into == nil
	old := d.set.OldPolicy()
	if old { // the texts have an order
		s.part = x.Part
	}
	if n, had := d.fakes[p]; had {
		return spot{line: n}
	}
	switch {
	case old && d.set.InOrder(x.Part):
	case c == nil || c.looks:
		if s.rank = 1; p.do.Name == "record" && !d.set.InOrder(x.Part) {
			s.rank = 0 // also if another one blocks it
		}
	case c.chained:
		s.rank = 2
		if !d.set.InOrder(x.Part) {
			if s.line, s.step = c.line, c.step; end {
				s.end = 1
			} else if group {
				s.together = len(d.changes.texts) + 1 + c.side
			}
		}
	case end:
		s.rank = 4
	case group:
		s.rank, s.together = 3, 1+s.part
	default:
		s.rank = 3
	}
	return s
}
