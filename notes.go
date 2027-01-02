package hiss

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/irisariuan/snake-hiss/match"
)

// A line can be right and still be easy to read wrong, or never count. That is no mistake,
// so Compile says nothing of it, but an editor can show it.

// Note is something to know about a line that is right: bytes Pos to End of the text.
type Note struct {
	Pos, End int
	Text     string
}

const (
	// maxNoted is how many pairs of lines are looked at.
	maxNoted = 1 << 20
	// maxNotedLines is how many examples a note has, and maxExample how long each can be.
	maxNotedLines = 3
	maxExample    = 60
)

// Notes are what an editor shows beside the lines of a text from version 2.1 on. s is what
// Compile made of it for one place; what it refused has no notes. It takes longer than a
// look at the rules, so it is only for an editor.
func (s *Set) Notes(src string) []Note {
	if len(s.old) != 1 || s.old[0] {
		return nil
	}
	out := slices.Clone(s.notes)
	add := func(r *Rule, text string) { out = append(out, Note{r.Pos, r.End, text}) }
	var ends []int // of the lines
	for i := range len(src) {
		if src[i] == '\n' {
			ends = append(ends, i)
		}
	}
	line := func(r *Rule) int {
		n, _ := slices.BinarySearch(ends, r.Pos)
		return n + 1
	}
	c := &comparing{Set: s, made: map[*Rule]*lying{}, left: maxNoted}
	type noted struct {
		r             *Rule
		behind        *Rule   // a line that comes before it wherever it fits
		drops, lifted []*Rule // those that take a part of it, and those that it takes a part of
	}
	var list []*noted
	var rules []*Rule
	// What a line never does is so of each part between its commas.
	parts, dead := map[int]int{}, map[int]int{}
	never := func(r *Rule, text string) {
		if dead[r.Pos]++; dead[r.Pos] == parts[r.Pos] {
			add(r, text)
		}
	}
	for _, r := range s.Rules {
		parts[r.Pos]++
	}
	for _, r := range s.Rules {
		if r.Out {
			continue
		}
		if k := c.why(r); k != nil {
			never(r, fmt.Sprintf("this line never counts, as %s is never so here", short(shown(k.String()))))
			continue
		}
		if r.number > 0 {
			list, rules = append(list, &noted{r: r}), append(rules, r)
		}
	}
	// one looks at what o does to x.
	one := func(x, o *noted) {
		if x.behind != nil {
			return
		}
		r, d := x.r, o.r
		drop := d.Does("drop") != nil && r.Does("drop") == nil
		switch over := c.over(d, r); {
		case over > 0 && !byOwnName(r) && c.covers(d, r):
			x.behind = d
		case over > 0 && drop && c.touch(r, d):
			x.drops = append(x.drops, d)
		case over < 0 && drop && r.priority > d.priority && c.touch(r, d):
			x.lifted = append(x.lifted, d)
		}
	}
	near := newIndex(rules)
	seen := map[[2]int32]bool{}
	much := false
	for i, x := range list {
		others := near.near(namesOf(x.r))
		c.left -= len(others) / 8
		for _, j := range others {
			o := list[j]
			if int(j) == i || x.r.Trigger != o.r.Trigger || c.over(x.r, o.r) == 0 {
				continue
			}
			if c.left -= c.of(x.r).weight() * c.of(o.r).weight(); c.left < 0 {
				break
			}
			// Each pair comes once from the line with the smaller site, and where both are as
			// large from both.
			k := [2]int32{min(int32(i), j), max(int32(i), j)}
			if seen[k] {
				continue
			}
			seen[k] = true
			one(x, o)
			one(o, x)
		}
		if c.left < 0 {
			much = true
			break
		}
	}
	examples := func(list []*Rule) string {
		slices.SortFunc(list, func(a, b *Rule) int { return cmp.Compare(a.Pos, b.Pos) })
		var out []string
		for _, r := range list[:min(len(list), maxNotedLines)] {
			what := short(shown(r.Target.String()))
			if what == "" { // on connect -> drop
				what = "on " + r.Trigger
			}
			out = append(out, what)
		}
		return strings.Join(out, ", ")
	}
	for _, x := range list {
		if o := x.behind; o != nil {
			if o.priority != x.r.priority {
				never(x.r, fmt.Sprintf("%s never counts here: line %d is for all of this too, and has the higher number", x.r.does, line(o)))
			} else {
				never(x.r, fmt.Sprintf("%s never counts here: line %d is for all of this too, and %s comes before it", x.r.does, line(o), o.does))
			}
			continue
		}
		switch n := len(x.drops); {
		case n == 1:
			add(x.r, fmt.Sprintf("line %d can block a part of this: %s", line(x.drops[0]), examples(x.drops)))
		case n > 1 && much:
			add(x.r, fmt.Sprintf("more than %d lines can block a part of this, as %s", n, examples(x.drops)))
		case n > 1:
			add(x.r, fmt.Sprintf("%d lines can block a part of this, as %s", n, examples(x.drops)))
		}
		switch n := len(x.lifted); {
		case n == 1:
			add(x.r, fmt.Sprintf("this line can lift the block of line %d: %s", line(x.lifted[0]), examples(x.lifted)))
		case n > 1 && much:
			add(x.r, fmt.Sprintf("this line can lift the blocks of more than %d lines, as %s", n, examples(x.lifted)))
		case n > 1:
			add(x.r, fmt.Sprintf("this line can lift the blocks of %d lines, as %s", n, examples(x.lifted)))
		}
	}
	slices.SortStableFunc(out, func(a, b Note) int { return cmp.Compare(a.Pos, b.Pos) })
	return slices.Compact(out)
}

// Notes are those of a text, for both places if it has the rules of both.
func Notes(src string, place *Place) []Note {
	if Whole(src) {
		p, m, _ := CompileBoth(src)
		out := slices.Concat(p.Notes(src), m.Notes(src))
		slices.SortStableFunc(out, func(a, b Note) int { return cmp.Compare(a.Pos, b.Pos) })
		return out
	}
	s, _ := Compile(src, place)
	return s.Notes(src)
}

// short is a part of a rule for a note.
func short(s string) string {
	if r := []rune(s); len(r) > maxExample {
		return string(r[:maxExample]) + "…"
	}
	return s
}

// namesOf are names that the rules near to this one fit.
func namesOf(r *Rule) (names []string) {
	keys, _ := anchors(r.Target)
	for _, k := range keys {
		v := k.m.site.Value
		if names = append(names, v); k.m.site.Kind != match.Exact {
			names = append(names, "x."+v)
		}
	}
	return names
}

// weight is how long it takes to compare the sites.
func (l *lying) weight() int {
	n := 1
	for _, x := range l.sites {
		n += len(x)
	}
	return n
}

// byOwnName: it also goes by the name that an address gives itself, which others do not.
func byOwnName(r *Rule) bool {
	return slices.ContainsFunc(r.Do, func(d *Do) bool { n := d.Arg("reverse_dns"); return n != nil && n.Value().Num != 0 })
}

// why is the condition because of which the line never counts, as a variable is never what
// it asks for; nil: it can count.
func (c *comparing) why(r *Rule) *Node {
	if !c.of(r).never {
		return nil
	}
	facts := holding(r)
	kids := []*Node{r.Target}
	for len(kids) > 0 {
		k := kids[0]
		if kids = kids[1:]; k.Op == OpAnd {
			kids = append(kids, k.Kids...)
		} else if _, _, ok := valuesOf(k); ok && facts.add(k) {
			return k
		}
	}
	return nil
}

// touch: both can fit at once, as far as is known.
func (c *comparing) touch(r, o *Rule) bool {
	x, y := c.of(r), c.of(o)
	apart := true
	if ok := c.relations(x, y, func(k rel) bool { apart = k == relNone; return !apart }); ok && apart {
		return false
	}
	if x.only || y.only {
		return true
	}
	c.left -= 8
	facts := holding(r, o)
	return !facts.add(r.Target) && !facts.add(o.Target)
}

var andRe = regexp.MustCompile(`^\s*and\b`)

// commas tells of a, b and c -> ...: what stands behind "and" is not for a.
func (c *checker) commas(st *stmt) {
	n := len(st.parts)
	if n < 2 || !c.pre22 || c.old { // from 2.2 on that is refused, see apart
		return
	}
	bare := func(q part) bool { return q.cond == nil || q.on == nil && q.cond.Op != OpAnd }
	last := st.parts[n-1]
	if bare(last) || slices.ContainsFunc(st.parts[:n-1], func(q part) bool { return !bare(q) }) {
		return
	}
	name := ""
	if last.on == nil {
		if closes(c.src[last.tok.pos:st.end]) { // (b.example and port == 443)
			return
		}
		name = last.cond.Kids[0].String()
	} else if name = "on " + last.on.name; last.on.of != nil {
		name += "(" + last.on.of.String() + ")"
	}
	c.set.notes = append(c.set.notes, Note{st.pos, st.end, fmt.Sprintf(`what stands behind "and" counts only for %s, not for what is in front of the comma. To have it for all, write a line for each, or (a.example|b.example) and ...`, short(shown(name)))})
}

// closes: the text is in parentheses up to where the conditions end.
func closes(text string) bool {
	if text[0] != '(' {
		return false
	}
	depth := 0
	for i := range len(text) {
		if text[i] == '(' {
			depth++
		} else if text[i] == ')' {
			if depth--; depth == 0 {
				return !andRe.MatchString(text[i+1:])
			}
		}
	}
	return false
}
