package hiss

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// A text in version 2 means the same with @rules 2.1, but for what the order of its lines
// says: of two lines for one connection the first one counted, changes were made from top
// to bottom, and the last set(...) stayed. Upgrade writes that down where it matters.

// Upgraded are rules in version 2 as one text in version 2.1.
type Upgraded struct {
	Text  string
	Notes []UpgradeNote
}

// UpgradeNote tells of a line that is not as it was.
type UpgradeNote struct {
	Rule string // the line
	Text string
	// Lost: it does not mean the same any more, or the text cannot be saved with it. Never
	// to be used without the person.
	Lost bool
}

// Order are two lines of a text in version 2 of which it counts which one stands first.
type Order struct {
	One, Other *Rule
	// First and Then are what the two do, in One and in Other.
	First, Then *Do
	// Sees: Other looks at what One has made, which no form of version 2.1 does. Var is the
	// variable that it looks at, "": what passes by.
	Sees bool
	Var  string
	// Same: both do the same, so it counts only where another line comes between them.
	Same bool
}

const (
	maxUpgraded = 1 << 20 // pairs of lines that are looked at
	maxNots     = 8       // lines that one is told from
)

// Upgrade writes the rules of a policy and of its MITM tab, both in version 2, as one text
// in version 2.1 that means the same. Each can be empty.
func Upgrade(policy, mitm string) Upgraded {
	var out Upgraded
	var bodies [2]string
	broken := false
	var defined [2]map[string]bool
	for i, src := range []string{policy, mitm} {
		place := []*Place{Connections, Interception}[i]
		defined[i] = map[string]bool{}
		if strings.TrimSpace(src) == "" {
			continue
		}
		u := &upgrade{src: src, place: place, plans: map[*stmt]*plan{}, at: map[*Rule]spotOf{}}
		bodies[i] = u.write()
		out.Notes = append(out.Notes, u.notes...)
		broken = broken || u.broken
		for _, d := range definitions(src) {
			defined[i][d.Name] = true
		}
	}
	twice := false
	for name := range defined[0] {
		twice = twice || defined[1][name]
	}
	if twice { // these are two things
		for i := range bodies {
			bodies[i] = localFor(bodies[i], func(name string) bool { return defined[0][name] && defined[1][name] })
		}
		bodies[0] = "@place policy {\n" + bodies[0] + "\n}"
	}
	out.Text = "@rules 2.1\n" + bodies[0]
	if strings.TrimSpace(bodies[1]) != "" {
		out.Text += "\n\n@place mitm {\n" + bodies[1] + "\n}"
	}
	out.Text = Format(strings.TrimRight(out.Text, "\n") + "\n")
	if broken { // the mistakes are told
		return out
	}
	_, _, errs := CompileBoth(out.Text)
	for _, err := range errs {
		e := err.(*Error)
		out.Notes = append(out.Notes, UpgradeNote{Rule: lineAt(out.Text, e.Pos), Text: e.Text, Lost: true})
	}
	return out
}

// localFor puts local in front of these names where they are made.
func localFor(src string, is func(name string) bool) string {
	var b strings.Builder
	at := 0
	toks, _ := lex(src)
	for i, t := range toks[:max(len(toks)-1, 0)] {
		if t.kind == tWord && (t.text == "const" || t.text == "var" || t.text == "fn") && (i == 0 || toks[i-1].kind == tNewline) && is(toks[i+1].text) {
			b.WriteString(src[at:t.pos] + "local ")
			at = t.pos
		}
	}
	return b.String() + src[at:]
}

// lineAt is the line of a text in which a byte is.
func lineAt(src string, pos int) string {
	pos = min(pos, len(src))
	from := strings.LastIndexByte(src[:pos], '\n') + 1
	line, _, _ := strings.Cut(src[from:], "\n")
	return strings.TrimSpace(line)
}

// plan is how a line is written.
type plan struct {
	nots map[int][]string // of each part: what it does not count for
	gone map[int]bool     // the parts of which what excludes others never counted
}

// spotOf is a rule in its text.
type spotOf struct {
	st   *stmt
	part int
	top  int // the number of the line that it is in, as of an if
}

// block is the inside of an if or of its else; the zero one is the whole text.
type block struct {
	of  *stmt
	not bool
}

// action is one of a line. at -1: all of an if, with what stands in it.
type action struct {
	st *stmt
	at int
}

// stepped is a line of a sequence. Those of a later step stand behind the others.
type stepped struct {
	step int
	text string
}

type seqLines struct {
	in    block
	has   []action
	first *stmt // it is written where this line stood
	text  []stepped
	into  *seqLines // both are one
}

type upgrade struct {
	src    string
	place  *Place
	tops   []*stmt
	at     map[*Rule]spotOf
	plans  map[*stmt]*plan
	notes  []UpgradeNote
	broken bool            // what is wrong with it is told already
	in     map[*stmt]block // where each line stands
	// seqs are what is to be done in order: each has actions of which it counts which one
	// is done first.
	seqs  []*seqLines
	seqOf map[action]*seqLines
	steps map[action]int // those at which a set(...) is done
}

func (u *upgrade) note(st *stmt, lost bool, text string) {
	n := UpgradeNote{Rule: u.src[st.pos:st.end], Text: text, Lost: lost}
	if !slices.Contains(u.notes, n) {
		u.notes = append(u.notes, n)
	}
}

func (u *upgrade) plan(st *stmt) *plan {
	p := u.plans[st]
	if p == nil {
		p = &plan{nots: map[int][]string{}, gone: map[int]bool{}}
		u.plans[st] = p
	}
	return p
}

// write gives the text without its first line.
func (u *upgrade) write() string {
	set, errs := Compile(u.src, u.place)
	head := headRe.FindString(u.src)
	body := u.src[len(head):]
	u.broken = true
	if versionRe.FindString(head) != "2" {
		u.notes = append(u.notes, UpgradeNote{Text: "these rules are not in version 2", Lost: true})
		return body
	}
	for _, err := range errs {
		e := err.(*Error)
		u.notes = append(u.notes, UpgradeNote{Rule: lineAt(u.src, e.Pos), Text: e.Text, Lost: true})
	}
	if len(errs) > 0 {
		return body
	}
	if was := u.src; true {
		if u.daysApart(); u.src != was {
			set, _ = Compile(u.src, u.place)
		}
	}
	u.tops, _, _, _, _ = parse(u.src, u.place)
	lines := map[int]spotOf{}
	u.in = map[*stmt]block{}
	var walk func(list []*stmt, in block, top int)
	walk = func(list []*stmt, in block, top int) {
		for i, st := range list {
			at := top
			if in.of == nil {
				at = i
			}
			lines[st.pos], u.in[st] = spotOf{st: st, top: at}, in
			walk(st.body, block{of: st}, at)
			walk(st.other, block{st, true}, at)
		}
	}
	walk(u.tops, block{}, 0)
	part := map[int]int{}
	for _, r := range set.Rules {
		w := lines[r.Pos]
		w.part = part[r.Pos]
		part[r.Pos]++
		u.at[r] = w
	}
	u.broken = false
	c := &comparing{Set: set, made: map[*Rule]*lying{}, left: maxUpgraded}
	u.first(c)
	u.orders(c)
	return strings.Trim(u.block(len(head), len(u.src), u.tops), "\n")
}

// first looks for lines of which the first one counted.
func (u *upgrade) first(c *comparing) {
	type kind struct {
		trigger string
		number  int
	}
	groups := map[kind][]*Rule{}
	var order []kind
	for _, r := range c.Rules {
		if r.Out || r.number == 0 {
			continue
		}
		k := kind{r.Trigger, r.number}
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], r)
	}
	for _, k := range order {
		list := groups[k]
		keys := make([]string, len(list))
		for i, r := range list {
			if keys[i] = r.Does(r.does).key(); r.does == "rewrite" { // it goes by the path of its line too
				keys[i] = claims(r)[0].value
			}
		}
		if len(slices.Compact(slices.Clone(keys))) == 1 {
			continue
		}
		near := newIndex(list)
		seen := map[[2]int]bool{}
		before := make([][]int, len(list)) // for each line those above that say something else
		for i, r := range list {
			others := near.near(namesOf(r))
			c.left -= len(others) / 8
			for _, j := range others {
				a, b := min(i, int(j)), max(i, int(j))
				if a == b || keys[a] == keys[b] || seen[[2]int{a, b}] {
					continue
				}
				if c.left -= c.of(list[a]).weight() * c.of(list[b]).weight(); c.left < 0 {
					u.note(u.at[r].st, true, "there are too many lines here to find out which ones counted because they stand first: look through them by hand")
					u.broken = true // what else is wrong with them is nothing to read
					return
				}
				seen[[2]int{a, b}] = true
				before[b] = append(before[b], a)
			}
		}
		for i, r := range list {
			slices.Sort(before[i])
			w, left := u.at[r], &so{deep: true}
			if left.add(r.Target) && len(before[i]) > 0 { // by what stands around it
				u.plan(w.st).gone[w.part] = true
				continue
			}
			var nots []string
			for _, j := range before[i] {
				o := list[j]
				at := u.at[o]
				if p := u.plans[at.st]; p != nil && p.gone[at.part] || !c.touch(o, r) || w == at || c.smallerAlways(o, r) {
					continue
				}
				if left.add(&Node{Op: OpNot, Kids: []*Node{o.Target}, tok: o.Target.tok}) {
					nots = nil
					u.plan(w.st).gone[w.part] = true
					break
				}
				nots = append(nots, u.condition(o))
			}
			if len(nots) > 0 {
				u.plan(w.st).nots[w.part] = nots
			}
		}
	}
}

// condition is what the part of a line says, in the words of the person where they mean
// the same at another place.
func (u *upgrade) condition(r *Rule) string {
	w := u.at[r]
	if q := w.st.parts[w.part]; q.on == nil && u.tops[w.top] == w.st {
		return strings.TrimSpace(u.src[q.tok.pos:q.end])
	}
	return r.Target.String()
}

// smallerAlways: wherever both fit, o is for the smaller site, so that it still counts.
func (c *comparing) smallerAlways(o, r *Rule) bool {
	if o.does == "drop" || o.does == "route" { // what one leaves out the other one says now
		return false
	}
	is := false
	ok := c.relations(c.of(o), c.of(r), func(k rel) bool {
		is = k == relIn || k == relNone
		return !is
	})
	return ok && is
}

// orders looks for lines that are to be done one after the other.
func (u *upgrade) orders(c *comparing) {
	c.left = maxUpgraded
	var list []Order
	type sets struct{ trigger, name string }
	given := map[sets][]*Rule{}
	for _, r := range c.Rules {
		for _, d := range r.Do {
			if d.Name != "set" {
				continue
			}
			k := sets{r.Trigger, d.Args[0].Value.Text}
			for _, o := range slices.Backward(given[k]) {
				c.skips(8)
				if much := c.left < 0; much || setsOther(o, r, k.name) && c.touch(o, r) {
					list = append(list, Order{One: o, Other: r, First: o.setting(k.name), Then: d})
					if much { // then all of them stand in order
						break
					}
				}
			}
			if o := r.setting(k.name); o == d {
				given[k] = append(given[k], r)
			} else {
				list = append(list, Order{One: r, Other: r, First: o, Then: d})
			}
		}
	}
	if u.place.Orders != nil {
		list = append(list, u.place.Orders(c.Set)...)
	}
	var same [][2]action
	for _, x := range list {
		a, b := u.at[x.One], u.at[x.Other]
		switch line := 1 + strings.Count(u.src[:x.One.Pos], "\n"); {
		case x.Sees && x.Var != "":
			u.note(b.st, true, fmt.Sprintf("in version 2 this line saw what line %d gave $%s for the same request. In version 2.1 it sees what it was when the request began", line, x.Var))
			continue
		case x.Sees:
			u.note(b.st, true, fmt.Sprintf("in version 2 this line looked at what line %d had made of the text. In version 2.1 it looks at what came", line))
			continue
		}
		one, other := action{a.st, a.st.which(x.First)}, action{b.st, b.st.which(x.Then)}
		if x.First.Name == "set" && one != other && u.place.When != nil && !(u.step(c.Set, one, x.One) && u.step(c.Set, other, x.Other)) {
			u.note(b.st, true, fmt.Sprintf("this line and line %d give $%s a value, and in version 2 the one counted that came last while the request and its answer passed by", 1+strings.Count(u.src[:x.One.Pos], "\n"), x.First.Args[0].Value.Text))
			continue
		}
		if x.Same {
			same = append(same, [2]action{one, other})
			continue
		}
		u.join(one, other)
	}
	for n := -1; n != len(same); {
		n = len(same)
		same = slices.DeleteFunc(same, func(x [2]action) bool {
			if u.seqOf[x[0]] == nil && u.seqOf[x[1]] == nil {
				return false
			}
			u.join(x[0], x[1])
			return true
		})
	}
	u.settle()
}

// step keeps at which step a set(...) is done. ok false: it is not always the same one.
func (u *upgrade) step(s *Set, a action, r *Rule) (ok bool) {
	n, ok := u.place.When(s, r)
	if was, had := u.steps[a]; !ok || had && was != n {
		return false
	}
	if u.steps == nil {
		u.steps = map[action]int{}
	}
	u.steps[a] = n
	return true
}

// setting is the first action that gives a variable a value.
func (r *Rule) setting(name string) *Do {
	for _, d := range r.Do {
		if d.Name == "set" && d.Args[0].Value.Text == name {
			return d
		}
	}
	return nil
}

// place_ is which of the actions of a line this is, or the function that has it.
func (st *stmt) which(d *Do) int {
	for i, x := range st.do {
		if x.tok.pos <= d.tok.pos && d.tok.pos < x.end {
			return i
		}
	}
	return 0 // it stands in a function
}

// join puts both into one sequence.
func (u *upgrade) join(a, b action) {
	if a == b {
		return // a line is done once
	}
	if u.seqOf == nil {
		u.seqOf = map[action]*seqLines{}
	}
	of := func(a action) *seqLines {
		s := u.seqOf[a]
		if s == nil {
			s = &seqLines{in: u.in[a.st], has: []action{a}}
			u.seqs = append(u.seqs, s)
			u.seqOf[a] = s
		}
		for s.into != nil {
			s = s.into
		}
		return s
	}
	x, y := of(a), of(b)
	if x == y {
		return
	}
	if len(x.has) < len(y.has) {
		x, y = y, x
	}
	y.into, x.has = x, append(x.has, y.has...)
}

// settle ends the joining: what is in one sequence stands in one block. Where it does not,
// each if around it is taken whole.
func (u *upgrade) settle() {
	for {
		whole := map[*stmt]bool{}
		for _, s := range u.seqs {
			if s.into != nil {
				continue
			}
			for _, a := range s.has {
				if u.in[a.st] != s.in {
					for _, a := range s.has {
						whole[u.top(a.st)] = true
					}
					break
				}
			}
		}
		if len(whole) == 0 {
			break
		}
		old := u.seqs
		u.seqs, u.seqOf = nil, nil
		for _, s := range old {
			if s.into != nil {
				continue
			}
			up := func(a action) action {
				if top := u.top(a.st); whole[top] && top.what == "if" {
					return action{top, -1}
				}
				return a
			}
			for _, a := range s.has[1:] {
				u.join(up(s.has[0]), up(a))
			}
		}
	}
	u.seqs = slices.DeleteFunc(u.seqs, func(s *seqLines) bool { return s.into != nil })
	for _, s := range u.seqs {
		for _, a := range s.has {
			if a.at < 0 && len(u.steps) > 0 && slices.ContainsFunc(slices.Collect(maps.Values(u.steps)), func(n int) bool { return n > 0 }) {
				u.note(a.st, true, "the order counts here, and some of it goes by the answer: write these lines without if")
			}
			if u.seqOf[a] = s; s.first == nil || a.st.pos < s.first.pos {
				s.first = a.st
			}
		}
		u.note(s.first, false, "from here on the order of lines counts, so they stand in a sequence { } now")
	}
}

// top is the line of the whole text in which another one stands.
func (u *upgrade) top(st *stmt) *stmt {
	for u.in[st].of != nil {
		st = u.in[st].of
	}
	return st
}

// setsOther: the two lines do not give the variable the same.
func setsOther(a, b *Rule, name string) bool {
	first := a.setting(name).key()
	return slices.ContainsFunc(slices.Concat(a.Do, b.Do), func(d *Do) bool {
		return d.Name == "set" && d.Args[0].Value.Text == name && d.key() != first
	})
}

// daysApart writes a time that goes past midnight as two where a day stands beside it:
// version 2.1 wants to know which day is meant, and it was the one on the calendar. Both
// mean the same in version 2.
func (u *upgrade) daysApart() {
	if !strings.Contains(u.src, "weekday") {
		return
	}
	_, errs := Compile(strings.TrimPrefix(u.src, headRe.FindString(u.src)), u.place)
	if !slices.ContainsFunc(errs, func(err error) bool { return strings.Contains(err.(*Error).Text, "night_of") }) {
		return
	}
	var b strings.Builder
	at := 0
	toks, _ := lex(u.src)
	for i := 2; i < len(toks); i++ {
		t := toks[i]
		from, to, ok := strings.Cut(t.text, "..")
		if !ok || t.kind != tWord || toks[i-1].text != "in" || toks[i-2].text != "time" || len(from) != len("22:00") || len(to) != len(from) || from <= to {
			continue
		}
		b.WriteString(u.src[at:toks[i-2].pos] + "(time >= " + from + " or time <= " + to + ")")
		at = t.end
		u.notes = append(u.notes, UpgradeNote{Rule: lineAt(u.src, t.pos), Text: "weekday is the day on the calendar, and a time that goes past midnight stands in two days: that is written down now. For the night that begins on a day write night_of in place of weekday"})
	}
	u.src = b.String() + u.src[at:]
}

// block is a part of the text with these lines in it, as they are written now.
func (u *upgrade) block(from, to int, list []*stmt) string {
	type change struct {
		from, to int
		text     string
		first    []*seqLines
	}
	var all []change
	for _, st := range list {
		x := change{from: st.pos, to: st.end}
		var gone bool
		if x.text, gone = u.line(st, to); gone {
			x.from, x.to = u.around(st, from, to)
		}
		for _, s := range u.seqs {
			if s.first == st {
				x.first = append(x.first, s)
			}
		}
		all = append(all, x)
	}
	var b strings.Builder
	for _, x := range all {
		b.WriteString(u.src[from:x.from] + x.text)
		for i, s := range x.first {
			if i > 0 || x.text != "" {
				b.WriteString("\n")
			}
			slices.SortStableFunc(s.text, func(a, b stepped) int { return a.step - b.step })
			b.WriteString("sequence {\n")
			for _, x := range s.text {
				b.WriteString(x.text + "\n")
			}
			b.WriteString("}")
		}
		from = x.to
	}
	return b.String() + u.src[from:to]
}

// around is a line with its comments: the one behind it, and those right above it.
func (u *upgrade) around(st *stmt, from, to int) (int, int) {
	a, b := st.pos, st.end
	if rest := u.src[b:to]; strings.HasPrefix(strings.TrimLeft(rest, " \t"), "#") {
		line, _, _ := strings.Cut(rest, "\n")
		b += len(strings.TrimRight(line, "\r"))
	}
	for {
		above := strings.TrimRight(u.src[from:a], " \t")
		if !strings.HasSuffix(above, "\n") {
			return a, b
		}
		above = strings.TrimSuffix(above, "\n")
		at := strings.LastIndexByte(above, '\n') + 1
		if !strings.HasPrefix(strings.TrimSpace(above[at:]), "#") {
			return a, b
		}
		a = from + at
	}
}

// line is what stays where a line stood; what goes into a sequence is given to that one.
// gone: all of it does, with its comments.
func (u *upgrade) line(st *stmt, to int) (text string, gone bool) {
	whole := func(s *seqLines, step int, text string) {
		a, b := u.around(st, 0, len(u.src))
		s.text = append(s.text, stepped{step, u.src[a:st.pos] + text + u.src[st.end:b]})
	}
	if st.what == "if" {
		text = u.block(st.pos, st.end, slices.Concat(st.body, st.other))
		if s := u.seqOf[action{st, -1}]; s != nil {
			whole(s, 0, text)
			return "", true
		}
		return text, false
	}
	p := u.plans[st]
	if p == nil {
		p = &plan{}
	}
	var in []*seqLines
	twice, apart, step := false, false, 0
	for i, d := range st.do {
		if s := u.seqOf[action{st, i}]; s != nil {
			twice = twice || slices.Contains(in, s)
			in = append(in, s)
			step = max(step, u.steps[action{st, i}])
		} else if d.Name != "set" && d.Name != "record" && (!u.excludes(d) || d.Name == "rewrite") { // that changes something too
			apart = true
		}
	}
	if len(in) == 0 && len(p.nots)+len(p.gone) == 0 || st.what != "rule" {
		return u.src[st.pos:st.end], false
	}
	function := slices.ContainsFunc(st.do, func(d *Do) bool {
		return !slices.ContainsFunc(u.place.Actions, func(a Action) bool { return a.Name == d.Name })
	})
	split := len(in) > 0 && (twice || apart || slices.ContainsFunc(in, func(s *seqLines) bool { return s != in[0] }))
	if function && len(st.do) > 1 && (split || len(p.nots)+len(p.gone) > 0) {
		u.note(st, true, "the order counts in this line, and it uses a function: write its actions one by one in a sequence { }")
		return u.src[st.pos:st.end], false
	}
	for _, list := range p.nots {
		if len(list) > maxNots {
			u.note(st, true, "many lines above counted before this one. In version 2.1 the one for the smaller site counts: look through them by hand")
			return u.src[st.pos:st.end], false
		}
	}
	lines := u.rule(st, p, split, function)
	if len(in) > 0 && !split {
		whole(in[0], step, strings.Join(lines, "\n"))
		return "", true
	}
	text = strings.Join(lines, "\n")
	if rest := strings.TrimLeft(u.src[st.end:to], " \t"); len(lines) > 0 && strings.HasPrefix(lines[len(lines)-1], "#") && rest != "" && rest[0] != '\n' && rest[0] != '\r' {
		text += "\n"
	}
	return text, text == ""
}

// excludes: only one line can say it.
func (u *upgrade) excludes(d *Do) bool {
	i := slices.IndexFunc(u.place.Actions, func(a Action) bool { return a.Name == d.Name })
	return i >= 0 && u.place.Actions[i].Number > 0
}

// rule is a line, written in several where that is needed. split: what is in a sequence is
// given to that one. function: what it does is told by a function.
func (u *upgrade) rule(st *stmt, p *plan, split, function bool) (out []string) {
	head := func(nots bool) string {
		var parts []string
		for i, q := range st.parts {
			if nots && p.gone[i] {
				continue
			}
			s := strings.TrimSpace(u.src[q.tok.pos:q.end])
			if nots && len(p.nots[i]) > 0 {
				if q.on == nil && q.cond.Op == OpOr {
					s = "(" + s + ")"
				}
				for _, not := range p.nots[i] {
					s += " and not (" + not + ")"
				}
			}
			parts = append(parts, s)
		}
		return strings.Join(parts, ", ")
	}
	var main, rest []string
	for i, d := range st.do {
		text := u.src[d.tok.pos:d.end]
		if s := u.seqOf[action{st, i}]; split && s != nil {
			s.text = append(s.text, stepped{u.steps[action{st, i}], head(false) + " -> " + text})
		} else if len(p.nots)+len(p.gone) > 0 && (u.excludes(d) || function) {
			main = append(main, text)
		} else {
			rest = append(rest, text)
		}
	}
	switch never := len(p.gone) == len(st.parts); {
	case never:
		u.note(st, false, "a line above is for all of this too and stands first, so this one never counted: it is a comment now")
		text := u.src[st.pos:st.end]
		if len(st.do) > 0 {
			text = head(false) + " -> " + strings.Join(main, ", ")
		}
		out = append(out, "# never counted: "+strings.ReplaceAll(text, "\n", "\n#   "))
	case len(p.nots)+len(p.gone) > 0:
		u.note(st, false, "a line above counted first for a part of this: that is written down now")
		if out = append(out, head(true)); len(main) > 0 {
			out[0] += " -> " + strings.Join(main, ", ")
		}
	}
	if len(rest) > 0 {
		out = append(out, head(false)+" -> "+strings.Join(rest, ", "))
	}
	return out
}
