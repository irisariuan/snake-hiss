package hiss

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
)

// Beside is what a policy had beside its text up to version 2.1: the apps and devices that
// it was for, and those that it left out. Each is a condition as the text has it, as
// app("Slack", children: true).
type Beside struct {
	Apps, Devices []string
	Left          []string // apps or devices
	// Named are conditions that only get a name: the text has it, if it is free.
	Named []NamedApp
	// Lists are the rule lists of the policy, and ListsRoute says that they have a rule
	// that takes a site, ListsLookup one on lookup(...).
	Lists                   []string
	ListsRoute, ListsLookup bool
	// All: the policy takes all traffic, of these apps if there are some. In version 2.2
	// the lines of its own text say for whom that is, those of its lists do not.
	All bool
}

// NamedApp is a name for apps.
type NamedApp struct{ Name, Cond string }

// IntoText writes what a policy had beside its text into it, in version 2.2, so that the
// policy takes the same. Its rules for connections were for these apps only, so they go
// into an if, and with apps alone that stands in an app block:
//
//	app("Slack") + a.example   -->   @place app {
//	                                   if app("Slack") {
//	                                     a.example
//	                                   }
//	                                 }
//
// What starts with something else, as on time(...), all names and the MITM rules never
// asked for the apps and stay where they are. Where a note is Lost, the policy is to stay
// as it was.
func IntoText(src string, b Beside) Upgraded {
	if strings.TrimSpace(src) == "" {
		src = "@rules 2.2\n"
	}
	out := Upgrade22(src)
	boxed := len(b.Apps)+len(b.Devices)+len(b.Left)+len(b.Named)+len(b.Lists) > 0
	if out.lost() || !boxed && !b.All {
		return out
	}
	out.Text = strings.TrimRight(out.Text, "\n") + "\n"
	out.Text = inBlocks(out.Text)
	m := mover{src: out.Text, out: &out, at: -1}
	stmts, _, _, main, errs := parse(m.src, nil)
	for _, err := range errs {
		m.lose(err.(*Error).Pos, err.Error())
	}
	if out.lost() {
		return out
	}
	routes := b.ListsRoute
	s, _ := Compile(m.src, Connections)
	who := oneOf(slices.Concat(b.Apps, b.Devices))
	limited := who != ""
	apps := len(b.Apps) > 0 || slices.ContainsFunc(b.Left, isAppCond)
	facts := &factsOnly{facts: []string{"app", "device", "group"}, made: map[*Node]*Node{}, and: map[*Node]*Node{}}
	for _, r := range s.Rules {
		takes := r.Does("route") != nil || r.Does("redirect") != nil
		routes = routes || takes
		switch {
		case b.All && !limited && takes && facts.of(r.Target) != nil:
			m.lose(r.Pos, "with All Traffic a line that takes an app or a device says for whom that is from version 2.2 on, so this policy would take less")
		case apps && r.Trigger == "lookup":
			m.lose(r.Pos, onLookup)
		}
	}
	if apps && b.ListsLookup {
		out.Notes = append(out.Notes, UpgradeNote{Text: onLookup, Lost: true})
	}
	if limited && (b.All || !routes) {
		// What blocks is stronger than the line with the apps alone, but not with a number
		// below zero.
		for _, r := range s.Rules {
			if !r.Out && r.priority < 0 && r.Does("drop") != nil {
				m.lose(r.Pos, "the line that takes the apps would win over this one, as its number is below 0")
			}
		}
	}
	if out.lost() || !boxed {
		return out
	}
	if limited {
		m.policy(stmts, main, who)
	}
	if out.lost() {
		return out
	}
	// The block for apps, and what goes beside it: rule lists, and all if a device is among
	// them.
	var own, all []string
	top := 0 // the highest number in the text: who is left out is so for that line too
	for _, r := range s.Rules {
		if r.priority <= MaxPriority {
			top = max(top, r.priority)
		}
	}
	for _, l := range b.Left {
		line := "!" + l
		if top > 0 {
			line = l + " -> " + exclude + ", " + prioritize + "(" + strconv.Itoa(top) + ")"
		}
		if isAppCond(l) {
			own = append(own, line)
		} else {
			all = append(all, line)
		}
	}
	to := &own
	if len(b.Devices) > 0 {
		to = &all
	}
	if limited {
		if b.All || !routes {
			*to = append(*to, who)
		}
		if len(m.moved) > 0 {
			*to = append(*to, "if "+who+" {\n"+strings.Join(m.moved, "\n")+"\n}")
		}
	}
	lists := m.lists
	for _, l := range b.Lists {
		use := useList + " " + quote(l, false)
		if !slices.Contains(lists, use) && !slices.ContainsFunc(s.Lists, func(u ListUse) bool { return u.Name == l }) {
			lists = append(lists, use)
		}
	}
	if !limited {
		all = append(all, lists...)
	} else {
		if len(lists) > 0 {
			all = append(all, "if "+who+" {\n"+strings.Join(lists, "\n")+"\n}")
		}
	}
	add := ""
	taken := map[string]bool{}
	for _, d := range definitions(m.src) {
		taken[d.Name] = true
	}
	for _, n := range b.Named {
		name := n.Name
		for taken[name] {
			name += "_2"
		}
		taken[name] = true
		add += "const " + name + " = " + n.Cond + "\n"
	}
	if len(own) > 0 {
		add += placeWord + " " + appWord + " {\n" + strings.Join(own, "\n") + "\n}\n"
	}
	if len(all) > 0 {
		if text := strings.Join(all, "\n"); main == Connections {
			add += text + "\n"
		} else {
			add += placeWord + " " + Connections.Word + " {\n" + text + "\n}\n"
		}
	}
	out.Text = Format(m.write(add))
	if _, _, errs := CompileBoth(out.Text); len(errs) > 0 {
		e := errs[0].(*Error)
		out.Notes = append(out.Notes, UpgradeNote{Rule: lineAt(out.Text, e.Pos), Text: e.Text, Lost: true})
	}
	return out
}

func isAppCond(cond string) bool { return strings.HasPrefix(cond, appWord+"(") }

const onLookup = "which app looks a name up did not matter here, but it would once the apps are in the text, and often a service of the system looks up for all of them"

// inBlocks is a text with a block in place of the line that says where all rules go. Rules
// for connections need none.
func inBlocks(src string) string {
	toks, _ := lex(src)
	_, value, end := placeLine(toks)
	if end == 0 {
		return src
	}
	from := strings.LastIndexByte(src[:value.pos], '\n') + 1
	line, rest, _ := strings.Cut(src[from:], "\n")
	if i := strings.IndexByte(line, '#'); i >= 0 {
		rest = line[i:] + "\n" + rest
	}
	if goesIn(value) == Interception {
		return src[:from] + placeWord + " " + Interception.Word + " {\n" + rest + "}\n"
	}
	return src[:from] + rest
}

func (u *Upgraded) lost() bool {
	return slices.ContainsFunc(u.Notes, func(n UpgradeNote) bool { return n.Lost })
}

// oneOf joins conditions with or, and the names of apps in one app( ).
func oneOf(list []string) string {
	names := map[string][]string{} // by the word
	var words, out []string
	for _, c := range list {
		word, in, _ := strings.Cut(strings.TrimSuffix(c, ")"), "(")
		if toks, errs := lex(in); len(errs) > 0 || len(toks) < 2 || toks[0].kind != tString || toks[1].kind != tNewline {
			out = append(out, c)
			continue
		}
		if names[word] == nil {
			words = append(words, word)
		}
		if !slices.Contains(names[word], in) {
			names[word] = append(names[word], in)
		}
	}
	var all []string
	for _, w := range words {
		all = append(all, w+"("+strings.Join(names[w], "|")+")")
	}
	return strings.Join(append(all, out...), " or ")
}

// mover takes the rules for connections out of a text.
type mover struct {
	src          string
	out          *Upgraded
	moved, lists []string // what it took; those with rule lists by themselves, as no app block has them
	edits        []edit
	at           int // where the first of them stood, outside of blocks; -1: there is none
}

// edit is another text for a stretch.
type edit struct {
	from, to int
	text     string
}

func (m *mover) lose(pos int, why string) {
	n := UpgradeNote{Rule: lineAt(m.src, pos), Text: why, Lost: true}
	if l := m.out.Notes; len(l) == 0 || l[len(l)-1] != n { // one line can be many rules
		m.out.Notes = append(l, n)
	}
}

// write is the text with the edits, and add where the first rule stood.
func (m *mover) write(add string) string {
	if m.at < 0 {
		m.at = len(m.src)
	}
	all := append(slices.Clone(m.edits), edit{m.at, m.at, add})
	slices.SortStableFunc(all, func(a, b edit) int { return cmp.Or(a.from-b.from, a.to-b.to) })
	return edited(m.src, 0, len(m.src), all)
}

func edited(src string, from, to int, all []edit) string {
	var b strings.Builder
	for _, e := range all {
		b.WriteString(src[from:e.from] + e.text)
		from = e.to
	}
	return b.String() + src[from:to]
}

// policy looks for them in the whole text.
func (m *mover) policy(stmts []*stmt, main *Place, who string) {
	for _, st := range stmts {
		from, to := m.span(st)
		was, moved, lists := len(m.edits), len(m.moved), len(m.lists)
		switch {
		case st.what != "place" && main == Connections:
			m.take(st)
		case st.what != "place" || st.place != Connections:
			continue
		case slices.ContainsFunc(st.body, func(in *stmt) bool { return in.local }):
			m.within(st, who) // what is local counts only in this block, so its rules stay
			continue
		default:
			for _, in := range st.body {
				m.take(in)
			}
			if len(st.body) > 0 && len(m.edits)-was == len(st.body) { // nothing is left in it
				// Its own comments go along too.
				first := m.edits[was]
				list, at := &m.moved, moved
				if len(m.moved) == moved {
					list, at = &m.lists, lists
				}
				*list = append(slices.Insert(*list, at, comments(m.src[from:first.from])...), comments(edited(m.src, first.from, to, m.edits[was:]))...)
				m.edits = append(m.edits[:was], edit{from, to, ""})
			}
		}
		if m.at < 0 && len(m.edits) > was {
			m.at = from
		}
	}
}

// comments are those in a text that has nothing else with a # in it.
func comments(text string) (out []string) {
	for line := range strings.Lines(text) {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			out = append(out, strings.TrimRight(line[i:], "\n"))
		}
	}
	return out
}

// within puts the if into a place block.
func (m *mover) within(st *stmt, who string) {
	edits, moved, lists := m.edits, m.moved, m.lists
	m.edits, m.moved, m.lists = nil, nil, nil
	for _, in := range st.body {
		m.take(in)
	}
	text, own := strings.Join(append(m.moved, m.lists...), "\n"), m.edits
	m.edits, m.moved, m.lists = edits, moved, lists
	if text == "" {
		return
	}
	end := strings.LastIndexByte(m.src[:st.end], '}')
	line := strings.TrimRight(m.src[:end], " \t")
	start := ""
	if !strings.HasSuffix(line, "\n") {
		start = "\n"
	}
	m.edits = append(m.edits, append(own, edit{end, end, start + "if " + who + " {\n" + text + "\n}\n"})...)
}

// take moves a statement if it is for connections.
func (m *mover) take(st *stmt) {
	conns, others, lists := kindsOf(st)
	switch {
	case !conns:
		return
	case others:
		m.lose(st.pos, "this is for connections and for something else too: write a line or an if for each")
		return
	}
	from, to := m.span(st)
	m.edits = append(m.edits, edit{from, to, ""})
	if text := strings.Trim(m.src[from:to], "\n"); lists {
		m.lists = append(m.lists, text)
	} else {
		m.moved = append(m.moved, text)
	}
}

// kindsOf: a statement has rules for connections, and others; lists: it brings in rule
// lists.
func kindsOf(st *stmt) (conns, others, lists bool) {
	switch st.what {
	case useList:
		return true, false, true
	case "rule":
		for _, q := range st.parts {
			if q.on == nil || q.on.name == "connect" || q.on.name == "lookup" {
				conns = true
			} else {
				others = true
			}
		}
	case "if", sequence:
		for _, in := range slices.Concat(st.body, st.other) {
			c, o, l := kindsOf(in)
			conns, others, lists = conns || c, others || o, lists || l
		}
	}
	return conns, others, lists
}

// span is a statement with the comments above it and behind it.
func (m *mover) span(st *stmt) (from, to int) {
	from, to = st.pos, st.end
	rest, _, _ := strings.Cut(m.src[to:], "\n")
	if t := strings.TrimSpace(rest); t == "" || t[0] == '#' {
		to = min(to+len(rest)+1, len(m.src))
	}
	line := strings.LastIndexByte(m.src[:from], '\n') + 1
	if strings.TrimSpace(m.src[line:from]) != "" {
		return from, to
	}
	for from = line; from > 0; from = line {
		line = strings.LastIndexByte(m.src[:from-1], '\n') + 1
		if t := strings.TrimSpace(m.src[line:from]); t == "" || t[0] != '#' {
			break
		}
	}
	return from, to
}
