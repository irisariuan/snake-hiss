package hiss

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Upgrade22 writes a text in version 2.1 in version 2.2, so that it means the same: what a
// function does stands behind =>, a function with a name that the language has now
// gets another one, and several things have the sign for what is meant (see
// several22). Where it could not do that a note is Lost, and the text is not to be
// used.
func Upgrade22(src string) (out Upgraded) {
	head := headRe.FindString(src)
	if v := versionRe.FindString(head); v != "2.1" {
		if out.Text = src; v != "2.2" {
			out.Notes = append(out.Notes, UpgradeNote{Rule: strings.TrimSpace(head), Text: "only rules in version 2.1 are changed to 2.2", Lost: true})
		}
		return out
	}
	toks, _ := lex(src)
	had, other := map[string]bool{}, map[string]string{}
	for _, t := range toks {
		had[t.text] = true
	}
	for _, d := range definitions(src) {
		if f := functionOf(d.Name); d.Kind != "fn" || (f == nil || f.Sign) && d.Name != exclude && d.Name != cutWord || other[d.Name] != "" {
			continue
		}
		name := "my_" + d.Name
		for had[name] {
			name += "_2"
		}
		other[d.Name] = name
		out.Notes = append(out.Notes, UpgradeNote{Rule: d.Line, Text: fmt.Sprintf("%s is a word of the language now: this one is called %s", d.Name, name)})
	}
	ed := &edits{src: src}
	write := func(t token, text string) { ed.put(t.pos, t.end, text) }
	above := exclusions(src)
	remembers := false // in the line of a var, where a word is no function
	makes := false     // behind the fn of a definition, before its =
	for i, t := range toks {
		for len(above) > 0 && t.pos >= above[0].End {
			ed.put(above[0].End, above[0].End, " -> "+exclude+", "+prioritize+"("+strconv.Itoa(above[0].priority)+")")
			above = above[1:]
		}
		switch {
		case len(above) > 0 && t.pos == above[0].Pos:
			write(t, "")
		case t.kind == tHead:
			write(t, strings.Replace(src[t.pos:t.end], "2.1", "2.2", 1))
		case t.kind == tNewline:
			makes, remembers = false, false
		case t.kind == tWord && t.text == "var" && !remembers && toks[i+1].kind == tWord && (i == 0 || toks[i-1].kind != tPunct || toks[i-1].text == "{"):
			remembers = true
		case t.kind == tWord && t.text == "fn" && (i == 0 || toks[i-1].kind != tPunct || toks[i-1].text == "{"):
			makes = true
		case t.kind == tWord && other[t.text] != "" && !remembers:
			write(t, other[t.text])
		case makes && t.kind == tPunct && t.text == "=" && toks[i+1].kind == tPunct && toks[i+1].text == "->":
			makes = false
			write(t, "=>")
			write(toks[i+1], "")
		}
	}
	lost := lives22(several22(src, toks, ed), src, ed)
	out.Notes = append(out.Notes, lost...)
	out.Text = Format(ed.all())
	keys := func(src string) (out []string, errs []error) {
		a, b, errs := CompileBoth(src)
		done := map[*Node]*Node{}
		var blocks []string // a local name has the sum of its text behind it: here its block
		for i := range 1 + strings.Count(src, placeWord) {
			blocks = append(blocks, signOf(sha256.Sum256([]byte(src)), i), ofBlock+strconv.Itoa(i))
		}
		rename := strings.NewReplacer(blocks...)
		for _, s := range []*Set{a, b} {
			for _, r := range s.Rules {
				if r.Out { // its number is told by exclusions
					r.priority = aboveAll
				}
				r.Target = unordered(r.Target, rename, done)
				r.alive()
				out = append(out, r.Key())
			}
			vars := []string{""}
			for name, v := range s.Vars {
				vars = append(vars, name[:len(Shown(name))]+" "+string(v.Kind)+" "+v.String())
			}
			slices.Sort(vars)
			out = append(out, vars...)
		}
		return out, errs
	}
	was, wrong := keys(src)
	is, errs := keys(out.Text)
	for _, err := range errs {
		e := err.(*Error)
		out.Notes = append(out.Notes, UpgradeNote{Rule: lineAt(out.Text, e.Pos), Text: e.Text, Lost: true})
	}
	if s, _, errs := CompileBoth(out.Text); len(errs) == 0 {
		if i := slices.IndexFunc(s.Rules, func(r *Rule) bool { return r.Does("drop") != nil }); i >= 0 {
			out.Notes = append(out.Notes, UpgradeNote{Rule: lineAt(out.Text, s.Rules[i].Pos), Text: "a drop now also ends connections that are open already. To block only new ones write drop(cut: false)"})
		}
	}
	if len(errs) == 0 && len(wrong) == 0 && len(lost) == 0 && !slices.Equal(was, is) {
		out.Notes = append(out.Notes, UpgradeNote{Text: "these rules would mean something else in version 2.2", Lost: true})
	}
	return out
}

// exclusions are the lines with ! of a text in 2.1 that stood above lines with a
// prioritize, with the number that they need for that now.
func exclusions(src string) (out []*Rule) {
	s, _ := Compile(src, Connections)
	most := 0
	for _, r := range s.Rules {
		if r.Excludes() {
			most = max(most, r.priority)
		}
	}
	if most == 0 {
		return nil
	}
	for _, r := range s.leaving {
		out = append(out, &Rule{Pos: r.Pos, End: r.End, priority: most})
	}
	slices.SortFunc(out, (*Rule).order)
	return out
}

// edits are changes to a text. One can be inside of another that asks for it.
type edits struct {
	src  string
	list []change
}

type change struct {
	from, to int
	text     func() string
}

func (e *edits) put(from, to int, text string) {
	e.list = append(e.list, change{from, to, func() string { return text }})
}

func (e *edits) all() string {
	slices.SortStableFunc(e.list, func(a, b change) int { return cmp.Or(a.from-b.from, b.to-a.to) })
	return e.part(0, len(e.src))
}

// part is the text from..to with what was changed in it.
func (e *edits) part(from, to int) string {
	var b strings.Builder
	at := from
	i, _ := slices.BinarySearchFunc(e.list, from, func(x change, from int) int { return x.from - from })
	for ; i < len(e.list) && e.list[i].from <= to; i++ {
		x := e.list[i]
		if x.from == to && to < len(e.src) {
			break // it goes behind what this is a part of
		}
		if x.from >= at && x.to <= to {
			b.WriteString(e.src[at:x.from] + x.text())
			at = x.to
		}
	}
	b.WriteString(e.src[at:to])
	return b.String()
}

// several22 gives each "several" its sign: in [80, 443] is in (80|443), sites are joined
// with | in place of or, and in a line with commas an and with what it joins stands in
// parentheses. list are the lines.
func several22(src string, toks []token, ed *edits) (list []*stmt) {
	p := &parser{toks: toks, src: src, pre22: true, whole: true, joins: map[*Node]joint{}}
	if p.cur().kind == tHead {
		p.next()
	}
	if _, _, end := placeLine(toks); end > 0 {
		p.i, p.placed = end, true
	}
	var errs []error
	list = p.lines(false, &errs)
	c := &checker{consts: &scope{vals: map[string]*Node{}}, fns: map[string]*stmt{}}
	index := map[int]int{} // where a token begins: which it is
	for i, t := range toks {
		index[t.pos] = i
	}
	behind := map[string]bool{} // the names that stand behind an in
	lists := map[*Node]bool{}   // those there
	var consts []*stmt
	var in func(n *Node)
	in = func(n *Node) {
		switch n.Op {
		case OpRef:
			behind[n.Text] = true
		case OpList:
			lists[n] = true
			for _, k := range n.Kids {
				in(k)
			}
		}
	}
	each(list, func(st *stmt) {
		switch st.what {
		case "const":
			c.consts.vals[st.name] = st.target
			consts = append(consts, st)
		case "fn":
			c.fns[st.name] = st
		case "rule":
			if len(st.parts) < 2 {
				return
			}
			for _, q := range st.parts {
				if loose(toks[q.from:q.to]) {
					ed.put(q.tok.pos, q.tok.pos, "(")
					ed.put(q.end, q.end, ")")
				}
			}
		}
	}, func(n *Node, _ *stmt) {
		if n.Op == OpCompare && n.Text == "in" {
			in(n.Kids[1])
		}
	})
	for had := -1; had != len(behind)+len(lists); { // a const can be made of others
		had = len(behind) + len(lists)
		for _, st := range consts {
			if behind[st.name] {
				in(st.target)
			}
		}
	}
	for n := range lists {
		i := index[n.tok.pos]
		one := len(n.Kids) == 1
		sign := [2]string{"(", ")"}
		// What goes on in another line stays in parentheses.
		if end := closing(toks, i); one && !strings.Contains(src[toks[i].pos:toks[end].end], "\n") {
			sign = [2]string{}
		}
		if one {
			if i > 0 && toks[i-1].kind == tWord && toks[i-1].text == "in" && !isRange(n.Kids[0]) && n.Kids[0].Op != OpRef && n.Kids[0].Op != OpList {
				ed.put(toks[i-1].pos, toks[i-1].end, "==")
			}
		}
		ed.put(toks[i].pos, toks[i].end, sign[0])
		end, deep := closing(toks, i), 0
		ed.put(toks[end].pos, toks[end].end, sign[1])
		for ; i < end; i++ {
			switch t := toks[i]; {
			case t.kind != tPunct:
			case t.text == "(" || t.text == "[":
				deep++
			case t.text == ")" || t.text == "]":
				deep--
			case t.text == "," && deep == 1 && i+1 == end:
				ed.put(t.pos, t.end, "")
			case t.text == "," && deep == 1:
				ed.put(t.pos, t.end, "|")
			}
		}
	}
	c.siteOrs(list, func(x orOf) {
		at, ok := p.joins[x.n]
		if !ok {
			return
		}
		first, last := slices.Index(x.site, true), 0
		others := false // between the sites
		for i, is := range x.site {
			if is {
				last = i
			}
		}
		for i := first; i < last; i++ {
			others = others || !x.site[i]
		}
		if !others {
			for i := first; i < last; i++ {
				ed.put(at.signs[i].pos, at.signs[i].end, "|")
			}
			return
		}
		ed.list = append(ed.list, change{at.from, at.end, func() string {
			open, end := "", ""
			kid := func(i int) string { // with the comments around it
				from, to := at.from, at.end
				if i > 0 {
					from = at.signs[i-1].end
				}
				if i < len(at.signs) {
					to = at.signs[i].pos
					if strings.Contains(src[toks[index[to]-1].end:to], "#") { // it is the last of its line
						open, end = "(", ")"
						return strings.TrimSpace(ed.part(from, to)) + "\n"
					}
				}
				return strings.TrimSpace(ed.part(from, to))
			}
			var sites, rest []string
			for i, is := range x.site {
				if is {
					sites = append(sites, kid(i))
				} else {
					rest = append(rest, kid(i))
				}
			}
			return open + strings.Join(append([]string{strings.Join(sites, "|")}, rest...), " or ") + end
		}})
	})
	return list
}

// closing is the ) or ] of the ( or [ at i.
func closing(toks []token, i int) int {
	for deep := 0; i < len(toks); i++ {
		if t := toks[i]; t.kind == tPunct {
			switch t.text {
			case "(", "[":
				deep++
			case ")", "]":
				if deep--; deep == 0 {
					return i
				}
			}
		}
	}
	return len(toks) - 1
}

// unordered is n with what has no order in one order, and a list of one value as that
// value, so that two that mean the same have one key.
func unordered(n *Node, rename *strings.Replacer, done map[*Node]*Node) *Node {
	if x := done[n]; x != nil {
		return x
	}
	if len(n.Kids) == 0 && !strings.Contains(n.Text, ofBlock) {
		return n
	}
	x := *n
	done[n], x.Text = &x, rename.Replace(n.Text)
	m := matcher{more: noMore}
	if n.m != nil {
		m = *n.m
	}
	m.key, x.m = "", &m // the keys of long lists are made once
	x.Kids = nil
	for _, k := range n.Kids {
		k = unordered(k, rename, done)
		if (n.Op == OpOr || n.Op == OpAnd) && k.Op == n.Op {
			x.Kids = append(x.Kids, k.Kids...)
		} else {
			x.Kids = append(x.Kids, k)
		}
	}
	switch n.Op {
	case OpOr, OpAnd, OpList:
		slices.SortFunc(x.Kids, func(a, b *Node) int { return strings.Compare(key(a), key(b)) })
		x.Kids = slices.CompactFunc(x.Kids, func(a, b *Node) bool { return key(a) == key(b) })
	case OpCompare:
		if r := x.Kids[1]; n.Text == "in" && r.Op == OpList && len(r.Kids) == 1 {
			if x.Kids[1] = r.Kids[0]; !isRange(r.Kids[0]) {
				x.Text = "=="
			}
		}
	}
	return &x
}
