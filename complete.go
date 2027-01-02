package hiss

import (
	"fmt"
	"slices"
	"strings"

	"github.com/irisariuan/snake-hiss/suggest"
)

// Known is what an editor can suggest beyond the language itself.
type Known struct {
	Sites      []string // seen lately, newest first
	Extensions []string
	Networks   []string
	Policies   []string // for turn_on and turn_off
	Devices    []string
	Lists      []string // rule lists
	// Declares tells what the extensions add to the rules. nil: names of extensions
	// are not suggested at all.
	Declares Extensions
}

const maxItems = 50

// Complete is what can go at the cursor, a byte of the text.
func Complete(src string, cursor int, place *Place, k Known) *suggest.Completion {
	cursor = max(0, min(cursor, len(src)))
	all, _ := lex(src)
	toks, _ := lex(src[:cursor])
	w := words{place: place}
	start, last, text := cursor, token{}, false
	for _, t := range toks {
		if t.kind == tEOF || t.kind == tNewline && t.pos == cursor {
			break
		}
		if t.kind == tBad && strings.IndexByte("\"'", src[t.pos]) >= 0 {
			start, last, text = t.pos, t, true
			break
		}
		if t.end == cursor && t.kind == tWord {
			start, last = t.pos, t
			break
		}
		w.pass(t)
	}
	c := completer{w: w, src: src, place: w.place, known: k, names: visible(definitions(src), w.block), whole: Whole(src)}
	if k.Declares != nil {
		for _, u := range usesIn(all) {
			if d := u.declared(k.Declares); d != nil && (u.block == 0 || u.block == w.block) {
				c.uses = append(c.uses, known{u, d})
			}
		}
		c.newer = !slices.ContainsFunc(all, func(t token) bool { return t.kind == tHead && strings.Fields(t.text)[1] == "2" })
	}
	c.top = !slices.ContainsFunc(toks, func(t token) bool {
		return t.kind != tHead && t.kind != tNewline && t.kind != tEOF && t.end < cursor
	})
	if commented(src[:cursor], start) {
		return &suggest.Completion{Start: suggest.Units(src[:cursor]), End: suggest.Units(src[:cursor]), Items: []suggest.Item{}}
	}
	typed := src[start:cursor]
	if text {
		start, typed = c.inText(start, cursor)
	} else {
		if n := w.argument([]token{last}, 0); last.kind == tWord && n > 0 {
			start, typed, c.arg = start+n, typed[n:], typed[:n-1]
		}
		c.all()
	}
	items := make([]suggest.Item, 0, len(c.items))
	seen := map[string]bool{}
	for _, exact := range []bool{true, false} { // what begins so first
		for _, it := range c.items {
			begins := strings.HasPrefix(strings.ToLower(it.Text), strings.ToLower(typed))
			if begins == exact && (begins || len(typed) > 1 && strings.Contains(strings.ToLower(it.Text), strings.ToLower(typed))) && it.Text != typed && !seen[it.Text] && len(items) < maxItems {
				seen[it.Text] = true
				items = append(items, it)
			}
		}
	}
	return &suggest.Completion{Start: suggest.Units(src[:start]), End: suggest.Units(src[:cursor]), Items: items}
}

// commented: the end of s is in a comment.
func commented(s string, from int) bool {
	at := 0
	toks, _ := lex(s)
	for _, t := range toks {
		if t.kind != tEOF && t.kind != tNewline && t.end <= from {
			at = max(at, t.end)
		}
	}
	end := 0
	gap(s, at, from, func(_, to int) { end = to })
	return end > 0 && end == len(s)
}

type completer struct {
	w     words
	arg   string // NAME of NAME: in front of the cursor
	src   string
	place *Place
	known Known
	names []Definition
	items []suggest.Item
	top   bool // no rule stands above
	whole bool // the text has the rules of both places
	uses  []known
	newer bool // the text can have use lines
}

// known is a name of an extension and what it is.
type known struct {
	*used
	d *Declared
}

func (c *completer) add(kind, text, detail string) {
	c.items = append(c.items, suggest.Item{Text: text, Detail: detail, Kind: kind})
}

func (c *completer) all() {
	w, p := &c.w, c.w.prev
	is := func(s string) bool { return (p.kind == tPunct || p.kind == tWord) && p.text == s }
	switch {
	case w.inName():
	case !w.pre22 && w.do && w.depth > 0 && p.kind == tWord && slices.Contains(lifeWords, p.text):
		c.values(Long, nil)
	case w.first.text == placeWord:
		if is(placeWord) {
			c.add("value", Connections.Word, "the rules of a policy")
			c.add("value", Interception.Word, "the rules of the MITM tab")
			if !before22(c.src) {
				c.add("value", appWord, "rules for apps: a device that cannot tell apps apart leaves them out")
			}
		}
	case w.use || w.first.text == useWord && w.prev == w.first:
		c.brings()
	case w.header():
		if !is("(") && !is(",") {
			types := typesOf(w.pre22)
			if is("|") { // lifetime is none of several
				types = typeNames
			}
			for _, t := range strings.Split(types, ", ") {
				c.add("value", t, "")
			}
		}
	case w.typing():
		if !w.pre22 && p.kind == tWord && strings.HasSuffix(p.text, ":") || is("|") {
			for _, t := range strings.Split(typeNames, ", ") { // without lifetime, which is none of several and no result
				c.add("value", t, "")
			}
		}
	case w.begun && is("on"):
		for _, t := range c.place.Triggers {
			c.add("keyword", t.Name, t.Doc)
		}
		for _, u := range c.uses {
			if u.d.Trigger && c.place == Connections {
				c.add("name", u.Name, u.d.as(u.Name))
			}
		}
	case !w.begun && (is("global") || is("local")):
		if c.newer {
			c.add("keyword", useWord, "brings functions and triggers of an extension in")
		}
		for _, k := range definers {
			c.add("keyword", k[0], k[1])
		}
	case is("const"), is("var"), is("fn"):
	case w.compared():
		c.compared()
	case w.do && w.depth == 0 && (is("->") || is("=>") || is(",") || is(thenWord)):
		c.actions()
	case w.do && w.depth == 0:
		if c.whole && c.place == Interception {
			c.add("keyword", thenWord, "the next one only if this one succeeded")
		}
	case w.depth > 0 && c.call() != nil && (is("(") || is(",") || is("|") || is("else") || c.arg != "" || p.kind == tWord && strings.HasSuffix(p.text, ":")):
		c.arguments(c.call(), p)
	case !w.begun || is("(") || is("|") || is(",") || is("and") || is("or") || is("not") || is("if") || is("!") || is("="):
		c.conditions(!w.begun)
	case w.do && w.depth == 1 && p.kind == tWord && !c.old() && slices.ContainsFunc(c.call(), func(q Param) bool { return q.Order }) && !c.behindPort(w.calls[0].pos, p.end):
		c.add("keyword", "else", "where it leads if no connection to that one can be opened")
	case p.kind == tWord && c.w.fact(p.text) != nil && !w.do:
		c.operators(true)
		c.goesOn()
	case !w.do:
		if is(")") {
			c.operators(false)
		}
		c.goesOn()
	}
}

// behindPort: the argument that ends there is port:, which takes no else.
func (c *completer) behindPort(from, to int) bool {
	s := c.src[from:to]
	return strings.HasPrefix(strings.TrimSpace(s[strings.LastIndexAny(s, "(,")+1:]), "port:")
}

func (c *completer) goesOn() {
	if c.w.depth == 0 && c.w.first.text != "if" {
		c.add("keyword", "->", "what to do")
	}
	c.add("keyword", "and", "both have to fit")
	c.add("keyword", "or", "one of them has to fit")
}

func (c *completer) operators(all bool) {
	in := "one of several, or in a range: in (GET|POST), in 400..499"
	if before22(c.src) {
		in = "one of a list, or in a range: in [GET, POST], in 400..499"
	}
	for _, o := range [][2]string{{"==", "is"}, {"!=", "is not"}, {"in", in}, {"contains", "has this text in it"}, {"matches", "a text with *, or a /regular expression/"}} {
		c.add("keyword", o[0], o[1])
	}
	if all {
		c.add("keyword", "<", "less than")
		c.add("keyword", ">", "more than")
	}
}

func (c *completer) actions() {
	on := c.triggers()
	for _, a := range c.place.actions(c.old(), before22(c.src)) {
		if !slices.ContainsFunc(on, func(t Trigger) bool {
			can := t.actions(c.old(), before22(c.src))
			return can != nil && !slices.Contains(can, a.Name) || a.On != nil && !slices.Contains(a.On, t.Name)
		}) {
			c.add("keyword", a.Name, a.Doc)
		}
	}
	for _, d := range c.names {
		if d.Kind == "fn" && d.does {
			c.add("name", d.Name, d.Line)
		}
	}
}

// triggers are those of the line.
func (c *completer) triggers() (out []Trigger) {
	toks, _ := lex(c.src[:c.w.prev.end])
	if c.w.first.text == "fn" { // it is for wherever it is used
		return nil
	}
	for i := len(toks) - 1; i > 0 && toks[i-1].pos >= c.w.first.pos; i-- {
		if toks[i].kind == tWord && toks[i-1].kind == tWord && toks[i-1].text == "on" {
			if t := find(c.place.Triggers, toks[i].text, func(t Trigger) string { return t.Name }); t != nil {
				out = append(out, *t)
			}
		}
	}
	if out == nil {
		out = c.place.Triggers[:1]
	}
	return out
}

// definers are the words that give a name to something.
var definers = [][2]string{{"const", "a name for what is used more than once"}, {"var", "remembers a value for each device"}, {"fn", "a name with parameters"}}

func (c *completer) conditions(begin bool) {
	if n := len(c.w.calls); n > 0 && c.w.prev.text == "(" {
		if t := find(c.place.Triggers, c.w.calls[n-1].text, func(t Trigger) string { return t.Name }); t != nil && t.Of == Time {
			c.add("value", "22:00", "")
			for _, d := range c.names {
				if d.Kind == "const" {
					c.add("name", "$"+d.Name, d.Line)
				}
			}
			return
		}
	}
	if begin {
		for _, k := range [][2]string{{"on", "what starts the rule"}, {"if", "rules that count only while something is so"}} {
			c.add("keyword", k[0], k[1])
		}
		if c.newer {
			c.add("keyword", useWord, "brings functions and triggers of an extension in")
		}
		if c.lists() {
			c.add("keyword", useList, "brings the rules of a rule list in")
		}
		for _, k := range definers {
			c.add("keyword", k[0], k[1])
		}
		if c.top || c.whole && c.w.braces == 0 {
			c.add("keyword", placeWord, "where these rules go")
		}
		if c.whole {
			c.add("keyword", sequence, "lines that are done one after the other, from top to bottom")
			c.add("keyword", "global", "the name counts in the whole text")
			if c.w.braces > 0 {
				c.add("keyword", "local", "the name counts only in this block")
			}
		}
	} else {
		c.add("keyword", "not", "everything but")
	}
	for _, d := range c.names {
		switch {
		case d.Kind == "fn" && !d.does:
			c.add("name", d.Name, d.Line)
		case d.Kind != "fn" && d.Kind != useWord:
			c.add("name", "$"+d.Name, d.Line)
		}
	}
	for _, u := range c.uses {
		if !u.d.Trigger {
			c.add("name", u.Name, u.d.as(u.Name))
		}
	}
	for _, f := range c.place.facts(c.old()) {
		c.add("keyword", f.Name, f.Doc)
	}
	if !before22(c.src) {
		for _, f := range Functions() {
			c.add("keyword", f.Name, f.Doc)
		}
	}
	c.sites()
}

// worked suggests what a calculation with this kind of value, or set(...), can take:
// facts and functions.
func (c *completer) worked(k Kind) {
	fits := func(x Kind) bool { return plainKind(x) == k || k == Any }
	for _, f := range c.place.facts(c.old()) {
		if fits(f.Kind) && (k != Any || f.Kind != Bool) && !slices.Contains(notWorked, f.Name) {
			c.add("keyword", f.Name, f.Doc)
		}
	}
	for _, f := range Functions() {
		if fits(f.Gives) || f.Gives == Any {
			c.add("keyword", f.Name, f.Doc)
		}
	}
}

// values are those of a parameter, with what can be worked out for it.
func (c *completer) valuesOf(q *Param) {
	if q.Kind == Life {
		c.lifetimes()
		return
	}
	if q.Name == sitesWord && !slices.ContainsFunc(c.triggers(), func(t Trigger) bool { return t.Of == Text || t.Of == Time }) {
		c.add("value", triggerSite, aboutTrigger[triggerSite])
		c.add("value", triggerSites, aboutTrigger[triggerSites])
	}
	c.values(q.Kind, q.Words)
	name := c.w.calls[len(c.w.calls)-1].text
	if before22(c.src) || q.Kind == Word {
		return
	}
	if c.builtIn(name) != nil || name == "set" && q.Name == "to" {
		c.worked(q.Kind)
	}
}

// builtIn is the function of the language that is called here.
func (c *completer) builtIn(name string) *Function {
	if before22(c.src) || c.w.do && c.w.depth == 1 {
		return nil
	}
	return functionOf(name)
}

// old: the text is in version 2.
func (c *completer) old() bool { return versionRe.FindString(headRe.FindString(c.src)) == "2" }

func (c *completer) sites() {
	for _, s := range c.known.Sites {
		c.add("recent", s, "")
	}
	c.add("value", "**", "every website")
	c.add("value", "*", "every site this policy takes, and those in its MITM tab")
}

// compared: values of the fact on the left.
func (c *completer) compared() {
	toks, _ := lex(c.src[:c.w.prev.end])
	for i := len(toks) - 1; i >= 0 && toks[i].pos >= c.w.first.pos; i-- {
		if slices.ContainsFunc(c.uses, func(u known) bool { return u.Name == toks[i].text }) {
			return
		}
		if f := c.w.fact(toks[i].text); f != nil && toks[i].kind == tWord {
			c.values(f.Kind, f.Words)
			if f.Name == "method" {
				for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} {
					c.add("value", m, "")
				}
			}
			return
		}
	}
}

func (c *completer) values(k Kind, list []string) {
	for _, w := range list {
		c.add("value", w, "")
	}
	examples := map[Kind][]string{Bool: {"true", "false"}, Long: {"10m", "1h", "1d"}, Speed: {"50KB", "1MB"}, Time: {"22:00..07:00"}}
	for _, e := range examples[k] {
		c.add("value", e, "")
	}
	if k == Site || k == Target {
		c.sites()
	}
	for _, d := range c.names {
		if k == Var && d.Kind == "var" || k != Var && d.Kind != "fn" && d.Kind != useWord {
			c.add("name", "$"+d.Name, d.Line)
		}
	}
}

// call is what the open ( belongs to.
func (c *completer) call() []Param {
	if len(c.w.calls) == 0 {
		return nil
	}
	name := c.w.calls[len(c.w.calls)-1].text
	for _, u := range c.uses {
		if u.Name == name && !u.d.Trigger {
			return u.d.params()
		}
	}
	if f := c.builtIn(name); f != nil {
		return f.Params
	}
	at := *c.place
	at.Actions = c.place.actions(c.old(), before22(c.src))
	return params(&at, name, c.w.do && c.w.depth == 1)
}

func params(p *Place, name string, action bool) []Param {
	if a := find(p.Actions, name, func(a Action) string { return a.Name }); a != nil && action {
		return a.Params
	}
	if f := find(p.Facts, name, func(f Fact) string { return f.Name }); f != nil {
		return f.Params
	}
	return nil
}

func (c *completer) arguments(list []Param, prev token) {
	list = timed(list, before22(c.src))
	if name := c.arg; name != "" || prev.kind == tWord && strings.HasSuffix(prev.text, ":") {
		if name == "" {
			name = strings.TrimSuffix(prev.text, ":")
		}
		if q := find(list, name, func(q Param) string { return q.Name }); q != nil {
			c.valuesOf(q)
		}
		return
	}
	open := c.w.calls[len(c.w.calls)-1]
	used := c.src[open.pos:c.w.prev.end]
	if prev.text == "|" || prev.text == "else" { // another value of the same argument
		last := strings.TrimSpace(used[max(strings.LastIndexByte(used, ','), strings.IndexByte(used, '('))+1:])
		name, _, ok := strings.Cut(last, ":")
		q := find(list, name, func(q Param) string { return q.Name })
		if n := strings.Count(used, ","); !ok && n < len(list) {
			q = &list[n]
		}
		if q != nil && (q.Several && prev.text == "|" || q.Order && prev.text == "else") {
			c.valuesOf(q)
		}
		return
	}
	n := 0 // how many stand there without a name
	if c.w.prev.text == "," || c.w.prev.text == "|" {
		n = strings.Count(used, ",")
	}
	at := 0
	for _, q := range list {
		if q.New && c.old() {
			continue
		}
		if strings.Contains(used, "("+q.Name+":") || strings.Contains(used, " "+q.Name+":") || strings.Contains(used, ","+q.Name+":") {
			continue
		}
		if q.Named {
			c.add("keyword", q.Name+":", q.Doc)
			continue
		}
		if at == n {
			c.valuesOf(&q)
		}
		at++
	}
}

// inText suggests names behind a $, and values for the whole text.
func (c *completer) inText(from, cursor int) (int, string) {
	in := c.src[from:cursor]
	if i := strings.LastIndexByte(in, '$'); i > 0 && in[0] == '"' && (nameRe.MatchString(in[i+1:]) || in[i+1:] == "") {
		for _, p := range c.place.Parts {
			c.add("value", "$"+p, "of the request")
		}
		for _, d := range c.names {
			if d.Kind != "fn" && d.Kind != useWord {
				c.add("name", "$"+d.Name, d.Line)
			}
		}
		return from + i, in[i:]
	}
	call := ""
	if len(c.w.calls) > 0 {
		call = c.w.calls[len(c.w.calls)-1].text
	}
	lists := map[string][]string{"extension": c.known.Extensions, "run": c.known.Extensions, "network": c.known.Networks, "join": c.known.Networks, "leave": c.known.Networks, "device": c.known.Devices, "turn_on": c.known.Policies, "turn_off": c.known.Policies, listWord: c.known.Lists}
	if p := c.w.prev; c.w.use && p.text == "extension" || c.lists() && c.w.first.text == useWord && p.text == listWord && p.pos > c.w.first.pos {
		call = p.text
	}
	for _, v := range lists[call] {
		if !strings.ContainsAny(v, "'\"\\$\n") {
			c.add("name", in[:1]+v+in[:1], "")
		}
	}
	return from, in
}

// lists: a rule list can be brought in here.
func (c *completer) lists() bool { return c.place == Connections && c.whole && !before22(c.src) }

// brings suggests what goes in a use line: names with the extension that has them, or
// those of the one that the line says.
func (c *completer) brings() {
	p := c.w.prev
	switch {
	case p.kind == tWord && p.text == "from":
		c.add("keyword", "extension", "its name goes behind it")
	case p.text != "," && p != c.w.first:
		if p.text != "as" && p.text != "extension" && p.kind == tWord {
			c.add("keyword", "from", "which extension it is from")
			c.add("keyword", "as", "another name for it here")
		}
	case p == c.w.first && c.lists() && len(c.known.Lists) > 0:
		for _, name := range c.known.Lists {
			c.add("name", listWord+" "+quote(name, false), "its rules count here")
		}
		if c.known.Declares == nil {
			return
		}
		fallthrough
	case c.known.Declares != nil:
		line, _, _ := strings.Cut(c.src[c.w.prev.end:], "\n")
		for _, name := range c.known.Extensions {
			from := " from extension " + quote(name, false)
			if _, rest, ok := strings.Cut(line, " extension "); ok {
				if !strings.HasPrefix(strings.ToLower(strings.Trim(rest, " \"'")), strings.ToLower(name)) {
					continue
				}
				from = ""
			}
			all, ok := c.known.Declares(name)
			if !ok {
				continue
			}
			for _, d := range all {
				if !d.Trigger || c.place == Connections {
					c.add("name", d.Name+from, d.as(d.Name))
				}
			}
		}
	}
}

// Definition is a name that a text gives to something.
type Definition struct {
	Name  string
	Kind  string // const, var, fn, use
	Start int    // of the name, in bytes
	End   int
	Line  string // as it is written
	does  bool   // a fn that is an action
	block int    // that it is local to, 0: none
}

func definitions(src string) (out []Definition) {
	toks, _ := lex(src)
	in := blocksOf(toks)
	for i := 0; i+1 < len(toks); i++ {
		t, n := toks[i], toks[i+1]
		if t.kind != tWord || t.text != "const" && t.text != "var" && t.text != "fn" || i > 0 && toks[i-1].kind != tNewline && !slices.Contains([]string{"global", "local", "{"}, toks[i-1].text) || n.kind != tWord || !nameRe.MatchString(n.text) {
			continue
		}
		d := Definition{Name: n.text, Kind: t.text, Start: n.pos, End: n.end}
		if i > 0 && toks[i-1].text == "local" {
			d.block = in[i]
		}
		j := i
		for ; toks[j].kind != tNewline && toks[j].kind != tEOF; j++ {
			d.does = d.does || toks[j].kind == tPunct && (toks[j].text == "->" || toks[j].text == "=>")
		}
		d.Line = strings.Join(strings.Fields(src[t.pos:toks[j-1].end]), " ")
		out = append(out, d)
	}
	for _, u := range usesIn(toks) {
		out = append(out, Definition{Name: u.Name, Kind: useWord, block: u.block, Start: u.tok.end - len(u.Name), End: u.tok.end, Line: useWord + " " + u.Of + " from extension " + quote(u.Extension, false)})
	}
	slices.SortStableFunc(out, func(a, b Definition) int { return a.Start - b.Start })
	return out
}

// blocksOf are the numbers of the place blocks that the tokens stand in, 0: in none.
func blocksOf(toks []token) []int {
	w, out := words{place: Connections}, make([]int, len(toks))
	for i, t := range toks {
		w.pass(t)
		out[i] = w.block
	}
	return out
}

// visible are the names that count in a place block.
func visible(list []Definition, block int) []Definition {
	return slices.DeleteFunc(list, func(d Definition) bool { return d.block != 0 && d.block != block })
}

// Definitions are the names a text defines, in order.
func Definitions(src string) []Definition { return definitions(src) }

// Info is what is known of the word at a place in a text.
type Info struct {
	Start, End int
	Text       string // what it is, as code
	Doc        string // and in words
	Defined    *Definition
	// Number is the built-in one of an action, 0: it excludes no other.
	Number int
}

// At tells of the word at a byte of the text; nil: there is nothing to say.
func At(src string, at int, place *Place) *Info { return AtWith(src, at, place, nil) }

// AtWith is At on a device that has these extensions.
func AtWith(src string, at int, place *Place, have Extensions) *Info {
	spans := Spans(src, place)
	i := slices.IndexFunc(spans, func(s Span) bool { return s.Start <= at && at < s.End })
	if i < 0 {
		return nil
	}
	s := spans[i]
	word := src[s.Start:s.End]
	info := &Info{Start: s.Start, End: s.End}
	if s.Kind == SpanFunction || s.Kind == SpanTrigger {
		toks, _ := lex(src)
		uses := usesIn(toks)
		block := 0
		if slices.ContainsFunc(uses, func(u *used) bool { return u.block > 0 }) {
			block = wordsAt(src, s.Start, place).block
		}
		for _, u := range uses {
			if u.block != 0 && u.block != block {
				continue
			}
			if u.Name != word && (u.Of != word || s.Start != u.tok.pos) {
				continue
			}
			for _, d := range definitions(src) {
				if d.Name == u.Name && d.block == u.block {
					info.Text, info.Defined = d.Line, &d
				}
			}
			if d := u.declared(have); d != nil {
				info.Text, info.Doc = d.as(u.Name), fmt.Sprintf("from the extension %s", u.Extension)
			}
			return info
		}
	}
	switch s.Kind {
	case SpanFact:
		place := placeAt(src, s.Start, place)
		f := find(place.Facts, word, func(f Fact) string { return f.Name })
		info.Text, info.Doc = f.Name+list(f.Params)+": "+Param{Kind: f.Kind, Words: f.Words, Must: true}.Type(), f.Doc
	case SpanAction:
		place := placeAt(src, s.Start, place)
		a := find(place.Actions, word, func(a Action) string { return a.Name })
		info.Text, info.Doc, info.Number = a.Name+list(timed(a.Params, before22(src))), a.Doc, a.Number
	case SpanTrigger:
		place := placeAt(src, s.Start, place)
		t := find(place.Triggers, word, func(t Trigger) string { return t.Name })
		if t == nil {
			return nil
		}
		info.Text, info.Doc = "on "+t.Name, t.Doc
	case SpanArgument:
		q := argument(src, s.Start, strings.TrimSuffix(word, ":"), place)
		if q == nil {
			return nil
		}
		info.Text, info.Doc = q.Name+": "+q.Type(), q.Doc
	case SpanName, SpanFunction:
		name := strings.Trim(word, "${}")
		for _, d := range visible(definitions(src), wordsAt(src, s.Start, place).block) {
			if d.Name == name && (d.Kind == "fn") == (s.Kind == SpanFunction) {
				info.Text, info.Defined = d.Line, &d
				return info
			}
		}
		if f := functionOf(name); f != nil && s.Kind == SpanFunction && !before22(src) {
			info.Text, info.Doc = f.as(), f.Doc
			return info
		}
		if !slices.Contains(place.Parts, name) {
			return nil
		}
		info.Text, info.Doc = "$"+name, "of the request"
	case SpanSite:
		switch word {
		case "**":
			info.Text, info.Doc = "**", "every website"
		case "*":
			info.Text, info.Doc = "*", "every site this policy takes, and those in its MITM tab"
		case triggerSite, triggerSites:
			if info.Text, info.Doc = word, aboutTrigger[word]; before22(src) {
				return nil
			}
		default:
			return nil
		}
	default:
		return nil
	}
	return info
}

// wordsAt are the words of the line up to a byte of the text.
func wordsAt(src string, at int, place *Place) words {
	toks, _ := lex(src)
	w := words{place: place}
	for _, t := range toks {
		if t.pos >= at {
			break
		}
		w.pass(t)
	}
	return w
}

// placeAt is the place that the line at a byte of the text is for.
func placeAt(src string, at int, place *Place) *Place { return wordsAt(src, at, place).place }

// PlaceAt is the place that the line at a byte of a text is for: in one from version 2.1 on
// it can be another than that of the editor.
func PlaceAt(src string, at int, place *Place) *Place { return placeAt(src, at, place) }

// argument finds the parameter behind NAME: at a place in a text.
func argument(src string, at int, name string, place *Place) *Param {
	w := wordsAt(src, at, place)
	c := completer{w: w, place: w.place}
	return find(timed(c.call(), before22(src)), name, func(q Param) string { return q.Name })
}

// timed are the parameters as the version of the text has them: see Life.
func timed(list []Param, pre22 bool) []Param {
	if !pre22 {
		return list
	}
	list = before22s(list)
	for i := range list {
		if list[i].Kind == Life {
			list[i].Kind, list[i].Doc = Long, "how long it holds"
		}
	}
	return list
}

func list(ps []Param) string {
	if len(ps) == 0 {
		return ""
	}
	return "(" + join(ps, func(q Param) string {
		return q.Name + ": " + q.Type()
	}) + ")"
}
