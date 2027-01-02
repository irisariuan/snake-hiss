package hiss

import (
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The line that brings names of an extension into a text:
//
//	use over_limit as kids_limit, lesson_done from extension "Kids time"
//
// What is wrong with such a name is no mistake of the text alone: an extension can
// be changed, or not be on this device. So a rule that asks for it stays and has no
// answer, all others work on, and what is wrong is told in Set.OnSave.

// Extensions tells what an extension declares for the rules. Capital letters in
// its name make no difference. ok false: there is no such extension.
type Extensions func(name string) (declared []*Declared, ok bool)

// Call is what a rule asks a function of an extension (Case.Call).
type Call struct {
	Extension string // as the rules write it
	Function  string // as the extension calls it
	// Given are the arguments in the order in which they are declared, one that the
	// rule leaves out too; nil: none.
	Given []*Value
	// Drop: on_fail: drop, so without an answer the connection is blocked.
	Drop bool
	// Result is the type it answers with.
	Result Kind
	// Gone: nothing can answer, as the extension, or what the rule gives it, is not
	// what it was, or is not known here (Extensions).
	Gone bool
	key  string
}

// Takes reports whether v is an answer: one of the type that the function declares.
func (q *Call) Takes(v Value) bool {
	return !q.Gone && v.Kind == q.Result && !math.IsNaN(v.Num) && !math.IsInf(v.Num, 0)
}

// Key is the same for questions that are the same one, whatever happens without an
// answer.
func (q *Call) Key() string {
	if q.key != "" {
		return q.key
	}
	out := Started(q.Extension, q.Function)
	for _, v := range q.Given {
		if v == nil {
			out += " none"
		} else {
			out += " " + string(v.Kind) + strconv.Quote(v.Text) + strconv.FormatFloat(v.Num, 'g', -1, 64)
		}
	}
	return out
}

// Call is what the node asks an extension; nil: nothing.
func (n *Node) Call() *Call {
	if n.Op != OpCall || n.m == nil {
		return nil
	}
	return n.m.call
}

// Started is Case.Trigger for a trigger of an extension.
func Started(extension, trigger string) string {
	return trigger + " from extension " + quote(strings.ToLower(extension), false)
}

// Use is a name of a text that an extension declares.
type Use struct {
	Name      string // in the text
	Extension string
	Of        string // what the extension calls it
}

// used is a name of a use line.
type used struct {
	Use
	tok   token
	d     *Declared // nil: not known, or it is not there
	block int       // that it is local to, 0: none; only from usesIn
	// Of a function: what it is as a fact, for the parentheses.
	params []Param
}

const (
	useWord   = "use"
	useSample = `use over_limit from extension "kids-time"`
)

// uses: a line begins that brings names in. use is no word of version 2, and there
// it can be the name of a function.
func (p *parser) uses() bool {
	t := p.toks[min(p.i+1, len(p.toks)-1)]
	return p.cur().kind == tWord && p.cur().text == useWord && t.kind == tWord && !reserved[t.text]
}

func (p *parser) use() (*stmt, error) {
	if err := newer(p.old, p.next()); err != nil {
		return nil, err
	}
	st := &stmt{what: useWord}
	name := func() (token, error) {
		t := p.next()
		if t.kind != tWord || !nameRe.MatchString(t.text) || reserved[t.text] {
			return t, errAt(t, "the name of a function or a trigger goes here, as in %s", useSample)
		}
		return t, nil
	}
	for {
		t, err := name()
		if err != nil {
			return nil, err
		}
		u := &used{Use: Use{Name: t.text, Of: t.text}, tok: t}
		if p.eat("as") {
			if t, err = name(); err != nil {
				return nil, err
			}
			u.Name, u.tok.end = t.text, t.end
		}
		if st.uses = append(st.uses, u); !p.eat(",") {
			break
		}
	}
	if t := p.cur(); !p.eat("from") || !p.eat("extension") {
		return nil, errAt(t, "say from which extension, as in %s", useSample)
	}
	t := p.next()
	switch {
	case t.kind != tString || strings.TrimSpace(t.text) == "":
		return nil, errAt(t, "the name of the extension goes here in quotation marks, as in %s", useSample)
	case t.fills:
		return nil, errAt(t, "write the name of the extension itself: a name with $ cannot stand for it here")
	}
	for _, u := range st.uses {
		u.Extension = t.text
	}
	return st, nil
}

// onSave tells of what is wrong with a name of an extension, each thing once.
func (c *checker) onSave(err error) {
	e := err.(*Error)
	e.Text = shown(e.Text)
	k := *e
	if !c.saved[k] {
		c.saved[k] = true
		c.set.OnSave = append(c.set.OnSave, err)
	}
}

// wrong tells of what two conditions or lines say against each other. Which questions
// are the same one can depend on what the extension declares: that only a save tells,
// and the rule stays.
func (c *checker) wrong(n *Node, err error) (stays bool) {
	if stays = c.asksCall(n); stays {
		c.onSave(err)
	} else {
		c.fail(err)
	}
	return stays
}

// triggers: the language has a trigger with this name.
func (c *checker) triggers(name string) bool {
	is := func(t Trigger) bool { return t.Name == name }
	return slices.ContainsFunc(c.place.Triggers, is) || c.whole && slices.ContainsFunc(c.other().place.Triggers, is)
}

// asksCall: an extension is asked in n.
func (c *checker) asksCall(n *Node) bool {
	if len(c.uses) == 0 {
		return false
	}
	out, had := c.calls[n]
	if !had {
		out = n.Op == OpCall || n.Op != OpList && slices.ContainsFunc(n.Kids, c.asksCall)
		c.calls[n] = out
	}
	return out
}

// bring takes the names of a use line in.
func (c *checker) bring(st *stmt) {
	for _, u := range st.uses {
		if c.known(u.Name) {
			c.fail(errAt(u.tok, "there is already something called %s: give this one another name, as in use %s as my_%s from extension %s", u.Name, u.Of, u.Of, quote(u.Extension, false)))
			continue
		}
		// Hiss can get a word later that the text has here: then it stays what the line says.
		plain := shown(u.Name)
		if c.taken(plain) || plain == "site" || slices.Contains(parts, plain) || c.triggers(plain) {
			c.onSave(errAt(u.tok, "%s means something already: give this one another name, as in use %s as my_%s from extension %s", u.Name, u.Of, u.Of, quote(u.Extension, false)))
		}
		c.uses[u.Name] = u
		as := u.Use
		as.Name = plain
		c.set.Uses = append(c.set.Uses, as)
		if c.have == nil {
			continue
		}
		all, ok := c.have(u.Extension)
		if !ok {
			c.onSave(errAt(u.tok, "there is no extension %q", u.Extension))
			continue
		}
		if i := slices.IndexFunc(all, func(d *Declared) bool { return d.Name == u.Of }); i >= 0 {
			u.d, u.params = all[i], all[i].params()
			continue
		}
		c.onSave(errAt(u.tok, "the extension %q declares no %s", u.Extension, u.Of))
	}
}

// params are those of a fact, for what shows and suggests them.
func (d *Declared) params() (out []Param) {
	for _, q := range d.Params {
		out = append(out, Param{Name: q.Name, Kind: q.Kind, Must: !q.Left, Several: q.Type.Many})
	}
	if !d.Trigger {
		out = append(out, onFail)
	}
	return out
}

var onFail = Param{Name: "on_fail", Doc: "what happens when the extension gives no answer", Kind: Word, Words: []string{"drop"}, Named: true}

// ask makes the questions of a function of an extension: of several values each is
// one by itself, and one of them has to fit.
func (c *checker) ask(n *Node, u *used, in *scope, depth int) (*Node, error) {
	given := make([]Arg, 0, len(n.Args))
	picks := [][]*Node{nil} // the values of each question
	for _, a := range n.Args {
		v, err := c.expandValue(a.Value, in, depth)
		if err != nil {
			return nil, err
		}
		given = append(given, Arg{Name: a.Name, Value: v})
		if a.Name == onFail.Name && !drops(given[len(given)-1:]) {
			return nil, errAt(v.tok, "%s: %s goes here", onFail.Name, onFail.Words[0])
		}
		of := itemsOf(v)
		for _, k := range of {
			if k.Op == OpRef || k.Op == OpCalc || k.Op == OpRegex || k.Op == OpList || k.Fills { // wrong whatever the extension takes
				if _, err := c.value(k, nil); err != nil {
					return nil, err
				}
			}
		}
		if len(picks)*len(of) > maxGroup {
			return nil, errAt(v.tok, "the parentheses stand for more than %d names: write several lines", maxGroup)
		}
		var next [][]*Node
		for _, have := range picks {
			for _, k := range of {
				next = append(next, append(slices.Clone(have), k))
			}
		}
		picks = next
	}
	if err := c.grow((len(picks)-1)*(1+len(given)), n.tok); err != nil {
		return nil, err
	}
	// The questions are the same ones whether the extension is known or not, so that
	// what is too large is so on every device.
	questions := func(one func(pick []*Node) ([]Arg, *Call)) *Node {
		out := &Node{Op: OpOr, tok: n.tok, m: newMatcher(more{asks: true})}
		for _, pick := range picks {
			args, call := one(pick)
			call.Extension, call.Function, call.Drop = u.Extension, u.Of, drops(given)
			call.key = call.Key() // rules are asked often
			x := &Node{Op: OpCall, Text: n.Text, Args: args, tok: n.tok, m: newMatcher(more{call: call})}
			if u.d != nil && !call.Gone {
				call.Result = u.d.Result
				x.m.fact = &Fact{Name: n.Text, Kind: u.d.Result, Params: u.params}
			}
			out.Kids = append(out.Kids, x)
		}
		if len(out.Kids) == 1 {
			return out.Kids[0]
		}
		return out
	}
	silent := func() *Node {
		return questions(func(pick []*Node) ([]Arg, *Call) {
			args := slices.Clone(given)
			for i, k := range pick {
				args[i].Value = k
			}
			return args, &Call{Gone: true}
		})
	}
	if u.d == nil { // what it takes is not known, and nothing will answer
		return silent(), nil
	}
	gone := func(err error) (*Node, error) {
		c.onSave(err)
		return silent(), nil
	}
	if u.d.Trigger {
		return gone(errAt(n.tok, "%s starts a rule: write on %s", n.Text, n.Text))
	}
	to, err := pair(n.Text, u.params, given)
	if err != nil {
		return gone(err)
	}
	start := make([]*Value, len(u.d.Params))
	for i, q := range u.d.Params {
		if start[i] = q.Default; !q.Left && !slices.ContainsFunc(to, func(p *Param) bool { return p.Name == q.Name }) {
			return gone(errAt(n.tok, "%s lacks its %s", n.Text, q.Name))
		}
	}
	at := make([]int, len(given)) // which parameter each argument is for; -1: on_fail
	type place struct {           // one node can stand in several arguments
		arg int
		n   *Node
	}
	values := map[place]forScript{}
	for k, a := range given {
		at[k] = slices.IndexFunc(u.d.Params, func(q DeclaredParam) bool { return q.Name == to[k].Name })
		if at[k] < 0 {
			continue
		}
		of, err := c.toScript(a.Value, u.d.Params[at[k]])
		if err != nil {
			return gone(err)
		}
		for i, x := range itemsOf(a.Value) {
			values[place{k, x}] = of[i]
		}
	}
	return questions(func(pick []*Node) ([]Arg, *Call) {
		args, call := slices.Clone(given), &Call{Given: slices.Clone(start)}
		for k, x := range pick {
			if i := at[k]; i >= 0 {
				v := values[place{k, x}]
				args[k] = Arg{Name: to[k].Name, Value: v.n, first: given[k].Name == ""}
				call.Given[i] = v.v
			}
		}
		return args, call
	}), nil
}

// itemsOf are the values of an argument: those of a group, or the one.
func itemsOf(n *Node) []*Node {
	if of, several := items(n); several {
		return of
	}
	return []*Node{n}
}

// drops: on_fail: drop is among the arguments.
func drops(given []Arg) bool {
	return slices.ContainsFunc(given, func(a Arg) bool {
		return a.Name == onFail.Name && (a.Value.Op == OpFact || a.Value.Op == OpWord) && a.Value.Text == onFail.Words[0] && len(a.Value.Args) == 0
	})
}

// forScript is one value of an argument; v nil: none.
type forScript struct {
	n *Node
	v *Value
}

// toScript are the values of an argument, one for each call.
func (c *checker) toScript(n *Node, q DeclaredParam) ([]forScript, error) {
	if err := c.typed(n, param{name: q.Name, typ: q.Type}); err != nil {
		return nil, err
	}
	var out []forScript
	for _, n := range itemsOf(n) {
		if isNone(n, q.Kind) {
			out = append(out, forScript{n, nil})
			continue
		}
		v := Value{}
		if q.Kind == Site {
			x, err := c.fits(n, Param{Name: q.Name, Kind: Site})
			if err != nil {
				return nil, err
			}
			v = Value{Kind: Site, Text: strings.ToLower(x.Text)} // as names of connections are written
		} else {
			var err error
			if v, err = c.value(n, nil); err != nil {
				return nil, err
			}
		}
		switch {
		case v.Kind == Long && v.Num < 0:
			return nil, errAt(n.tok, "%s: a duration goes here, not forever", q.Name)
		case v.Num > declaredNum:
			return nil, errAt(n.tok, "%s: this number is too high", q.Name)
		}
		out = append(out, forScript{n, &v})
	}
	return out, nil
}

// startedBy is the trigger that a line names if it is one of an extension.
func (c *checker) startedBy(on *trigger) *Trigger {
	u := c.uses[on.name]
	if u == nil {
		return nil
	}
	return &Trigger{Name: u.Name, Of: Text, Actions: []string{"set", cutWord}, Without: noConnection}
}

// starts is the condition of a line that a trigger of an extension starts: that it
// came with this text. nil: any.
func (c *checker) starts(r *Rule, on *trigger) (*Node, error) {
	u := c.uses[on.name]
	if c.place != Connections {
		return nil, errAt(on.tok, "%s starts only the rules of a policy, as nothing but a var can change then", u.Name)
	}
	r.Trigger = Started(u.Extension, u.Of)
	if u.d != nil && !u.d.Trigger {
		c.onSave(errAt(on.tok, "%s is a function: it goes in a condition, and starts no rule", u.Name))
	}
	if on.of == nil {
		return nil, nil
	}
	n, err := c.expandValue(on.of, c.consts, 0)
	if err != nil {
		return nil, err
	}
	if u.d != nil && u.d.Trigger && len(u.d.Params) == 0 {
		c.onSave(errAt(on.of.tok, "%s comes without a text: leave the parentheses out", u.Name))
	}
	if isNone(n, Text) {
		return nil, errAt(on.of.tok, "%s: none is nothing to ask for: leave it out, or write what it is", u.Name)
	}
	if err := c.typed(n, param{name: u.Name, typ: Type{Name: "text", Many: true, None: true}}); err != nil {
		return nil, err
	}
	of, several := items(n)
	if !several {
		of = []*Node{n}
	}
	out := &Node{Op: OpOr, tok: on.of.tok, m: newMatcher(more{})}
	for _, k := range of {
		v, err := c.value(k, nil)
		if err != nil {
			return nil, err
		}
		out.Kids = append(out.Kids, &Node{Op: OpStart, Text: u.Name, Args: []Arg{{Value: k, first: true}}, tok: k.tok, m: newMatcher(more{value: v})})
	}
	if len(out.Kids) == 1 {
		return out.Kids[0], nil
	}
	return out, nil
}

// Calls: the rule asks a function of an extension.
func (r *Rule) Calls() bool { return !r.plain }

// Waits are the questions to extensions that keep a rule from being certain: those
// whose answer could still change whether it fits.
func (s *Set) Waits(r *Rule, c *Case) (out []*Call) {
	had := map[*Call]bool{}
	s.EachWait(r, c, func(q *Call) bool {
		if !had[q] {
			had[q], out = true, append(out, q)
		}
		return true
	})
	return out
}

// EachWait goes through Waits until f says false, maybe with one more than once.
func (s *Set) EachWait(r *Rule, c *Case, f func(q *Call) bool) {
	if r.plain {
		return
	}
	ask := &asking{Case: c}
	names := r.names(c)
	if len(names) == 0 {
		names = []string{""}
	}
	var walk func(n *Node, name string, neg bool) bool
	walk = func(n *Node, name string, neg bool) bool {
		if s.is(n, ask, name, neg) != Maybe {
			return true
		}
		if x := n.Call(); x != nil && !f(x) {
			return false
		}
		for _, k := range n.Kids {
			if n.Op != OpCompare || k.Op == OpCall {
				if !walk(k, name, neg != (n.Op == OpNot)) {
					return false
				}
			}
		}
		return true
	}
	for _, name := range names {
		if !walk(r.Target, name, false) {
			return
		}
	}
}

// CouldBeSure: with the answers of extensions that are still asked for, the rule can be
// certain to fit, whatever else is not known.
func (s *Set) CouldBeSure(r *Rule, c *Case) bool {
	return s.fits(r, &asking{Case: c, hope: true}) == YesSure
}

func isAnswer(n *Node) error {
	return errAt(n.tok, "what %s answers goes in a condition: nothing else can be given it", n.Text)
}

// alone finds numbers and texts of extensions that stand where a yes or no goes. They
// have no answer. n is no larger than what can be asked (size).
func (c *checker) alone(n *Node) *Node {
	if len(c.uses) == 0 {
		return n
	}
	if out := c.lone[n]; out != nil {
		return out
	}
	out := n
	switch {
	case n.Op == OpCall && n.m.fact != nil && n.m.fact.Kind != Bool:
		c.onSave(isBare(n))
		out = n.gone()
	case n.Op == OpAnd || n.Op == OpOr || n.Op == OpNot:
		for i, k := range n.Kids {
			x := c.alone(k)
			if x != k && out == n {
				one := *n
				one.Kids, one.m = slices.Clone(n.Kids), newMatcher(more{})
				out = &one
			}
			out.Kids[i] = x
		}
	}
	c.lone[n] = out
	return out
}

// gone is the question without an answer.
func (n *Node) gone() *Node {
	call, out := *n.m.call, *n
	call.Gone = true
	out.m = newMatcher(more{call: &call})
	return &out
}

// above tells of use lines below a rule of the text, or of their place block: who reads
// the rules from the top has to know by then what the names are.
func (c *checker) above(list []*stmt) {
	ruled := false
	for _, st := range list {
		switch {
		case st.what == "rule" || st.what == "if" || st.what == sequence:
			ruled = true
		case st.what == "place":
			c.above(st.body)
			ruled = ruled || slices.ContainsFunc(st.body, func(in *stmt) bool { return in.what == "rule" || in.what == "if" || in.what == sequence })
		case st.what == useWord && ruled:
			c.fail(errAt(token{pos: st.pos, end: st.end}, "use stands above the first rule"))
		}
	}
}

// usesIn are the names of extensions that a text has, also of one with mistakes.
func usesIn(toks []token) (out []*used) {
	var in []int
	for i := range toks {
		at := i // of the line
		if i > 0 && toks[i-1].kind == tWord && (toks[i-1].text == "global" || toks[i-1].text == "local") {
			at--
		}
		if p := (&parser{toks: toks, i: i}); p.uses() && (at == 0 || toks[at-1].kind == tNewline || toks[at-1].text == "{") {
			if st, err := p.use(); err == nil {
				if at < i && toks[at].text == "local" {
					if in == nil {
						in = blocksOf(toks)
					}
					for _, u := range st.uses {
						u.block = in[i]
					}
				}
				out = append(out, st.uses...)
			}
		}
	}
	return out
}

// declared is what the name is, nil: that is not known.
func (u *used) declared(have Extensions) *Declared {
	if have == nil {
		return nil
	}
	all, _ := have(u.Extension)
	for _, d := range all {
		if d.Name == u.Of {
			return d
		}
	}
	return nil
}

// as is how it is written at the top of the code, under this name.
func (d *Declared) as(name string) string {
	var ps []Param
	out := "on " + name
	if !d.Trigger {
		out = name
	}
	for _, q := range d.Params {
		ps = append(ps, Param{Name: q.Name, Kind: q.Kind, Must: !q.Left, Several: q.Type.Many})
	}
	if out += list(ps); !d.Trigger {
		if len(ps) == 0 {
			out += "()"
		}
		out += ": " + Param{Kind: d.Result, Must: true}.Type()
	}
	return out
}

var nameRestRe = regexp.MustCompile(`^[ \t]+([a-z][a-z0-9_]*)(?:[ \t,]|$)`)

// bringsIn: behind the word use goes a name, in the rest of the text.
func bringsIn(rest string) bool {
	rest, _, _ = strings.Cut(rest, "\n")
	m := nameRestRe.FindStringSubmatch(rest)
	return m != nil && !reserved[m[1]]
}
