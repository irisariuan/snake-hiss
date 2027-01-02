package hiss

import (
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A calculation works a value out of others: $visits + 1, length(request_url). It is
// a value like that of a fact, so it can be compared and given to a variable. Without
// one of its values it has none, and while one is not known, it is not known either.

// OpCalc is a calculation: Text is the name of its Function, Kids are its values in the
// order of the parameters. One that was left out is an opNone.
const OpCalc Op = "calc"

// Function works a value out of others.
type Function struct {
	Name   string
	Doc    string
	Params []Param
	// Gives is what comes out; Any: what its first value is.
	Gives Kind
	// Sign: it stands between its two values, as in 1 + 2.
	Sign bool
	// Fills: it also counts when its first value is none.
	Fills bool
	// whole are the parameters that take a whole number other than 0, and above those
	// that take one above 0. They are checked at save where the number is written there.
	whole, above []string
	work         func(v []Value) Value // the zero Value: nothing comes out
}

const (
	// maxNumber is how far numbers go: whole ones are exact up to here. What would be
	// more stays there, so that a count never starts again from below.
	maxNumber = 1<<53 - 1
	// maxWorked is how many letters a text that is worked out can have; the rest is cut
	// off. maxParts is how many combinations of several values, as of headers with one
	// name, are worked out.
	maxWorked = 1 << 16
	maxParts  = 1 << 8
	// maxTogether is how many letters come out for all of them.
	maxTogether = 1 << 20
	// maxCalc is how many values one has, with those of the names in it.
	maxCalc = 1 << 8
)

var (
	ofText   = Param{Name: "text", Doc: "the text", Kind: Text, Must: true}
	ofNumber = Param{Name: "number", Doc: "the number", Kind: Number, Must: true}
	twoOf    = []Param{{Name: "first", Doc: "a number", Kind: Number, Must: true}, {Name: "second", Doc: "another number", Kind: Number, Must: true}}
	byNumber = Param{Name: "by", Doc: "the number to divide by, above 0", Kind: Number, Must: true, Named: true}
)

var functions = []Function{
	{Name: "+", Doc: "adds two numbers", Params: twoOf, Gives: Number, Sign: true, work: func(v []Value) Value { return number(v[0].Num + v[1].Num) }},
	{Name: "-", Doc: "takes the second number from the first", Params: twoOf, Gives: Number, Sign: true, work: func(v []Value) Value { return number(v[0].Num - v[1].Num) }},
	{Name: "*", Doc: "multiplies two numbers", Params: twoOf, Gives: Number, Sign: true, work: func(v []Value) Value { return number(v[0].Num * v[1].Num) }},
	{Name: "divided", Doc: "one number divided by another", Params: []Param{ofNumber, byNumber}, Gives: Number, above: []string{"by"}, work: func(v []Value) Value { return number(v[0].Num / v[1].Num) }},
	{Name: "remainder", Doc: "what is left when a number is divided, from 0 on", Params: []Param{ofNumber, byNumber}, Gives: Number, above: []string{"by"}, work: func(v []Value) Value {
		x := math.Mod(v[0].Num, v[1].Num)
		if x < 0 {
			x += v[1].Num
		}
		if out := number(x); out.Num < v[1].Num {
			return out
		}
		return number(0) // 0.3 is a little less than three times 0.1
	}},
	{Name: "rounded", Doc: "the nearest whole number, or the next one up or down", Params: []Param{ofNumber, {Name: "to", Doc: "which whole number", Kind: Word, Words: []string{"nearest", "up", "down"}, Named: true}}, Gives: Number, work: func(v []Value) Value {
		switch v[1].Text {
		case "up":
			return number(math.Ceil(v[0].Num))
		case "down":
			return number(math.Floor(v[0].Num))
		}
		return number(math.Round(v[0].Num))
	}},
	{Name: "absolute", Doc: "the number without its minus sign", Params: []Param{ofNumber}, Gives: Number, work: func(v []Value) Value { return number(math.Abs(v[0].Num)) }},
	{Name: "lowest", Doc: "the lower one of two numbers", Params: twoOf, Gives: Number, work: func(v []Value) Value { return number(min(v[0].Num, v[1].Num)) }},
	{Name: "highest", Doc: "the higher one of two numbers", Params: twoOf, Gives: Number, work: func(v []Value) Value { return number(max(v[0].Num, v[1].Num)) }},
	{Name: "number", Doc: "the number that a text says; none if it says no number", Params: []Param{ofText}, Gives: Number, work: func(v []Value) Value {
		s := strings.TrimSpace(v[0].Text)
		if !numberRe.MatchString(s) {
			return Value{}
		}
		x, _ := strconv.ParseFloat(s, 64) // one that is too large is the largest
		return number(x)
	}},
	{Name: "length", Doc: "how many letters a text has", Params: []Param{ofText}, Gives: Number, work: func(v []Value) Value { return number(float64(utf8.RuneCountInString(v[0].Text))) }},
	{Name: "count", Doc: "how often a text is in another one", Params: []Param{ofText, {Name: "of", Doc: "the text to look for", Kind: Text, Must: true}}, Gives: Number, work: func(v []Value) Value {
		if v[1].Text == "" {
			return Value{}
		}
		return number(float64(strings.Count(v[0].Text, v[1].Text)))
	}},
	{Name: "lowercase", Doc: "the text in small letters", Params: []Param{ofText}, Gives: Text, work: func(v []Value) Value { return worked(strings.ToLower(cut(v[0].Text))) }},
	{Name: "uppercase", Doc: "the text in capital letters", Params: []Param{ofText}, Gives: Text, work: func(v []Value) Value { return worked(strings.ToUpper(cut(v[0].Text))) }},
	{Name: "trimmed", Doc: "the text without spaces at its ends", Params: []Param{ofText}, Gives: Text, work: func(v []Value) Value { return worked(strings.TrimSpace(v[0].Text)) }},
	{Name: "slice", Doc: "a part of a text, by the places of its letters", Params: []Param{ofText, {Name: "from", Doc: "its first letter: 1 is the first of the text, -1 the last", Kind: Number, Must: true, Named: true}, {Name: "to", Doc: "its last letter", Kind: Number, Named: true}}, Gives: Text, whole: []string{"from", "to"}, work: func(v []Value) Value {
		s := []rune(cut(v[0].Text))
		from, to := place(v[1], len(s)), len(s)
		if v[2].Kind != "" {
			to = place(v[2], len(s))
		}
		if from, to = max(from, 1), min(to, len(s)); from > to {
			return worked("")
		}
		return worked(string(s[from-1 : to]))
	}},
	{Name: "item", Doc: "one of the texts between the signs that divide a text; none if there are not that many", Params: []Param{ofText, {Name: "by", Doc: "the text that divides it, as \",\"", Kind: Text, Must: true, Named: true}, {Name: "at", Doc: "which one: 1 is the first, -1 the last", Kind: Number, Must: true, Named: true}}, Gives: Text, whole: []string{"at"}, work: func(v []Value) Value {
		if v[1].Text == "" {
			return Value{}
		}
		at := place(v[2], strings.Count(v[0].Text, v[1].Text)+1)
		if at < 1 {
			return Value{}
		}
		rest := v[0].Text
		for ; at > 1; at-- {
			ok := false
			if _, rest, ok = strings.Cut(rest, v[1].Text); !ok {
				return Value{}
			}
		}
		one, _, _ := strings.Cut(rest, v[1].Text)
		return worked(one)
	}},
	{Name: "replaced", Doc: "the text with another one in place of each that is found", Params: []Param{ofText, {Name: "old", Doc: "the text to look for", Kind: Text, Must: true}, {Name: "new", Doc: "the text to put there", Kind: Text, Must: true}}, Gives: Text, work: func(v []Value) Value {
		s, old, now := cut(v[0].Text), v[1].Text, v[2].Text
		if old == "" {
			return Value{}
		}
		var b strings.Builder
		for b.Len() <= maxWorked { // no more is kept
			before, rest, ok := strings.Cut(s, old)
			if b.WriteString(before); !ok {
				break
			}
			b.WriteString(now)
			s = rest
		}
		return worked(b.String())
	}},
	{Name: "joined", Doc: "two texts or numbers as one text", Params: []Param{{Name: "first", Doc: "a text or a number", Kind: Any, Must: true}, {Name: "second", Doc: "what goes behind it", Kind: Any, Must: true}, {Name: "between", Doc: "the text between the two", Kind: Text, Named: true}}, Gives: Text, work: func(v []Value) Value {
		return worked(cut(v[0].String()) + cut(v[2].Text) + cut(v[1].String()))
	}},
	{Name: "with_default", Doc: "the value, or another one if there is none", Params: []Param{{Name: "value", Doc: "a text or a number", Kind: Any, Must: true}, {Name: "default", Doc: "what it is if there is none", Kind: Any, Must: true}}, Gives: Any, Fills: true, work: func(v []Value) Value {
		if v[0].Kind == "" {
			return v[1]
		}
		return v[0]
	}},
}

var numberRe = regexp.MustCompile(`^[+-]?[0-9]+(?:\.[0-9]+)?$`)

// number keeps within what numbers can be, and to six digits behind the point: what
// computers make of 0.1 + 0.2 is a little more than 0.3.
func number(x float64) Value {
	if x = max(-maxNumber, min(x, maxNumber)); math.Abs(x) < 1<<32 {
		x = math.Round(x*1e6) / 1e6
	}
	return Value{Kind: Number, Num: x + 0} // no -0
}

func worked(s string) Value { return Value{Kind: Text, Text: cut(s)} }

// cut is the beginning of a text that is too long.
func cut(s string) string {
	if len(s) <= maxWorked {
		return s
	}
	n := maxWorked
	for n > maxWorked-utf8.UTFMax && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// place is the one that a number means among n: -1 is the last. What is none is 0.
func place(v Value, n int) int {
	switch x := v.Num; {
	case x != math.Trunc(x):
		return 0
	case x < 0:
		return max(0, n+1+int(x))
	default:
		return int(x)
	}
}

// Functions are those that the language has, without the signs.
func Functions() []Function {
	return slices.DeleteFunc(slices.Clone(functions), func(f Function) bool { return f.Sign })
}

func functionOf(name string) *Function {
	return find(functions, name, func(f Function) string { return f.Name })
}

// as is the function as its help shows it.
func (f *Function) as() string {
	any, name := string(Text)+"|"+string(Number), f.Name
	if f.Gives == Any { // what its first value is
		any, name = "T", name+"<T>"
	}
	of := func(q Param) string {
		if q.Kind == Any {
			return any
		}
		return q.Type()
	}
	return name + "(" + join(f.Params, func(q Param) string { return q.Name + ": " + of(q) }) + "): " + of(Param{Kind: f.Gives, Must: true})
}

// resultType is the type of what comes out of a calculation that was checked, or of one that
// was worked out when saving. ok false: it is neither.
func (c *checker) resultType(n *Node) (t Type, ok bool) {
	if n.Op != OpCalc && n.Op != OpWord && n.Op != OpText || n.Op == OpCalc && n.m == nil {
		return t, false
	}
	k := Kind("")
	if n.Op == OpCalc {
		k = n.m.value.Kind
	} else if v, err := c.value(n, nil); err == nil {
		k = v.Kind
	}
	return Type{Name: string(k)}, k == Text || k == Number
}

// ---- reading ----

// sum reads what follows a value: + and another one. Signs of two kinds need
// parentheses, as and and or do.
func (p *parser) sum(n *Node) (*Node, error) {
	first := ""
	for terms := 0; ; terms++ {
		t := p.cur()
		if t.kind != tWord {
			return n, nil
		}
		sign := t.text == "+" || t.text == "-" || t.text == "*"
		if !sign {
			if !p.pre22 && len(t.text) > 1 && strings.IndexByte("+-*", t.text[0]) >= 0 && strings.IndexByte("0123456789$", t.text[1]) >= 0 {
				return nil, noSpace(t)
			}
			return n, nil
		}
		if err := newer22(p.pre22, t); err != nil {
			return nil, err
		}
		if first == "" {
			if first = t.text; n.Op == OpWord && nameRe.MatchString(n.Text) { // the name of a fact
				n.Op = OpFact
			}
		} else if (first == "*") != (t.text == "*") {
			return nil, errAt(t, "* together with + or - needs parentheses, as in ($a + 1) * 2")
		}
		if terms >= maxNested {
			return nil, errAt(t, "this goes too deep: at most %d levels", maxNested)
		}
		p.next()
		k, err := p.primary()
		if err != nil {
			return nil, err
		}
		n = &Node{Op: OpCalc, Text: t.text, Kids: []*Node{n, k}, tok: t}
	}
}

func noSpace(t token) error {
	return errAt(t, "a sign for calculating has a space on both sides, as in $a - 1")
}

// gluedRe is $a+1, which reads as a part of a site.
var gluedRe = regexp.MustCompile(`^\$(?:\{[a-z][a-z0-9_]*\}|[a-z][a-z0-9_]*)[-+*](?:[0-9]+|\$[a-z{].*)?$`)

// gluedNumbersRe is 10*60, which reads as one too. 10-60 can be a name.
var gluedNumbersRe = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)?[*+][0-9]+(?:\.[0-9]+)?$`)

// ---- checking ----

// isCalc: it is one that is not worked out yet, or a function of the text that is one.
func (c *checker) isCalc(n *Node) bool {
	for range maxDepth {
		if n.Op == OpCalc {
			return true
		}
		if n.Op != OpFact || !n.called {
			return false
		}
		fn := c.fns[n.Text]
		if fn == nil || fn.target == nil || c.pre22 {
			return c.builtIn(n.Text) != nil
		}
		if c.canBeValue(fn) {
			return true
		}
		n = fn.target
	}
	return false
}

// builtIn is the function of the language with this name that the text can use; one of
// its own comes first.
func (c *checker) builtIn(name string) *Function {
	if c.pre22 || c.fns[name] != nil || c.uses[name] != nil {
		return nil
	}
	if f := functionOf(name); f != nil && !f.Sign {
		return f
	}
	return nil
}

// changes: it is a value that is known when the rule is used.
func (c *checker) changes(n *Node) bool {
	return n.Op == OpCalc || n.Op == OpRef || n.Asks() && !slices.Contains(notWorked, n.Text)
}

// leads: it is a calculation, or a name that stands for one.
func (c *checker) leads(n *Node, in *scope) bool {
	for range maxDepth {
		if n.Op != OpRef {
			return c.isCalc(n) || n.Op == OpCalc
		}
		v, at, ok := in.get(n.Text)
		if !ok {
			return false
		}
		n, in = v, at
	}
	return false
}

// calculate checks a calculation. What is known at save is worked out at once, and is a
// number or a text like one that is written there.
func (c *checker) calculate(n *Node, in *scope, depth int) (*Node, error) {
	if n.m != nil {
		return n, nil
	}
	if fn := c.fns[n.Text]; fn != nil && n.Op == OpFact {
		if err := c.inLoop(n.Text, c.consts); err != nil {
			return nil, err
		}
		if depth > maxDepth {
			return nil, tooDeep(n.tok)
		}
		in, err := c.bind(fn, n.Args, in, n.tok, depth)
		if err != nil {
			return nil, err
		}
		if !c.isCalc(fn.target) {
			return c.expandValue(fn.target, in, depth+1)
		}
		return c.calculate(fn.target, in, depth+1)
	}
	f := functionOf(n.Text)
	given := n.Args
	if f.Sign {
		given = []Arg{{Value: n.Kids[0]}, {Value: n.Kids[1]}}
	}
	to, err := pair(f.Name, f.Params, given)
	if err != nil {
		return nil, err
	}
	out := &Node{Op: OpCalc, Text: f.Name, Kids: make([]*Node, len(f.Params)), tok: n.tok}
	if err := c.grow(1+len(f.Params), n.tok); err != nil {
		return nil, err
	}
	// In the check of a function that no line uses, its parameters are only samples.
	sample := c.trying && in != c.consts && !c.fixed(n)
	known := true
	kinds := make([]Kind, len(f.Params))
	for i, a := range given {
		at := slices.IndexFunc(f.Params, func(q Param) bool { return q.Name == to[i].Name })
		q := to[i]
		k, err := c.operand(a.Value, *q, in, depth)
		if err != nil {
			return nil, err
		}
		out.Kids[at], kinds[at] = k, c.kind(k)
		if k.Op == opNone && q.Must && !(f.Fills && at == 0) && !sample {
			return nil, errAt(a.Value.tok, "%s: this is none, so nothing comes out", q.Name)
		}
		known = known && k.Op != OpRef && k.Op != OpFact && k.Op != OpCalc
		if err := f.takes(*to[i], k); err != nil && !sample {
			return nil, err
		}
	}
	for i, q := range f.Params {
		if out.Kids[i] == nil {
			if q.Must {
				return nil, errAt(n.tok, "%s lacks its %s", f.Name, q.Name)
			}
			out.Kids[i] = &Node{Op: opNone, Text: "none", tok: n.tok, m: newMatcher(more{})}
		}
	}
	gives := f.Gives
	if gives == Any {
		gives = plainKind(kinds[0])
		if out.Kids[0].Op == opNone {
			gives = plainKind(kinds[1])
		}
		if gives != plainKind(kinds[1]) {
			return nil, errAt(out.Kids[1].tok, "%s is a %s: this is a %s", nameOf(out.Kids[0]), gives, plainKind(kinds[1]))
		}
	}
	if known {
		if c.texts > maxTexts {
			return nil, errAt(n.tok, "all texts together are too long once their names are filled in")
		}
		v := f.of(out, worthOf(out.Kids))
		if v.Kind == "" && sample {
			v = map[Kind]Value{Number: {Kind: Number, Num: 1}, Text: {Kind: Text, Text: "text"}}[gives]
		}
		if v.Kind == "" {
			return nil, errAt(n.tok, "nothing comes out of this: %s", out.brief())
		}
		if c.texts += len(v.Text); c.texts > maxTexts {
			return nil, errAt(n.tok, "all texts together are too long once their names are filled in")
		}
		x := &Node{Op: OpText, Text: v.Text, tok: n.tok}
		if v.Kind == Number {
			x = &Node{Op: OpWord, Text: v.String(), tok: n.tok}
		}
		return x, nil
	}
	out.m = newMatcher(more{value: Value{Kind: gives}})
	if size(out) > maxCalc {
		return nil, errAt(n.tok, "this calculation is too large once its names are filled in")
	}
	return out, nil
}

// plainKind: a word, as that of method, is a text to what works with it.
func plainKind(k Kind) Kind {
	if k == Word {
		return Text
	}
	return k
}

func worthOf(kids []*Node) []Value {
	out := make([]Value, len(kids))
	for i, k := range kids {
		out[i] = k.m.value
	}
	return out
}

// takes says what is wrong with a value that is written there.
func (f *Function) takes(q Param, k *Node) error {
	if k.Op != OpWord && k.Op != OpText {
		return nil
	}
	v := k.m.value
	switch {
	case q.Kind == Text && v.Text == "" && (q.Name == "of" || q.Name == "by" || q.Name == "old"):
		return errAt(k.tok, "%s: write the text to look for", q.Name)
	case slices.Contains(f.whole, q.Name) && (v.Num == 0 || v.Num != math.Trunc(v.Num)):
		return errAt(k.tok, "%s: a whole number goes here, 1 for the first or -1 for the last", q.Name)
	case slices.Contains(f.above, q.Name) && v.Num <= 0:
		return errAt(k.tok, "%s: a number above 0 goes here", q.Name)
	}
	return nil
}

// notWorked are facts of which nothing can be worked out: a script can do that itself,
// days have comparisons of their own, and what passes by is never there as a whole.
var notWorked = []string{"extension", "weekday", "night_of", "anywhere", "request_body", "response_body", "messages", "messages_sent", "messages_received"}

// operand is one value of a calculation, ready for use.
func (c *checker) operand(n *Node, q Param, in *scope, depth int) (*Node, error) {
	tok := n.tok
	if q.Kind == Word && n.Op == OpFact && len(n.Args) == 0 && slices.Contains(q.Words, shown(n.Text)) {
		n = &Node{Op: OpWord, Text: shown(n.Text), tok: n.tok}
	}
	if n.Op == OpSite && numberRe.MatchString(n.Text) { // 1.5 reads as one
		n = &Node{Op: OpWord, Text: n.Text, tok: n.tok}
	}
	n, err := c.expandValue(n, in, depth)
	if err != nil {
		return nil, err
	}
	bad := func() error {
		if q.Kind == Any {
			return errAt(tok, "%s: a text or a number goes here", q.Name)
		}
		return errAt(tok, "%s: a %s goes here", q.Name, q.Kind)
	}
	switch {
	case n.Op == OpCall:
		return nil, errAt(tok, "what an extension answers cannot be calculated with: let the extension do that")
	case n.Op == OpFact && n.m != nil && n.m.fact != nil && slices.Contains(notWorked, n.Text):
		if n.Text == "extension" {
			return nil, errAt(tok, "what an extension answers cannot be calculated with: let the extension do that")
		}
		return nil, errAt(tok, "%s cannot be calculated with: compare it as it is", n.Text)
	case n.Op == OpRef || n.Op == OpCalc || n.Op == OpFact && n.m != nil && n.m.fact != nil:
		if k := plainKind(c.kind(n)); k != q.Kind && !(q.Kind == Any && (k == Text || k == Number)) {
			return nil, bad()
		}
		return n, nil
	case n.Op == OpText && n.Fills:
		return nil, errAt(tok, "a text with a name in it does not go here: write joined(...)")
	case n.Op != OpText && n.Op != OpWord && n.Op != OpFact && n.Op != opNone:
		return nil, bad()
	case isNone(n, Text):
		return &Node{Op: opNone, Text: "none", tok: tok, m: newMatcher(more{})}, nil
	}
	v, err := c.value(n, q.Words)
	if err != nil {
		return nil, err
	}
	if v.Range || v.List != nil || v.Kind != q.Kind && !(q.Kind == Any && (v.Kind == Text || v.Kind == Number)) {
		return nil, bad()
	}
	if v.Kind == Number && math.Abs(v.Num) > maxNumber {
		return nil, errAt(tok, "numbers go up to %d", int64(maxNumber))
	}
	return &Node{Op: n.Op, Text: n.Text, tok: tok, m: newMatcher(more{value: v})}, nil
}

// ---- working out ----

// calculated is what a calculation gives now. ok false: a value of it is not known yet,
// or there are too many.
func (s *Set) calculated(n *Node, c *asking) (v Value, ok bool) {
	kids := make([]Value, len(n.Kids))
	ok = true
	for i, k := range n.Kids {
		kids[i] = k.m.value // also none
		if k.Op == OpRef || k.Op == OpFact || k.Op == OpCalc {
			now, known := s.fact(k, c)
			ok, kids[i] = ok && known, now
		}
	}
	if !ok {
		return Value{}, false
	}
	return functionOf(n.Text).each(n, kids)
}

// each works out every combination where a value is several, as the headers with one name.
func (f *Function) each(n *Node, kids []Value) (Value, bool) {
	all := [][]Value{make([]Value, len(kids))}
	several := false
	for i, v := range kids {
		of := []Value{v}
		if v.List != nil {
			of, several = v.List, true
		}
		if len(all)*len(of) > maxParts {
			return Value{}, false
		}
		var next [][]Value
		for _, have := range all {
			for _, x := range of {
				one := slices.Clone(have)
				one[i] = x
				next = append(next, one)
			}
		}
		all = next
	}
	var out Value
	size := 0
	for _, one := range all {
		x := f.of(n, one)
		if !several {
			return x, true
		}
		if size += len(x.Text); size > maxTogether {
			return Value{}, false
		}
		if x.Kind != "" {
			out.Kind, out.List = x.Kind, append(out.List, x)
		}
	}
	return out, true
}

// of works one out. Of none comes none.
func (f *Function) of(n *Node, v []Value) Value {
	for i, q := range f.Params {
		left := n.Kids[i].Op == opNone && !q.Must
		if v[i].Kind == "" && !left && !(f.Fills && i == 0) ||
			!left && slices.Contains(f.above, q.Name) && v[i].Num <= 0 ||
			!left && slices.Contains(f.whole, q.Name) && (v[i].Num == 0 || v[i].Num != math.Trunc(v[i].Num)) {
			return Value{}
		}
	}
	return f.work(v)
}

// Own is a calculation with what value tells in place of all facts and variables but the
// one with this name, which is what it is when the new value is worked out: of two requests
// at once that add 1 both count. ok false: something of it is not known.
func (n *Node) Own(name string, value func(n *Node) (Value, bool)) (out *Node, ok bool) {
	switch {
	case n.Op == OpCalc:
		x := *n
		x.Kids = make([]*Node, len(n.Kids))
		for i, k := range n.Kids {
			if x.Kids[i], ok = k.Own(name, value); !ok {
				return nil, false
			}
		}
		return &x, true
	case n.Op == OpFact && n.m.fact != nil, n.Op == OpRef && n.Text != name:
		v, ok := value(n)
		return &Node{Op: OpText, Text: v.Text, tok: n.tok, from: n.Op, m: newMatcher(more{value: v})}, ok
	}
	return n, true
}

// Safely is Eval for a value that is kept and can be put in a page later. safe writes a
// text of a request or an answer so that it can be no part of the page. What stands in the
// rules stays as it is, where it can be told apart: in joined and with_default.
func (s *Set) Safely(n *Node, c *Case, safe func(text string) string) (Value, bool) {
	return s.safely(n, &asking{Case: c}, func(text string) string { return whole(safe(text)) })
}

func (s *Set) safely(n *Node, c *asking, safe func(string) string) (Value, bool) {
	if n.Op != OpCalc {
		v, ok := s.part(n, c)
		if n.Asks() || n.from == OpFact {
			v = v.texts(safe)
		} else if n.Op == OpRef || n.from == OpRef {
			v = v.texts(whole)
		}
		return v, ok
	}
	if n.Text == "joined" || n.Text == "with_default" {
		kids := make([]Value, len(n.Kids))
		for i, k := range n.Kids {
			v, ok := s.safely(k, c, safe)
			if !ok {
				return Value{}, false
			}
			if kids[i] = v; n.Text == "joined" {
				kids[i] = v.texts(closed)
			}
		}
		v, ok := functionOf(n.Text).each(n, kids)
		return v.texts(whole), ok
	}
	// The others can cut a text anywhere, so they get it as it was, and then it is made safe.
	told, was := false, false
	v, ok := s.raw(n, c, &told, &was)
	switch {
	case told:
		v = v.texts(safe)
	case was:
		v = v.texts(func(text string) string { return whole(strings.ReplaceAll(text, "&", safeAnd)) })
	}
	return v, ok
}

// safeAnd is how a text that was made safe has the sign &, and never another way: it would
// begin a letter of HTML.
const safeAnd = "&amp;"

// closed writes a & at the end of a text so that what comes behind it cannot make a letter of
// HTML of it.
func closed(text string) string {
	i := strings.LastIndexFunc(text, func(r rune) bool {
		return r != '#' && (r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z')
	})
	if i < 0 || text[i] != '&' {
		return text
	}
	return text[:i] + safeAnd + text[i+1:]
}

// raw works out with what is kept as it was before. told: a text of a request is in it. was:
// a kept one.
func (s *Set) raw(n *Node, c *asking, told, was *bool) (Value, bool) {
	if n.Op != OpCalc {
		v, ok := s.part(n, c)
		switch {
		case plainKind(v.Kind) != Text:
		case n.Asks() || n.from == OpFact:
			*told = true
		case n.Op == OpRef || n.from == OpRef:
			*was = true
			v = v.texts(func(text string) string { return strings.ReplaceAll(text, safeAnd, "&") })
		}
		return v, ok
	}
	kids, all := make([]Value, len(n.Kids)), true
	for i, k := range n.Kids {
		v, ok := s.raw(k, c, told, was)
		kids[i], all = v, all && ok
	}
	if !all {
		return Value{}, false
	}
	return functionOf(n.Text).each(n, kids)
}

// part is the value of what is no calculation.
func (s *Set) part(n *Node, c *asking) (Value, bool) {
	if n.Op == OpRef || n.Asks() {
		return s.fact(n, c)
	}
	return n.m.value, true // also none
}

// texts is the value with f done to its texts.
func (v Value) texts(f func(string) string) Value {
	if plainKind(v.Kind) == Text {
		v.Text = f(v.Text)
	}
	if v.List != nil {
		v.List = slices.Clone(v.List)
		for i := range v.List {
			v.List[i] = v.List[i].texts(f)
		}
	}
	return v
}

// whole cuts a safe text that is too long, but not inside of a safeAnd.
func whole(s string) string {
	if s = cut(s); len(s) > maxWorked-utf8.UTFMax {
		if i := strings.LastIndexByte(s, '&'); i >= 0 && len(s)-i < len(safeAnd) {
			s = s[:i]
		}
	}
	return s
}

// letters are those of all its texts.
func (n *Node) letters() int {
	sum := len(n.Text)
	for _, k := range n.Kids {
		sum += k.letters()
	}
	for _, a := range n.Args {
		sum += a.Value.letters()
	}
	return sum
}

// nameOf is brief for any value.
func nameOf(n *Node) string {
	switch {
	case n.Op == OpCalc:
		return n.brief()
	case len(n.Text) > 100:
		return strconv.Quote(strings.ToValidUTF8(n.Text[:100], "") + "...")
	case n.letters() > 300:
		return n.Text + "(...)"
	}
	return n.String()
}

// brief names a calculation in a message, which is no place for long texts.
func (n *Node) brief() string {
	long := size(n) > 30 || n.letters() > 300
	switch {
	case !long:
		return n.String()
	case functionOf(n.Text).Sign:
		return "... " + n.Text + " ..."
	}
	return n.Text + "(...)"
}

// written is a calculation as it stands in a rule.
func (n *Node) written() string {
	f := functionOf(n.Text)
	if f.Sign {
		side := func(k *Node) string {
			if k.Op == OpCalc && functionOf(k.Text).Sign {
				return "(" + k.String() + ")"
			}
			return k.String()
		}
		return side(n.Kids[0]) + " " + f.Name + " " + side(n.Kids[1])
	}
	var out []string
	for i, q := range f.Params {
		if k := n.Kids[i]; k.Op != opNone || q.Must {
			out = append(out, Arg{Name: q.Name, Value: k, first: !q.Named}.String())
		}
	}
	return f.Name + "(" + strings.Join(out, ", ") + ")"
}
