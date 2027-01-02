package hiss

import (
	"crypto/sha256"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-hiss/match"
)

// Kind of a value.
type Kind string

const (
	Bool   Kind = "yes or no"
	Number Kind = "number"
	Text   Kind = "text"
	Time   Kind = "time of day"
	Long   Kind = "length of time" // 10m
	Speed  Kind = "speed"          // 50KB
	Word   Kind = "word"           // one of Param.Words
	Site   Kind = "site"
	Target Kind = "site or address"
	Var    Kind = "variable"
	Any    Kind = "value"
)

// Param is what a fact or an action takes in its parentheses.
type Param struct {
	Name  string
	Doc   string // what it is, in a few words
	Kind  Kind
	Words []string
	// Must: it cannot be left out. Named: only as NAME: VALUE.
	Must, Named bool
	// Several: one or more, with | between them; the fact is so if it is for one.
	Several bool
	// Order: one or more, with else between them, each for when those in front of it fail.
	Order bool
	// Max, of a number: a whole one from 1 to that. New: see Action.
	Max float64
	New bool
	// New22: it came with version 2.2.
	New22 bool
}

// Fact is something that a rule can ask for.
type Fact struct {
	Name   string
	Doc    string
	Kind   Kind
	Words  []string // of a Word; nil: any
	Params []Param
	// Capitals: its words are in capital letters.
	Capitals bool
	Max      float64 // of a number; 0: any
	// New: it came with version 2.1, so a text in version 2 does not have it.
	New bool
}

// Action is something that a rule can do.
type Action struct {
	Name   string
	Doc    string
	Params []Param
	// Number: of the actions that have one only one is done, that with the highest
	// number (see priority.go). All: each one that fits is done.
	Number int
	All    bool
	// Fails: it can fail, so then can stand behind it.
	Fails bool
	// New: it came with version 2.1, so a text in version 2 does not have it.
	New bool
	// New22: it came with version 2.2.
	New22 bool
	// Asked: only the name that was asked for counts, not those it is an alias
	// of.
	Asked bool
	// On are the only triggers that it goes with; nil: all that have it among
	// their Actions.
	On []string
}

// Trigger is what starts a rule. The first of a place goes without saying:
// example.com -> drop is on connect(example.com) -> drop.
type Trigger struct {
	Name string
	Doc  string
	// Of is what it takes in its parentheses: Target, Site, Text for the
	// value of the fact Fact, or Time for when that begins to be so.
	Of   Kind
	Fact string
	// Actions that make sense then; nil: all. Lasting: they need for:, as
	// there is no connection yet that they could be about.
	Actions []string
	Lasting []string
	// Old are the Actions in version 2, if they are others.
	Old []string
	// Without are facts that nothing is known of then.
	Without []string
}

// actions are those that make sense then in a version; nil: all.
func (t *Trigger) actions(old, pre22 bool) []string {
	if old && t.Old != nil {
		return t.Old
	}
	if pre22 {
		return slices.DeleteFunc(slices.Clone(t.Actions), func(a string) bool { return a == cutWord })
	}
	return t.Actions
}

// Place is where rules stand, with what there is to ask for and to do.
type Place struct {
	Name string
	Word string // behind @place
	// Parts of the request that "..." can have in it, as $path.
	Parts   []string
	Paths   bool   // a site can have a path
	Default string // the action of a line that has none
	// Triggers: the first is meant when a line names none.
	Triggers []Trigger
	Facts    []Fact
	Actions  []Action
	// Names are the actions whose rules name the sites that * stands for; nil:
	// all.
	Names []string
	// Check begins the check of a text by what carries its rules out, as how
	// long a text to look for can be; what it refuses is left out. nil: none.
	Check func() func(s *Set, r *Rule) error
	// Changes finds the lines that change the same in ways that do not go together, as
	// two texts for one that is replaced; outside: those of different texts. nil: there
	// are none.
	Changes func(s *Set, outside bool) []Clash
	// Orders finds the lines of a text in version 2 where it counts for these changes
	// which one stands first. nil: there are none.
	Orders func(s *Set) []Order
	// When tells at which step a set(...) of a rule is done: 0 first. ok false: that
	// depends on what passes by. nil: all of them are done at once.
	When func(s *Set, r *Rule) (step int, ok bool)
}

// KindOf is what a fact is; "": there is no such fact.
func (p *Place) KindOf(fact string) Kind {
	if f := find(p.Facts, fact, func(f Fact) string { return f.Name }); f != nil {
		return f.Kind
	}
	return ""
}

// Limits of what a text can grow to.
const (
	maxDepth = 16
	maxNodes = 1 << 18 // that names stand for
	maxText  = 1 << 20 // of one text once its names are filled in
	maxTexts = 8 << 20 // and of all
	// The steps of all regular expressions, about 40 bytes each, and the
	// conditions that all rules have together, with those of the ifs around them.
	maxSteps  = 1 << 18
	maxAsked  = 1 << 21
	maxName   = 512     // letters of a site: a name has at most 253
	maxSite   = 4096    // letters of a site with its path
	maxPaths  = 1 << 16 // letters of all paths with a * before the end: each is compared with each request
	maxGlobs  = 1 << 18 // names with a * or ?
	maxStars  = 1 << 21 // their letters times stars, of those with more than one
	maxNested = 100
)

// matcher is what a node was compiled to. A list can have a hundred thousand sites, each
// with one of these, and a phone has little memory: what a site does not need is in more.
type matcher struct {
	site  pattern
	path  string // of a site; "": any
	two   bool   // there are both * and ** in it
	named *Set   // it is *: the sites that the policy of these rules names
	key   string
	size  int
	*more // never nil; of a site it is noMore
}

// more is what a node that is no site was compiled to.
type more struct {
	net   netip.Prefix
	value Value
	fact  *Fact
	call  *Call // of an OpCall
	asks  bool  // an or of one fact or question with several values: each can be compared
}

func newMatcher(m more) *matcher { return &matcher{more: &m} }

// noMore is that of every site. It is never written to.
var noMore = &more{}

// pattern is what counts of a match.Pattern.
type pattern struct {
	Kind  match.Kind
	Value string
	full  *match.Pattern // of a Regex
}

func (p pattern) match(name string) bool {
	if p.full != nil {
		return p.full.Match(name)
	}
	return match.Pattern{Kind: p.Kind, Value: p.Value}.Match(name)
}

// Rule is a rule ready for use.
type Rule struct {
	Trigger string
	Minute  int // of the day, for on time(...)
	Target  *Node
	// Out: it is an exclusion, written with ! or with exclude. It has no Do.
	Out bool
	Do  []*Do
	// Pos and End are where it stands in the text, and Part is which of the
	// texts that is (Join).
	Pos, End int
	Part     int
	// Seq is the sequence { } of its text that it stands in; 0: in none.
	Seq int
	// Apps: it stands in an app block, so it only fits for an app that it names.
	Apps     bool
	does     string // the action of it that excludes others, "": none
	number   int    // and its number
	priority int    // what prioritize says
	only     string // of an exclusion: the one action that it stops, "": all
	all      bool
	asked    bool     // Action.Asked
	can      *proof   // what the variables of its text can be
	start    *Trigger // what it starts with, if the line says so
	made     bool     // by an action on other sites, see onOthers
	past     bool     // its set(...) counts although the site is left out: it is for an exclude
	pre22    bool     // its text is in version 2 or 2.1
	plain    bool     // it asks no function of an extension
}

// Set are the rules of a text.
type Set struct {
	Rules []*Rule
	Vars  map[string]Value
	// Lost: a line with ! could not be read, or it is in an if or in a text with place
	// blocks and it is not certain where those end. So it is not known what is left out.
	Lost bool
	// Uses are the names of extensions, and OnSave what is wrong with them: a text in
	// which something is is not to be saved, but one that is saved can be used.
	Uses   []Use
	OnSave []error
	// Lists are the rule lists that the text brings in (JoinLists).
	Lists []ListUse
	notes []Note // see Notes
	place *Place
	index index
	// leaving are the rules with !, found by outside.
	leaving []*Rule
	outside index
	// contest: a line can come before one that leaves something out.
	contest bool
	// past: there is a rule that counts although the site is left out, see Past.
	past bool
	// whole is the set that these rules were joined to.
	whole *Set
	// shared are the vars that the rules of the other place have too.
	shared map[string]bool
	// can is what those of this set can be; nil: that was not looked for.
	can *proof
	old []bool // of each text: it is in version 2, so its lines have an order
	// Also are the policy's other rules, those of its other places: * has the
	// sites that they name too. Set it before the first Decide.
	Also  []*Set
	once  sync.Once
	sites index
	named []*Rule
	// namedBy are the rules that named is from, and outs those with !.
	namedBy, outs []*Rule
	out           index
}

type scope struct {
	up   *scope
	vals map[string]*Node
}

func (s *scope) get(name string) (*Node, *scope, bool) {
	for ; s != nil; s = s.up {
		if n, ok := s.vals[name]; ok {
			return n, s, true
		}
	}
	return nil, nil, false
}

type checker struct {
	later     []*stmt // vars that begin with what other names stand for, see firstValues
	place     *Place
	consts    *scope
	fns       map[string]*stmt
	set       *Set
	errs      []error
	nodes     int
	paths     int
	globs     int
	stars     int
	src       string
	seen      map[string]*Rule
	away      []*Do // of the lines for the other place
	texts     int
	steps     int
	asked     int
	made      map[made]*Node
	lists     map[listed]Value
	free      map[*Node]bool
	outIf     bool                        // a line with ! is in an if
	more      func(s *Set, r *Rule) error // Place.Check
	old       bool                        // the text is in version 2
	others    []other                     // what the line that is read does to other sites
	sites     bool                        // ^ can stand in what is read
	starting  *Node                       // what it starts with, without the ifs around it
	pre22     bool                        // the text is in version 2 or 2.1
	calling   int                         // see tried
	tooOften  error                       // the error of it
	often     bool                        // that was told of
	trying    bool                        // a function with samples: how many destinations it gets, and which, is known at its calls
	dated     bool                        // it may ask for a day, see nights
	uses      map[string]*used
	have      Extensions
	failed    map[Error]bool   // is in errs, from 2.2 on
	saved     map[Error]bool   // is in Set.OnSave
	lone      map[*Node]*Node  // what alone made
	anys      map[*Node]*Node  // see anyOf
	forSites  map[*Node]bool   // see standsForSites
	calls     map[*Node]bool   // an extension is asked in it
	rights    map[*Node]*Node  // the values that answers are compared with
	whole     bool             // it has the rules of both places
	placed    bool             // it has place blocks
	outs      int              // lines with ! for another place
	seq, seqs int              // the sequence that is read, 0: none, and how many there were
	looped    map[string]error // names that lead back to themselves
	told      map[error]bool   // the errors in looped
	late      bool             // the arguments of an action: a text can wait for the request
}

// Compile reads a text. A line that cannot be right is left out, with what
// stands in its { }, and told of. One that never counts, as an earlier line
// says something else about the same, is told of too, and stays.
func Compile(src string, place *Place) (*Set, []error) { return compile(src, place, place, nil) }

// CompileWith is Compile for a device that has these extensions. What is wrong with
// the names of a use line is told in Set.OnSave; nil: nothing is known of any, so
// what a rule asks them has no answer.
func CompileWith(src string, place *Place, have Extensions) (*Set, []error) {
	return compile(src, place, place, have)
}

// compile is Compile. for_ is what @place has to say; nil: it does not matter.
func compile(src string, place, for_ *Place, have Extensions) (*Set, []error) {
	stmts, outs, old, main, errs := parse(src, for_)
	whole := main != nil
	if !whole {
		main = place
	}
	c := &checker{dated: !old && (strings.Contains(src, "weekday") || strings.Contains(src, "night_of")), place: place, consts: &scope{vals: map[string]*Node{}}, fns: map[string]*stmt{}, uses: map[string]*used{}, have: have, saved: map[Error]bool{}, lone: map[*Node]*Node{}, anys: map[*Node]*Node{}, rights: map[*Node]*Node{}, calls: map[*Node]bool{}, errs: errs, old: old, pre22: before22(src), whole: whole, src: src, seen: map[string]*Rule{}, made: map[made]*Node{}, lists: map[listed]Value{}, free: map[*Node]bool{},
		set: &Set{place: place, old: []bool{old}, Vars: map[string]Value{}}}
	if place.Check != nil {
		c.more = place.Check()
	}
	broken := len(errs) > 0
	// Names first: a rule can stand above what it uses.
	c.above(stmts)
	stmts, names := c.blocks(stmts, main)
	c.names(names, true)
	c.loops(names)
	c.firstValues()
	c.defined(names)
	if whole {
		c.set.shared = map[string]bool{}
		for name := range c.set.Vars {
			c.set.shared[name] = true
		}
	}
	if !c.pre22 {
		told := map[*Node]bool{}
		for _, list := range [][]*stmt{stmts, names} {
			c.siteOrs(list, func(x orOf) {
				if !told[x.n] {
					told[x.n] = true
					c.fail(errAt(x.n.tok, "or joins conditions: between sites goes |, as in (a.example|b.example)"))
				}
			})
		}
	}
	c.rules(stmts, nil, nil)
	c.prove()
	c.collide()
	c.set.index = newIndex(c.set.Rules)
	signs := 0 // the lines with !
	for _, r := range c.set.Rules {
		c.set.past = c.set.past || r.past
		if r.Out {
			c.set.leaving = append(c.set.leaving, r)
			if src[r.Pos] == '!' {
				signs++
			}
		}
	}
	c.set.contest = c.set.contested()
	c.set.outside = newIndex(c.set.leaving)
	c.set.Lost = outs > signs+c.outs || broken && (c.outIf || c.placed && outs > 0) || !c.pre22 && len(c.errs) > 0 && excludesIn(src)
	for _, e := range c.errs {
		if e, ok := e.(*Error); ok {
			e.Text = shown(e.Text)
		}
	}
	return c.set, c.errs
}

// Join makes one set of those of several texts for the same place, as of a policy
// and the rule lists that it uses. The rules decide together, those of the first
// text before those of the second, and * has the sites of all. Each text has its
// own const and fn. A var is kept by its name, so two texts cannot have the same
// one: that is told of, and the set is not to be used. The given sets belong to the
// new one.
func Join(sets ...*Set) (*Set, error) {
	for _, s := range sets {
		if len(s.Lists) > 0 { // without its condition a list would count for all
			return joined(sets, errAt(token{pos: s.Lists[0].Pos, end: s.Lists[0].End}, "the rule list %s is not here", quote(s.Lists[0].Name, false)))
		}
	}
	return joined(sets, nil)
}

// joined is Join. err is what is wrong already.
func joined(sets []*Set, err error) (*Set, error) {
	if len(sets) == 1 {
		return sets[0], err
	}
	out := &Set{Vars: map[string]Value{}, shared: map[string]bool{}}
	for i, s := range sets {
		out.place, out.Lost = s.place, out.Lost || s.Lost
		out.old, out.past = append(out.old, s.ordered(0)), out.past || s.past
		for _, r := range s.Rules {
			r.Part = i
		}
		out.Uses, out.OnSave = append(out.Uses, s.Uses...), append(out.OnSave, s.OnSave...)
		out.Rules, out.leaving = append(out.Rules, s.Rules...), append(out.leaving, s.leaving...)
		for name, v := range s.Vars {
			if _, had := out.Vars[name]; had && err == nil && !strings.HasPrefix(name, started) {
				err = fmt.Errorf("two of the texts have a var %s: give one of them another name", shown(name))
			}
			out.Vars[name], out.shared[name] = v, s.shared[name]
			if s.can != nil {
				if out.can == nil {
					out.can = &proof{vars: map[string]*possible{}}
				}
				out.can.vars[name] = s.can.vars[name]
			}
		}
		s.whole = out
	}
	out.index, out.outside = newIndex(out.Rules), newIndex(out.leaving)
	out.contest = out.contested()
	return out, err
}

// Having is this set with other rules in place of its own, as some of them or copies with
// another target.
func (s *Set) Having(rules []*Rule) *Set {
	out := &Set{Rules: rules, Vars: s.Vars, Lost: s.Lost, place: s.place, old: s.old, can: s.can, shared: s.shared, index: newIndex(rules)}
	for _, r := range rules {
		out.past = out.past || r.past
		if r.Out {
			out.leaving = append(out.leaving, r)
		}
	}
	out.outside = newIndex(out.leaving)
	out.contest = out.contested()
	return out
}

func (c *checker) fail(err error) {
	if c.told[err] || c.often && err == c.tooOften {
		return
	}
	if e, ok := err.(*Error); ok && !c.pre22 {
		if c.failed[*e] { // of a line that an action on other sites made, or of a fn and its use
			return
		}
		if c.failed == nil {
			c.failed = map[Error]bool{}
		}
		c.failed[*e] = true
	}
	c.often = c.often || err == c.tooOften
	c.errs = append(c.errs, err)
}

func (c *checker) known(name string) bool {
	_, v := c.set.Vars[name]
	_, _, k := c.consts.get(name)
	return v || k || c.fns[name] != nil || c.uses[name] != nil
}

// taken: the language has this name already.
func (c *checker) taken(name string) bool {
	if c.fact(name) != nil || c.action(name) != nil {
		return true
	}
	if !c.whole {
		return false
	}
	o := c.other()
	return o.fact(name) != nil || o.action(name) != nil
}

// newAction: it became an action with version 2.2. A const or var with that name is from a text
// that is older, and with its $ it is never taken for one.
func newAction(name string) bool { return name == exclude || name == cutWord }

func (c *checker) names(list []*stmt, outside bool) {
	for _, st := range list {
		if st.what == "if" || st.what == sequence {
			c.names(st.body, false)
			c.names(st.other, false)
		}
		if st.what == "if" || st.what == "rule" || st.what == sequence || st.what == useList {
			continue
		}
		at := token{pos: st.pos, end: st.end}
		switch {
		case !outside:
			c.fail(errAt(at, "%s stands outside of { }: it counts for the whole text", st.what))
		case st.what == useWord:
			c.bring(st)
		case c.known(st.name):
			c.fail(errAt(at, "there is already something called %s", st.name))
		case c.taken(shown(st.name)) && !(st.what != "fn" && newAction(shown(st.name))) || st.what == "fn" && !c.pre22 && functionOf(shown(st.name)) != nil || st.name == "site" || slices.Contains(parts, st.name):
			c.fail(errAt(at, "%s means something already: choose another name", st.name))
		case slices.ContainsFunc(st.params, func(p param) bool { return slices.Contains(parts, p.name) }):
			c.fail(errAt(at, "%s are parts of the request: choose another name", strings.Join(parts, ", ")))
		case st.what == "const":
			c.consts.vals[st.name] = st.target
		case st.what == "fn":
			c.fns[st.name] = st
		default:
			if op := st.target.Op; !c.pre22 && (op == OpCalc || op == OpRef || op == OpFact && st.target.called) {
				c.set.Vars[st.name] = Value{}
				c.later = append(c.later, st)
				continue
			}
			v, err := c.value(st.target, nil)
			if err != nil {
				c.fail(err)
				continue
			}
			if v.List != nil || v.Range || v.re != nil {
				c.fail(errAt(st.target.tok, oneValue))
				continue
			}
			c.set.Vars[st.name] = v
		}
	}
}

// firstValues works out what the other vars begin with, once all names are known.
func (c *checker) firstValues() {
	for _, st := range c.later {
		v, err := Value{}, error(nil)
		n, err := c.expandValue(st.target, c.consts, 0)
		if err == nil {
			v, err = c.value(n, nil)
		}
		if err == nil && (v.List != nil || v.Range || v.re != nil) {
			err = errAt(st.target.tok, oneValue)
		}
		if c.set.Vars[st.name] = v; err != nil {
			delete(c.set.Vars, st.name)
			c.fail(err)
		}
	}
}

const oneValue = "a var has one value: a list, a range or a regular expression is for a const"

// samples are values of the types a parameter can have: a function is checked
// with them where it is written, used or not.
var samples = map[string]*Node{
	"site":      {Op: OpSite, Text: "a.example"},
	"address":   {Op: OpAddr, Text: "192.0.2.1"},
	"condition": {Op: OpSite, Text: "a.example"},
	"text":      {Op: OpText, Text: "text"},
	"number":    {Op: OpWord, Text: "1"},
	"duration":  {Op: OpWord, Text: "1m"},
	"speed":     {Op: OpWord, Text: "1KB"},
	"time":      {Op: OpWord, Text: "12:00"},
	"boolean":   {Op: OpFact, Text: "true"},
	"lifetime":  {Op: opLife, Text: Renewed, Kids: []*Node{{Op: OpWord, Text: "1m"}}},
}

const typeNames = "site, address, condition, text, number, duration, speed, time, boolean"

// typesOf are the types that a version of the text has.
func typesOf(pre22 bool) string {
	if pre22 {
		return typeNames
	}
	return typeNames + ", " + string(Life)
}

var valueKinds = map[string]Kind{"text": Text, "number": Number, "duration": Long, "speed": Speed, "time": Time, "boolean": Bool, "lifetime": Life}

// typed checks an argument of a function.
func (c *checker) typed(n *Node, p param) error {
	if isNone(n, Text) {
		if p.typ.Left || p.typ.Many && p.typ.None {
			return nil
		}
		if p.typ.Order {
			return errAt(n.tok, "%s: a %s goes here", p.name, p.typ.Name)
		}
		return errAt(n.tok, "%s: none goes here only if the type says so with a ?, as in %s?", p.name, p.typ)
	}
	if p.typ.Order {
		of := []*Node{n}
		if n.Op == OpElse {
			of = n.Kids
		}
		for _, k := range of {
			if k.Op != OpSite && k.Op != OpAddr {
				return errAt(k.tok, "%s: a %s goes here", p.name, p.typ.Name)
			}
		}
		return nil
	} else if n.Op == OpElse {
		return notInOrder(n)
	}
	many, ok := []*Node(nil), false
	if p.typ.Name != "condition" { // that can be a long one
		many, ok = items(n)
	}
	if ok {
		if !p.typ.Many {
			return errAt(n.tok, "%s: one %s goes here; for several the type is %s[]", p.name, p.typ.Name, p.typ.Name)
		}
		if n.Op == opSome && n.late && !p.typ.None {
			return errAt(n.tok, "%s: none goes here only if the type says so with a ?, as in %s?", p.name, p.typ.Name)
		}
		one := p
		one.typ = Type{Name: p.typ.Name}
		for _, k := range many {
			if err := c.typed(k, one); err != nil {
				return err
			}
		}
		return nil
	}
	switch p.typ.Name {
	case "site":
		ok = n.Op == OpSite
	case "address":
		ok = n.Op == OpAddr
	case "condition":
		if n.Op == OpCalc {
			return isBare(n)
		}
		ok = n.m != nil && n.Op != OpText && n.Op != OpWord
	default:
		if n.Fills {
			ok = p.typ.Name == "text"
			break
		}
		v, err := c.value(n, nil)
		ok = err == nil && v.Kind == valueKinds[p.typ.Name] && v.List == nil && !v.Range && v.re == nil
		if p.typ.Name == "lifetime" && v.Kind == Long && !v.Range && v.List == nil {
			if ok = v.Num < 0; !ok {
				return errAt(n.tok, "%s: say when the time starts: renewed %s, idle %s or fixed %s", p.name, n, n, n)
			}
		}
	}
	if !ok {
		return errAt(n.tok, "%s: a %s goes here", p.name, p.typ.Name)
	}
	return nil
}

// defined checks what const and fn stand for, used or not.
func (c *checker) defined(list []*stmt) {
	var of map[*Place]*checker
	if c.whole {
		o := c.other()
		of = map[*Place]*checker{c.place: c, o.place: o}
	}
	for _, st := range list {
		if st.what != "const" && st.what != "fn" {
			continue
		}
		at := c
		if c.whole {
			at = of[st.place]
		}
		err := at.stands(st)
		for p, o := range of { // one can be for the other place only
			if p != at.place && err != nil && o.stands(st) == nil {
				err = nil
			}
		}
		if err != nil {
			c.fail(err)
		}
		if err != nil && err == at.tooOften {
			at.often = true
			return // what stands below is not checked, and the text is refused
		}
	}
}

// stands checks what one const or fn stands for.
func (c *checker) stands(st *stmt) (err error) {
	switch {
	case st.what == "const" && c.consts.vals[st.name] == st.target:
		_, err = c.expandValue(st.target, c.consts, 0)
	case st.what == "fn" && c.fns[st.name] == st:
		c.trying = true
		defer func() { c.trying = false }()
		for _, p := range st.params {
			if !c.old && c.known(p.name) { // else a default could mean either
				return errAt(p.tok, "there is already something called %s", p.name)
			}
		}
		if x := c.noneOfSeveral(st); x != nil {
			return errAt(x.tok, "the function counts for each value of %s by itself, so != would fit as soon as one of them is another: write == here, and not in front of the function", x.String())
		}
		return st.each(func(as func(p param) string, result string) error { return c.standsAs(st, as, result) })
	}
	return err
}

// standsAs checks a function with values of these types.
func (c *checker) standsAs(st *stmt, as func(p param) string, result string) (err error) {
	var args []Arg
	for _, p := range st.params {
		p.typ.Name, p.of = as(p), nil
		n := *samples[p.typ.Name]
		n.tok = p.tok
		if p.typ.Order {
			one, two := n, n
			two.Text = "b.example"
			n = Node{Op: OpElse, Kids: []*Node{&one, &two}, tok: p.tok}
		}
		args = append(args, Arg{Name: p.name, Value: &n})
		if p.def != nil {
			d, e := c.expandValue(p.def, c.consts, 0)
			if e == nil {
				e = c.typed(d, p)
			}
			if e != nil {
				err = e
			}
		}
	}
	if err != nil {
		return err
	}
	if st.do != nil {
		return c.actions(&Rule{}, []*Do{{Name: st.name, Args: args, tok: token{pos: st.pos, end: st.end}}})
	}
	call := &Node{Op: OpFact, Text: st.name, Args: args, called: true}
	var n *Node
	if slices.Contains(valueTypes, result) || result == "" && c.isCalc(call) {
		for _, p := range st.params {
			if p.typ.Many {
				return errAt(p.tok, "%s: a calculation takes one value, so the type is %s, without []", p.name, p.typ.Name)
			}
		}
		n, err = c.calculate(call, c.consts, 0)
	} else {
		n, err = c.expand(call, c.consts, 0)
	}
	if err == nil && result != "" {
		err = c.gives(st, n, result)
	}
	return err
}

// tooEarly finds a fact in a rule that its trigger knows nothing of.
func (c *checker) tooEarly(r *Rule) *Node {
	t := c.startOf(r)
	if t == nil || len(t.Without) == 0 || r.Out {
		return nil
	}
	var in func(n *Node) *Node
	in = func(n *Node) *Node {
		if unknownOn(t, n) {
			return n
		}
		for _, k := range n.Kids {
			if x := in(k); x != nil {
				return x
			}
		}
		return nil
	}
	return in(r.Target)
}

// startOf is what starts a rule.
func (c *checker) startOf(r *Rule) *Trigger {
	if r.start != nil {
		return r.start
	}
	return find(c.place.Triggers, r.Trigger, func(t Trigger) string { return t.Name })
}

// noSite finds a site or address in a rule whose trigger has none.
func (c *checker) noSite(r *Rule) *Node {
	t := c.startOf(r)
	if t == nil || t.Of != Text && t.Of != Time || r.Out {
		return nil
	}
	return r.Target.first(isSite)
}

func isSite(n *Node) bool { return n.Op == OpSite || n.Op == OpAddr || n.Op == OpNet }

// unknownOn: n asks for what a trigger knows nothing of.
func unknownOn(t *Trigger, n *Node) bool {
	return n.Op == OpFact && slices.Contains(t.Without, n.Text) || n.Op == OpCall && slices.Contains(t.Without, "extension")
}

// first is the first part of a node that is so.
func (n *Node) first(is func(*Node) bool) *Node {
	if is(n) {
		return n
	}
	for _, k := range n.Kids {
		if x := k.first(is); x != nil {
			return x
		}
	}
	return nil
}

// byAddress: it asks for an address, with a path or without.
func byAddress(n *Node) bool {
	if n.Op == OpSite {
		host, path, _ := strings.Cut(strings.TrimPrefix(n.Text, "="), "/")
		_, ok := isAddress(host)
		return ok && path != ""
	}
	return n.Op == OpAddr || n.Op == OpNet
}

func (c *checker) fact(name string) *Fact {
	if i := slices.IndexFunc(c.place.Facts, func(f Fact) bool { return f.Name == name && !(f.New && c.old) }); i >= 0 {
		return &c.place.Facts[i]
	}
	return nil
}

func (c *checker) action(name string) *Action {
	if i := slices.IndexFunc(c.place.Actions, func(a Action) bool { return a.Name == name && !(a.New && c.old || a.New22 && c.pre22) }); i >= 0 {
		return &c.place.Actions[i]
	}
	return nil
}

func (c *checker) rules(list []*stmt, cond *Node, so_ *so) {
	lists := map[string]bool{}
	for _, st := range list {
		switch st.what {
		case useList:
			c.useList(st, cond, lists)
		case "if":
			n, err := c.expand(st.target, c.consts, 0)
			if err != nil {
				c.fail(err)
				continue // neither branch: which one it would be is not known
			}
			if size(n) > maxAsked {
				c.fail(tooMuch(n.tok))
				continue
			}
			n = c.alone(n)
			for i, list := range [][]*stmt{st.body, st.other} {
				k := n
				if i == 1 {
					k = &Node{Op: OpNot, Kids: []*Node{n}, tok: n.tok, m: newMatcher(more{})}
				}
				if x := bare(k, c.set.Vars); x != nil {
					c.fail(isBare(x))
					break
				}
				in := &so{up: so_}
				if in.add(k) && len(list) > 0 {
					if !c.wrong(both(cond, k), errAt(n.tok, "what stands in these { } can never count")) {
						continue
					}
				}
				c.rules(list, both(cond, k), in)
			}
		case sequence:
			c.seqs++
			c.seq = c.seqs
			c.rules(st.body, cond, so_)
			c.seq = 0
		case "rule":
			var made []*Rule
			for _, q := range st.parts {
				r, err := c.rule(st, q, cond, so_)
				if err != nil {
					c.fail(err)
					made = nil
					break
				}
				made = append(made, r)
				more, err := c.rulesFor(st)
				if err != nil {
					c.fail(err)
					made = nil
					break
				}
				made = append(made, more...)
			}
			c.outIf = c.outIf || st.out && cond != nil
			for _, r := range made {
				if x := c.tooEarly(r); x != nil {
					c.fail(errAt(x.tok, "on %s nothing is known of %s yet: ask for it in a rule for connections", c.startOf(r).Name, x.Text))
					made = nil
					break
				}
			}
			for _, r := range made {
				c.same(r)
			}
			if made != nil {
				c.commas(st)
			}
			c.set.Rules = append(c.set.Rules, made...)
		}
	}
}

// rule makes the rule for one of the triggers of a line.
func (c *checker) rule(st *stmt, q part, cond *Node, around *so) (*Rule, error) {
	r := &Rule{pre22: c.pre22, Apps: st.apps, Seq: c.seq, Out: st.out, Pos: st.pos, End: st.end, Trigger: c.place.Triggers[0].Name}
	n := &Node{Op: OpAnd, m: newMatcher(more{})} // always
	if w := q.cond; st.apps && w != nil && (w.Op == OpWord || w.Op == OpFact && len(w.Args) == 0 && c.fact(w.Text) == nil && !c.known(w.Text)) {
		return nil, errAt(w.tok, `an app stands in app( ), as in app("%s")`, w.Text)
	}
	var err error
	if q.cond != nil {
		if n, err = c.expand(q.cond, c.consts, 0); err != nil {
			return nil, err
		}
		if size(n) > maxAsked {
			return nil, tooMuch(q.tok)
		}
		n = c.alone(n)
	}
	switch {
	case len(st.do) == 0 && !st.out && (q.on != nil || asks(n)):
		return nil, errAt(q.tok, "say what to do, as in ... -> %s", c.place.Default)
	case q.on != nil:
		if n, err = c.trigger(r, q.on, st.do, n); err != nil {
			return nil, err
		}
	}
	r.Target, c.starting = both(cond, n), n
	if st.apps && !onlyApps(r.Target) {
		return nil, errAt(q.tok, "this rule is not only for an app: it goes into @place policy { ... }")
	}
	r.plain = !c.asksCall(r.Target)
	if k := size(r.Target); c.asked+k <= maxAsked {
		c.asked += k
	} else {
		return nil, tooMuch(q.tok)
	}
	if x := bare(n, c.set.Vars); x != nil {
		return nil, isBare(x)
	}
	if c.dated {
		if err = c.nights(r.Target); err != nil {
			return nil, err
		}
	}
	if x := c.noSite(r); x != nil {
		return nil, errAt(x.tok, "on %s there is no connection, so nothing goes to %s", c.startOf(r).Name, x)
	}
	// Where sites are opened nobody tells the address, and a drop counts for what
	// is not known: it would block every site.
	if c.place.Paths {
		if x := r.Target.first(byAddress); x != nil {
			return nil, errAt(x.tok, "sites are opened by their names: write a name here, not an address or a network number")
		}
	}
	if err := c.actions(r, st.do); err != nil {
		return nil, err
	}
	for _, d := range r.Do { // now that one that is none is gone
		if t := c.startOf(r); slices.Contains(t.Lasting, d.Name) && d.Arg("for") == nil {
			return nil, errAt(d.tok, "on %s there is no connection yet: say how long, as in %s(for: %s)", t.Name, d.Name, c.example("10m"))
		}
	}
	if (&so{up: around}).add(n) {
		err := errAt(q.tok, "this can never be: no site fits all of it")
		if !c.asksCall(r.Target) {
			return nil, err
		}
		c.onSave(err)
	}
	if c.more != nil {
		if err := c.more(c.set, r); err != nil {
			return nil, errAt(q.tok, "%v", err)
		}
	}
	return r, nil
}

// same finds the line that says something else about the same target: one of
// the two never counts. A redirect and a route are no such two: for an alias of
// another name only the route counts.
func (c *checker) same(r *Rule) {
	for _, d := range r.Do {
		if a := c.action(d.Name); a == nil || a.On == nil {
			continue
		}
		k := r.Trigger + " " + key(r.Target) + " turns " + key(d.Args[0].Value)
		if !c.old {
			k += " " + strconv.Itoa(r.priority)
		}
		if o := c.seen[k]; o == nil {
			c.seen[k] = r
		} else if !slices.ContainsFunc(o.Do, func(x *Do) bool { return c.text([]*Do{x}) == c.text([]*Do{d}) }) {
			c.wrong(r.Target, &Error{r.Pos, r.End, fmt.Sprintf("an earlier line says something else about the same: %s", c.src[o.Pos:o.End])})
		}
	}
	if r.Out || r.number == 0 {
		return
	}
	k := r.Trigger + " " + key(r.Target)
	if !c.old {
		k += " " + strconv.Itoa(r.priority)
	}
	own, other := k, k+" asked"
	if r.asked {
		own, other = other, own
	}
	o := c.seen[own]
	if o == nil {
		c.seen[own] = r
	} else if c.text(o.Do) == c.text(r.Do) || !c.old && o.number == r.number { // see collide
		o = nil
	}
	if x := c.seen[other]; o == nil && x != nil {
		if plain := max(x.number, r.number); r.asked && plain == x.number || x.asked && plain == r.number {
			o = x
		}
	}
	if o != nil {
		c.wrong(r.Target, &Error{r.Pos, r.End, fmt.Sprintf("an earlier line says something else about the same: %s", c.src[o.Pos:o.End])})
	}
}

func (c *checker) text(do []*Do) string {
	var b strings.Builder
	for _, d := range do {
		b.WriteString(d.Name)
		for _, a := range d.Args {
			b.WriteString(";" + a.Name + "=" + key(a.Value))
		}
	}
	return b.String()
}

func tooMuch(t token) error {
	return errAt(t, "the rules ask too much, with the conditions of the ifs around them")
}

// size is how many nodes there are to ask.
func size(n *Node) int {
	if n.m == nil || n.m.size == 0 {
		k := 1
		for _, x := range n.Kids {
			k = min(k+size(x), maxAsked+1)
		}
		if n.m == nil {
			return k
		}
		n.m.size = k
	}
	return n.m.size
}

// key is the same for nodes that mean the same.
func key(n *Node) string {
	text := n.Text
	if x := n.Call(); x != nil {
		text = Started(x.Extension, x.Function)
	}
	if len(n.Kids)+len(n.Args) == 0 && !n.Fold && (n.m == nil || n.m.value.Kind == "") {
		return string(n.Op) + text
	}
	if n.m != nil && n.m.key != "" {
		return n.m.key
	}
	var b strings.Builder
	b.WriteString(string(n.Op) + text)
	if n.Fold {
		b.WriteString("/i")
	}
	if n.m != nil && n.Op != OpCompare {
		fmt.Fprintf(&b, "%v%v%v", n.m.value.Kind, n.m.value.Text, n.m.value.Num)
	}
	b.WriteString("(")
	for _, k := range n.Kids {
		b.WriteString(key(k) + ",")
	}
	for _, a := range n.Args {
		b.WriteString(a.Name + ":" + key(a.Value) + ",")
	}
	k := b.String() + ")"
	if len(k) > 64 { // of a long one a sum, or keys of keys would grow
		h := sha256.Sum256([]byte(k))
		k = string(h[:])
	}
	if n.m != nil {
		n.m.key = k
	}
	return k
}

// so is what holds at some place in the rules: the parts of a condition, and
// those of the ifs around it. With it contradictions are found that are plain
// to see: two names of which none is below the other, a thing and its
// opposite, a fact that is two things.
type so struct {
	up    *so
	yes   map[string]bool
	not   map[string]bool
	is    map[string]Value
	sites []string
	// deep looks closer, in texts from version 2.1 on: at what a fact can be, and
	// which site is in which.
	deep   bool
	can    map[string]values
	in, no []*Node
}

// closer is what add sees when it is deep.
func (s *so) closer(n *Node) bool {
	if of, v, ok := valuesOf(n); ok {
		s.has(func(s *so) bool {
			w, had := s.can[of]
			if had {
				v = v.and(w)
			}
			return had // it has those around it in it
		})
		if v.none() {
			return true
		}
		if v.size() <= maxValues {
			if s.can == nil {
				s.can = map[string]values{}
			}
			s.can[of] = v
		}
	}
	not := n.Op == OpNot
	if not {
		n = n.Kids[0]
	}
	if n.Op != OpSite && n.Op != OpAddr && n.Op != OpNet || n.m.named != nil { // what * has is not known here
		return false
	}
	if s.has(func(s *so) bool {
		if not {
			return slices.ContainsFunc(s.in, func(x *Node) bool { r := relateSites(x, n); return r == relIn || r == relSame })
		}
		return slices.ContainsFunc(s.no, func(x *Node) bool { r := relateSites(n, x); return r == relIn || r == relSame }) ||
			slices.ContainsFunc(s.in, func(x *Node) bool { return relateSites(n, x) == relNone })
	}) {
		return true
	}
	if list := &s.in; len(s.in)+len(s.no) < maxValues {
		if not {
			list = &s.no
		}
		*list = append(*list, n)
	}
	return false
}

// inward is not (...) with the not at each part: by De Morgan. nil: n has no parts.
func inward(n *Node) *Node {
	switch n.Op {
	case OpNot:
		return n.Kids[0]
	case OpAnd, OpOr:
		x := &Node{Op: OpOr, Kids: make([]*Node, len(n.Kids)), tok: n.tok}
		if n.Op == OpOr {
			x.Op = OpAnd
		}
		for i, k := range n.Kids {
			x.Kids[i] = &Node{Op: OpNot, Kids: []*Node{k}, tok: k.tok}
		}
		return x
	}
	return nil
}

// add says whether n can never hold here.
func (s *so) add(n *Node) bool {
	if s.deep && n.Op != OpAnd && s.closer(n) {
		return true
	}
	switch n.Op {
	case OpAnd:
		for _, k := range n.Kids {
			if s.add(k) {
				return true
			}
		}
		return false
	case OpOr:
		if !slices.ContainsFunc(n.Kids, func(k *Node) bool { return !(&so{up: s, deep: s.deep}).add(k) }) {
			return true
		}
	case OpNot:
		if x := n.Kids[0]; x.Op == OpAnd && len(x.Kids) == 0 { // not always, see bothKnown
			return true
		}
		k := key(n.Kids[0])
		if s.has(func(s *so) bool { return s.yes[k] }) {
			return true
		}
		if s.not == nil {
			s.not = map[string]bool{}
		}
		s.not[k] = true
		if s.deep {
			if x := inward(n.Kids[0]); x != nil {
				return s.add(x)
			}
		}
		return false
	}
	k := key(n)
	if s.has(func(s *so) bool { return s.not[k] }) {
		return true
	}
	if s.yes == nil {
		s.yes = map[string]bool{}
	}
	s.yes[k] = true
	switch {
	case n.Op == OpCompare && n.Text == "==" && n.Kids[0].Op != OpCall && n.Kids[0].Op != OpCalc && !(s.deep && slices.Contains(severalOf, n.Kids[0].Text)) && n.Kids[0].Text != "request_header" && n.Kids[0].Text != "response_header" && n.Kids[0].Text != "param":
		k, v := key(n.Kids[0]), n.m.value
		if s.has(func(s *so) bool { w, ok := s.is[k]; return ok && (v.Text != w.Text || v.Num != w.Num) }) {
			return true
		}
		if s.is == nil {
			s.is = map[string]Value{}
		}
		s.is[k] = v
	case n.Op == OpSite:
		if _, ok := anchors(n); !ok {
			break
		}
		p := n.m.site.Value
		if s.has(func(s *so) bool {
			return slices.ContainsFunc(s.sites, func(q string) bool {
				return p != q && !strings.HasSuffix(p, "."+q) && !strings.HasSuffix(q, "."+p)
			})
		}) {
			return true
		}
		if !slices.Contains(s.sites, p) && len(s.sites) < 100 { // each is below the one before: no more fit
			s.sites = append(s.sites, p)
		}
	}
	return false
}

func (s *so) has(f func(*so) bool) bool {
	for ; s != nil; s = s.up {
		if f(s) {
			return true
		}
	}
	return false
}

func isBare(x *Node) error {
	name := nameOf(x)
	return errAt(x.tok, "%s alone is neither yes nor no: compare it, as in %s == ...", name, name)
}

// bare finds a number, text or word that stands where a yes or no goes. One
// with a name, as param("id"), says that it is there.
func bare(n *Node, vars map[string]Value) *Node {
	switch n.Op {
	case OpAnd, OpOr, OpNot:
		for _, k := range n.Kids {
			if x := bare(k, vars); x != nil {
				return x
			}
		}
	case OpFact:
		if n.m.fact != nil && n.m.fact.Kind != Bool && len(n.m.fact.Params) == 0 {
			return n
		}
	case OpCalc:
		return n
	case OpRef:
		if vars[n.Text].Kind != Bool {
			return n
		}
	}
	return nil
}

// trigger adds what starts the rule to its condition n.
func (c *checker) trigger(r *Rule, on *trigger, do []*Do, n *Node) (*Node, error) {
	t := c.startedBy(on)
	if t == nil {
		t = find(c.place.Triggers, on.name, func(t Trigger) string { return t.Name })
	}
	if t == nil {
		return nil, errAt(on.tok, "nothing here starts with %q (%s)", on.name, join(c.place.Triggers, func(t Trigger) string { return t.Name }))
	}
	r.Trigger, r.start = t.Name, t
	for _, d := range c.done(do) {
		if d.Name == "turn_off" && !c.old {
			switch {
			case t.Name == "leave":
				return nil, errAt(d.tok, "on leave turns no policy off: to keep a network from answering is enough to make it look as if the device had left")
			case t.Name == "join" && on.of == nil:
				return nil, noNetwork(d.tok)
			}
		}
		actions := t.actions(c.old, c.pre22)
		if actions != nil && !slices.Contains(actions, d.Name) && c.action(d.Name) != nil && d.Name != prioritize {
			if slices.Contains(t.Actions, d.Name) && d.Name != cutWord {
				return nil, newer(c.old, d.tok)
			}
			return nil, errAt(d.tok, "on %s there is nothing to %s (%s)", t.Name, d.Name, strings.Join(actions, ", "))
		}
	}
	if c.uses[on.name] != nil {
		of, err := c.starts(r, on)
		if err != nil {
			return nil, err
		}
		return both(of, n), nil
	}
	if t.Of == Time {
		at, err := c.minute(*t, on)
		if err != nil {
			return nil, err
		}
		r.Minute = at
		is, err := c.expand(&Node{Op: OpCompare, Text: "==", Kids: []*Node{{Op: OpFact, Text: t.Fact, tok: on.of.tok}, on.of}, tok: on.of.tok}, c.consts, 0)
		if err != nil {
			return nil, err
		}
		return both(is, n), nil
	}
	if on.of == nil {
		return n, nil
	}
	if t.Of == Text {
		if isNone(on.of, Text) {
			return nil, errAt(on.of.tok, "%s: none is nothing to ask for: leave it out, or write what it is", t.Name)
		}
		of, err := c.expand(&Node{Op: OpFact, Text: t.Fact, Args: []Arg{{Value: on.of}}, tok: on.of.tok}, c.consts, 0)
		if err != nil {
			return nil, err
		}
		unnamed := func(n *Node) bool { return n.Op == OpFact && n.Args[0].Value.Value().Text == "" }
		if !c.old && of.first(unnamed) != nil && slices.ContainsFunc(c.done(do), func(d *Do) bool { return d.Name == "turn_off" }) {
			return nil, noNetwork(on.of.tok)
		}
		return both(of, n), nil
	}
	of, err := c.expand(on.of, c.consts, 0)
	if err != nil {
		return nil, err
	}
	if size(of) > maxAsked {
		return nil, tooMuch(on.of.tok)
	}
	if !only(of, t.Of == Target) {
		return nil, errAt(on.of.tok, "in the parentheses of %s go only sites: conditions go behind it with and", t.Name)
	}
	return both(of, n), nil
}

func noNetwork(t token) error {
	return errAt(t, "say on which network, as in on join(\"Home\"): else any network that the device comes onto turns the policy off")
}

// minute is the time of day in the parentheses of a trigger.
func (c *checker) minute(t Trigger, on *trigger) (int, error) {
	if on.of == nil {
		return 0, errAt(on.tok, "say when, as in on %s(07:30)", t.Name)
	}
	n, err := c.expandValue(on.of, c.consts, 0)
	if err != nil {
		return 0, err
	}
	at, err := c.value(n, nil)
	if err != nil || at.Kind != Time || at.Range || at.List != nil {
		return 0, errAt(on.of.tok, "in the parentheses of %s goes one time of day, as in on %s(07:30)", t.Name, t.Name)
	}
	return int(at.Num), nil
}

// done are the actions with those in functions.
func (c *checker) done(do []*Do) (out []*Do) {
	for _, d := range do {
		if fn := c.fns[d.Name]; fn != nil {
			out = append(out, fn.do...)
			continue
		}
		out = append(out, d)
	}
	return out
}

// only: there are only sites in it, or addresses too.
func only(n *Node, addrs bool) bool {
	switch n.Op {
	case OpAnd, OpOr, OpNot:
		return !slices.ContainsFunc(n.Kids, func(k *Node) bool { return !only(k, addrs) })
	case OpAddr, OpNet:
		return addrs
	}
	return n.Op == OpSite
}

// asks: there is no site, address or app in it, only a question: method == POST
// alone on a line is rather a line that is not finished.
func asks(n *Node) bool {
	switch n.Op {
	case OpCompare:
		return true
	case OpNot:
		return true
	case OpAnd, OpOr:
		return !slices.ContainsFunc(n.Kids, func(k *Node) bool { return !asks(k) })
	}
	return false
}

func both(a, b *Node) *Node {
	if a == nil {
		return b
	}
	if b.Op == OpAnd && len(b.Kids) == 0 { // always
		return a
	}
	return &Node{Op: OpAnd, Kids: []*Node{a, b}, tok: b.tok}
}

func (c *checker) actions(r *Rule, do []*Do) error {
	if r.Out {
		r.priority, r.number = c.leaving()
		return nil
	}
	if len(do) == 0 {
		do = []*Do{{Name: c.place.Default}}
	}
	var all []*Do
	var last *Do // what then goes on from
	for i, d := range do {
		behind := last
		if !d.then {
			behind = nil
		}
		if fn := c.fns[d.Name]; fn != nil {
			if err := c.inLoop(d.Name, c.consts); err != nil {
				return err
			}
			if fn.do == nil {
				return errAt(d.tok, "%s stands for sites, not for something to do", d.Name)
			}
			if len(fn.do) > 1 && i+1 < len(do) && do[i+1].then {
				return errAt(d.tok, "%s does several things, so nothing goes behind it with then: write them here", d.Name)
			}
			in, err := c.bind(fn, d.Args, c.consts, d.tok, 0)
			if err != nil {
				return err
			}
			for _, x := range fn.do {
				y := &Do{Name: x.Name, tok: d.tok, After: behind}
				if x.then {
					y.After = last
				}
				for _, a := range x.Args {
					c.sites = true
					v, err := c.expandValue(a.Value, in, 0)
					c.sites = false
					if err != nil {
						return err
					}
					if a.Name == "for" && v.Op == OpWord && !c.pre22 { // here it is known how it is written
						if _, err := c.lasting(x.Name, v, a.Value); err != nil {
							return err
						}
					}
					y.Args = append(y.Args, Arg{Name: a.Name, Value: v})
				}
				all, last = append(all, y), y
			}
			continue
		}
		last = &Do{Name: d.Name, Args: d.Args, tok: d.tok, After: behind}
		all = append(all, last)
	}
	all, err := c.onOthers(r, all)
	if err != nil {
		return err
	}
	made := map[*Do]*Do{}
	first := true
	for _, d := range all {
		a := c.action(d.Name)
		if a == nil {
			return errAt(d.tok, "%q is nothing that can be done here (%s)", d.Name, join(c.place.actions(c.old, c.pre22), func(a Action) string { return a.Name }))
		}
		if d.Name == exclude {
			if err := c.exclusion(r, d, all); err != nil {
				return err
			}
			continue
		}
		if err := c.chained(d); err != nil {
			return err
		}
		c.late = true
		var args []Arg
		if d.Name == cutWord {
			args, err = c.cuts(r, d)
		} else {
			args, err = c.args(d.Name, c.params(a), d.Args, d.tok, false)
		}
		c.late = false
		if err != nil {
			return err
		}
		for _, x := range args {
			if len(c.uses) == 0 {
				break
			}
			if size(x.Value) > maxAsked {
				return tooMuch(d.tok)
			}
			if x := x.Value.first(func(n *Node) bool { return n.Op == OpCall }); x != nil {
				return isAnswer(x)
			}
		}
		if a.On != nil && r.Trigger != "" && !slices.Contains(a.On, r.Trigger) { // "": a fn by itself
			if c.old {
				return errAt(d.tok, "only the clock does %s: begin the line with on %s(07:30)", d.Name, a.On[0])
			}
			return errAt(d.tok, "a connection does not %s: begin the line with on time(07:30) or on join(\"Home\")", d.Name)
		}
		if a.On != nil && r.Trigger != "" {
			if v, err := c.value(args[0].Value, nil); err != nil {
				return err
			} else if v.Text == "" {
				return errAt(args[0].Value.tok, "write its name")
			}
		}
		if a.On != nil && slices.ContainsFunc(r.Do, func(o *Do) bool {
			return o.Name != d.Name && c.action(o.Name).On != nil && key(o.Args[0].Value) == key(args[0].Value)
		}) {
			return errAt(d.tok, "one line cannot turn the same policy on and off")
		}
		if d.Name == prioritize {
			n, err := c.value(args[0].Value, nil)
			if err != nil {
				return err
			}
			if n.Kind != Number || n.Num != math.Trunc(n.Num) || math.Abs(n.Num) > MaxPriority {
				return errAt(args[0].Value.tok, "prioritize takes a whole number from -1000 to 1000")
			}
			if !first {
				return errAt(d.tok, "prioritize stands once in a line")
			}
			first, r.priority = false, int(n.Num)
			continue
		}
		if d.Name == "set" {
			if !c.old && slices.ContainsFunc(r.Do, func(o *Do) bool {
				return o.Name == "set" && o.Args[0].Value.Text == args[0].Value.Text && key(o.Args[1].Value) != key(args[1].Value)
			}) {
				return errAt(d.tok, "this line gives $%s two values", args[0].Value.Text)
			}
			if v, k := c.set.Vars[args[0].Value.Text], c.kind(args[1].Value); v.Kind != k || !single(args[1].Value) {
				return errAt(args[1].Value.tok, "$%s is a %s and stays one: this is a %s", args[0].Value.Text, v.Kind, k)
			}
		}
		if other := slices.IndexFunc(r.Do, func(o *Do) bool { return !c.action(o.Name).All }); !a.All && other >= 0 {
			return errAt(d.tok, "%s and %s cannot both be done", r.Do[other].Name, d.Name)
		}
		made[d] = &Do{Name: d.Name, Args: args, After: made[d.After], tok: d.tok}
		r.Do = append(r.Do, made[d])
		r.all = r.all || a.All
		r.asked = r.asked || a.Asked
		if !a.All {
			r.does, r.number = a.Name, a.Number
		}
	}
	if len(r.Do) == 0 && len(all) > 0 && !r.Out {
		return errAt(all[0].tok, "prioritize goes with something to do, as in %s, prioritize(10)", c.place.Default)
	}
	return nil
}

// maxThen is how many actions wait for one another.
const maxThen = 16

// chained checks what stands in front of then, and behind it.
func (c *checker) chained(d *Do) error {
	if d.After == nil {
		return nil
	}
	if !slices.ContainsFunc(c.place.Actions, func(a Action) bool { return a.Fails }) {
		return errAt(d.tok, "what a policy does cannot fail: write a comma in place of then")
	}
	n, fails := 1, false
	for o := d.After; o != nil; o = o.After {
		if n++; n > maxThen {
			return errAt(d.tok, "more than %d actions wait for one another", maxThen)
		}
		a := c.action(o.Name) // it was looked at before
		fails = fails || a.Fails
		if o.After == nil && !fails {
			if a.Number > 0 {
				return errAt(o.tok, "%s does not go with then: it is for the whole request", o.Name)
			}
			return errAt(o.tok, "%s cannot fail: write a comma in place of then", o.Name)
		}
	}
	if a := c.action(d.Name); a.Number > 0 {
		return errAt(d.tok, "%s does not go with then: it is for the whole request", d.Name)
	} else if d.Name == prioritize || d.Name == c.place.Default {
		return errAt(d.tok, "%s does not wait for anything: write a comma in place of then", d.Name)
	}
	return nil
}

// kind is that of an argument, worked out now or when the rule is used.
func (c *checker) kind(n *Node) Kind {
	if n.Op == OpRef || n.Op == OpCalc || n.Op == OpFact && n.m.fact == nil || n.Op == OpText || n.Op == OpWord {
		return n.m.value.Kind
	}
	if n.Op == OpFact {
		return n.m.fact.Kind
	}
	return Bool
}

// single: one value, not a list, a range or a regular expression.
func single(n *Node) bool {
	return n.Op != OpList && n.Op != OpRegex && (n.m == nil || !n.m.value.Range)
}

func join[T any](list []T, name func(T) string) string {
	var out []string
	for _, x := range list {
		out = append(out, name(x))
	}
	return strings.Join(out, ", ")
}

// args puts the arguments in the order of the parameters and checks them.
func (c *checker) args(name string, params []Param, args []Arg, t token, fact bool) ([]Arg, error) {
	to, err := pair(name, params, args)
	if err != nil {
		return nil, err
	}
	slots := make([]*Arg, len(params))
	seen := map[string]bool{}
	for i, a := range args {
		q, n := to[i], a.Value
		seen[q.Name] = true
		if q.Kind == Word && n.Op == OpFact && len(n.Args) == 0 && slices.Contains(q.Words, shown(n.Text)) { // in: response_body
			n = &Node{Op: OpWord, Text: shown(n.Text), tok: n.tok}
		}
		if q.Kind != Var && n.m == nil {
			if n, err = c.expandValue(n, c.consts, 0); err != nil {
				return nil, err
			}
		}
		if isNone(n, q.Kind) {
			if err := newer(c.old, n.tok); err != nil {
				return nil, err
			}
			if q.Must || fact { // app(none) would be any app
				return nil, errAt(n.tok, "%s: none is nothing to ask for: leave it out, or write what it is", q.Name)
			}
			continue
		}
		if n.Op == opSome && len(n.Kids) == 1 {
			n = n.Kids[0]
		}
		if _, many := items(n); many && q.Kind != Any {
			return nil, errAt(n.tok, "%s: one value goes here, not several with |", q.Name)
		}
		if q.New && c.old {
			return nil, newer(true, n.tok)
		}
		if n.Op == OpCalc && !(name == "set" && q.Kind == Any) {
			return nil, errAt(a.Value.tok, "%s: this is worked out when the rule is used. Give it to a variable with set(...), and write that one here", q.Name)
		}
		if q.Kind == Life {
			if n, err = c.lasting(name, n, a.Value); err != nil {
				return nil, err
			}
		} else if n, err = c.fits(n, *q); err != nil {
			return nil, err
		}
		if q.Name == cutWord && (n.Op == OpRef || n.Op == OpCalc) {
			return nil, errAt(a.Value.tok, "cut: takes true or false, and no var: write a line for each, as in a.example and $quiet -> drop(cut: false)")
		}
		if q.Max > 0 {
			if v := n.Value().Num; v < 1 || v > q.Max || v != math.Trunc(v) {
				return nil, errAt(n.tok, "%s: a whole number from 1 to %v goes here", q.Name, q.Max)
			}
		}
		i := slices.IndexFunc(params, func(p Param) bool { return p.Name == q.Name })
		slots[i] = &Arg{q.Name, n, !q.Named}
	}
	out := make([]Arg, 0, len(args))
	for i, q := range params {
		if slots[i] != nil {
			out = append(out, *slots[i])
		}
		if q.Must && !seen[q.Name] {
			return nil, errAt(t, "%s lacks its %s", name, q.Name)
		}
	}
	return out, nil
}

// pair finds the parameter that each argument is for.
func pair(name string, params []Param, args []Arg) ([]*Param, error) {
	seen, at := map[string]bool{}, 0
	var out []*Param
	for _, a := range args {
		var q *Param
		if a.Name == "" {
			for at < len(params) && (params[at].Named || seen[params[at].Name]) {
				at++
			}
			if at == len(params) {
				return nil, errAt(a.Value.tok, "%s takes no more than that (%s)", name, join(params, func(p Param) string { return p.Name }))
			}
			q = &params[at]
		} else if i := slices.IndexFunc(params, func(p Param) bool { return p.Name == a.Name }); i >= 0 {
			q = &params[i]
		} else {
			return nil, errAt(a.Value.tok, "%s takes no %s: (%s)", name, a.Name, join(params, func(p Param) string { return p.Name }))
		}
		if seen[q.Name] {
			return nil, errAt(a.Value.tok, "%s: stands there twice", q.Name)
		}
		seen[q.Name] = true
		out = append(out, q)
	}
	return out, nil
}

func (c *checker) fits(n *Node, q Param) (*Node, error) {
	if n.Op == OpElse {
		if !q.Order {
			return nil, notInOrder(n)
		}
		out := *n
		out.Kids, out.m = nil, newMatcher(more{})
		had := map[string]bool{}
		for _, k := range n.Kids {
			if _, many := items(k); many {
				return nil, errAt(k.tok, "%s: one value goes here, not several with |", q.Name)
			}
			k, err := c.fits(k, q)
			if err != nil {
				return nil, err
			}
			at := k.m.site.Value // the same one however it is written
			if k.Op == OpAddr {
				at = k.m.net.Addr().String()
			}
			if had[at] && !c.trying {
				return nil, errAt(k.tok, "%s: stands there twice", k.Text)
			}
			had[at] = true
			out.Kids = append(out.Kids, k)
		}
		return &out, nil
	}
	bad := func() error { return errAt(n.tok, "%s: a %s goes here", q.Name, q.Kind) }
	switch q.Kind {
	case Var:
		if n.Op != OpRef {
			return nil, bad()
		}
		if _, ok := c.set.Vars[n.Text]; !ok {
			return nil, errAt(n.tok, "there is no var %s", n.Text)
		}
		return n, nil
	case Site, Target:
		if n.Op == OpRegex {
			var err error
			if n, err = c.expand(n, c.consts, 0); err != nil {
				return nil, err
			}
		}
		if n.Op != OpSite && !(q.Kind == Target && n.Op == OpAddr) {
			return nil, bad()
		}
		if n.Op == OpSite && n.m.path != "" {
			return nil, errAt(n.tok, "%s: only the site goes here, without a path", q.Name)
		}
		if q.Kind == Target && (n.Op == OpAddr && !n.m.net.IsSingleIP() || n.Op == OpSite && (n.m.named != nil || n.m.site.Kind != match.Suffix && n.m.site.Kind != match.Exact)) {
			return nil, errAt(n.tok, "%s: one site or address goes here, not several", q.Name)
		}
		if n.Op == OpSite && n.Text[0] != '/' && strings.HasSuffix(n.Text, "/") {
			n = &Node{Op: OpSite, Text: strings.TrimRight(n.Text, "/"), tok: n.tok, m: n.m}
		}
		return n, nil
	}
	if n.m != nil && (n.Op == OpNot || n.Op == OpFact || n.Op == OpRef || n.Op == OpCalc) { // worked out when the rule is used
		if q.Kind == Any || q.Kind == Bool && c.kind(n) == Bool {
			return n, nil
		}
		return nil, bad()
	}
	if n.Fills && c.late && (q.Kind == Text || q.Kind == Any) {
		return &Node{Op: OpText, Text: n.Text, Fills: true, late: true, tok: n.tok, m: newMatcher(more{value: Value{Kind: Text}})}, nil
	}
	if n.Op == OpList && c.late && q.Kind == Any && slices.ContainsFunc(n.Kids, func(k *Node) bool { return k.Fills }) {
		// The place asks for the Text of each of its Kids.
		out := &Node{Op: OpList, Fills: true, late: true, tok: n.tok, m: newMatcher(more{value: Value{Kind: Text}})}
		for _, k := range n.Kids {
			if k.Op != OpText {
				return nil, errAt(k.tok, "a list has values of one kind")
			}
			k, err := c.fits(k, q)
			if err != nil {
				return nil, err
			}
			out.Kids, out.m.value.List = append(out.Kids, k), append(out.m.value.List, k.m.value)
		}
		return out, nil
	}
	v, err := c.value(n, q.Words)
	if err != nil {
		return nil, err
	}
	if v.Kind == Life {
		return nil, errAt(n.tok, "%s with a length of time goes only behind for:", n.Text)
	}
	if q.Kind != Any && (v.Kind != q.Kind || v.List != nil || v.Range) {
		return nil, bad()
	}
	return &Node{Op: n.Op, Text: n.Text, Fold: n.Fold, Kids: n.Kids, tok: n.tok, m: newMatcher(more{value: v})}, nil
}

// bind makes the names of a function's parameters.
func (c *checker) bind(fn *stmt, args []Arg, from *scope, t token, depth int) (*scope, error) {
	if err := c.tried(t); err != nil {
		return nil, err
	}
	in := &scope{up: c.consts, vals: map[string]*Node{}}
	found := map[string][]string{} // what the generics can be
	at := 0
	for _, a := range args {
		name := a.Name
		if name == "" {
			if at == len(fn.params) {
				return nil, errAt(a.Value.tok, "%s takes no more than %d", fn.name, len(fn.params))
			}
			name = fn.params[at].name
			at++
		} else if !slices.ContainsFunc(fn.params, func(p param) bool { return p.name == name }) {
			return nil, errAt(a.Value.tok, "%s takes no %s:", fn.name, name)
		}
		if in.vals[name] != nil {
			return nil, errAt(a.Value.tok, "%s: stands there twice", name)
		}
		v, err := c.expandValue(a.Value, from, depth+1)
		if err != nil {
			return nil, err
		}
		p := fn.params[slices.IndexFunc(fn.params, func(p param) bool { return p.name == name })]
		if err := c.suits(v, p, found, func(n *Node, p param) error {
			if !c.pre22 && fn.target != nil && c.changes(n) && valueKinds[p.typ.Name] != "" && valueKinds[p.typ.Name] == plainKind(c.kind(n)) {
				return nil // it is worked out, or compared, with what this is then
			}
			return c.typed(n, p)
		}); err != nil {
			return nil, err
		}
		if isNone(v, Text) {
			v = &Node{Op: opNone, Text: "none", tok: v.tok, m: newMatcher(more{})}
		}
		in.vals[name] = v
	}
	for _, p := range fn.params {
		if in.vals[p.name] == nil {
			if p.def == nil {
				return nil, errAt(t, "%s lacks its %s", fn.name, p.name)
			}
			v := p.def
			if !c.old { // what it stands for can be several, or none
				var err error
				if v, err = c.expandValue(v, in, depth+1); err != nil {
					return nil, err
				}
				if p.of != nil && found[p.typ.Name] != nil {
					if err := c.suits(v, p, found, c.typed); err != nil {
						return nil, err
					}
				}
			}
			if in.vals[p.name] = v; isNone(v, Text) {
				in.vals[p.name] = &Node{Op: opNone, Text: "none", tok: t, m: newMatcher(more{})}
			}
		}
	}
	return in, nil
}

var insideRe = regexp.MustCompile(`\$\$|\$(?:\{([a-z][a-z0-9_]*(?:\x00[0-9a-f]{16})?)\}|([a-z][a-z0-9_]*))`)

// inside puts the values in place of $name in a site.
func (c *checker) inside(text string, in *scope, t token, depth int) (string, error) {
	var err error
	size := 0
	out := insideRe.ReplaceAllStringFunc(text, func(m string) string {
		if err != nil || m == "$$" {
			return m
		}
		n, e := c.named(strings.Trim(m, "${}"), in, t, depth)
		if err = e; err == nil && n == nil {
			if err = errAt(t, "$%s changes while Snake runs: it cannot stand inside a name", strings.Trim(m, "${}")); !c.pre22 && gluedRe.MatchString(text) {
				err = noSpace(t)
			}
		}
		if err != nil {
			return ""
		}
		if size += len(n.Text); size > maxSite || c.texts+size > maxTexts {
			err = errAt(t, "this is too long for a site, or all names filled in are too long together")
			return ""
		}
		return n.Text
	})
	c.texts += size
	return out, err
}

// text does so for a text in "...". What is only known when the rule is used
// stays: a var, or a part of the request.
func (c *checker) filled(n *Node, in *scope, depth int) (*Node, error) {
	var err error
	late, size := false, len(n.Text)
	if c.texts+size > maxTexts {
		return nil, errAt(n.tok, "all texts together are too long once their names are filled in")
	}
	out := insideRe.ReplaceAllStringFunc(n.Text, func(m string) string {
		if err != nil || m == "$$" {
			return m
		}
		v, e := c.named(strings.Trim(m, "${}"), in, n.tok, depth)
		switch {
		case e != nil:
			err = e
			return ""
		case v == nil:
			late = true
			return "${" + strings.Trim(m, "${}") + "}"
		}
		s := v.Text
		if size += len(s); size > maxText || c.texts+size > maxTexts {
			err = errAt(n.tok, "this text is too long once its names are filled in, or all of them together are")
			return ""
		}
		if late = late || v.Fills; !v.Fills {
			s = strings.ReplaceAll(s, "$", "$$")
		}
		return s
	})
	if err != nil {
		return nil, err
	}
	c.texts += size
	if !late {
		out = strings.ReplaceAll(out, "$$", "$")
	}
	return &Node{Op: OpText, Text: out, Fills: late, late: late, tok: n.tok}, nil
}

const lateName = "$%s is worked out when the rule is used, so it cannot stand inside a text or a name: give it to a variable with set(...)"

// named is the one name, word or text that $name stands for; nil: that is only
// known when the rule is used.
func (c *checker) named(name string, in *scope, t token, depth int) (*Node, error) {
	if err := c.grow(1, t); err != nil {
		return nil, err
	}
	n, at, ok := in.get(name)
	if !ok {
		if _, isVar := c.set.Vars[name]; isVar || slices.Contains(c.place.Parts, name) {
			return nil, nil
		}
		return nil, errAt(t, `there is no $%s; for the sign itself write \$, or the text in '...'`, name)
	}
	if err := c.inLoop(name, at); err != nil {
		return nil, err
	}
	if depth > maxDepth {
		return nil, tooDeep(t)
	}
	switch {
	case c.isCalc(n):
		x, err := c.calculate(n, at, depth+1)
		if err == nil && x.Op == OpCalc {
			err = errAt(t, lateName, name)
		}
		return x, err
	case n.Op == OpText && n.Fills && !n.late:
		return c.filled(n, at, depth+1)
	case n.Op == OpCalc || n.Asks():
		return nil, errAt(t, lateName, name)
	case n.Op == opNone:
		return nil, errAt(t, "$%s is none here, so it cannot stand inside a text or a name", name)
	case n.Op == OpRef:
		return c.named(n.Text, at, t, depth+1)
	case n.Op == OpText || n.Op == OpWord || n.Op == OpSite || n.Op == OpAddr || n.Op == OpFact && len(n.Args) == 0 && !(n.called && c.uses[n.Text] != nil):
		return word(n), nil
	}
	return nil, errAt(t, "$%s cannot stand inside a text or a name: only one name, word or text can", name)
}

// expandValue is expand for an argument: a text or a word stays one.
func (c *checker) expandValue(n *Node, in *scope, depth int) (*Node, error) {
	switch {
	case n.m != nil || n.Op == opTrigger && c.sites: // done before, where its names mean something else
		return n, nil
	case c.isCalc(n):
		return c.calculate(n, in, depth)
	case n.Op == opSome:
		return c.collect(n, in, depth)
	case n.Op == OpElse:
		return c.ordered(n, in, depth)
	case n.Op == OpText && n.Fills && !n.late:
		return c.filled(n, in, depth)
	case n.Op == opLife:
		return c.lived(n, in, depth)
	case n.Op == OpText || n.Op == OpWord || n.Op == OpRegex:
		return n, nil
	case n.Op == OpList && in != c.consts && c.fixed(n):
		return c.once(n, c.consts, depth, true)
	case n.Op == OpList:
		if depth > 0 {
			if err := c.grow(len(n.Kids), n.tok); err != nil {
				return nil, err
			}
		}
		out := *n
		out.Kids = slices.Clone(n.Kids)
		for i, k := range n.Kids {
			if k.Op != OpText && k.Op != OpRef && !c.isCalc(k) {
				continue
			}
			var err error
			if out.Kids[i], err = c.expandValue(k, in, depth); err != nil {
				return nil, err
			}
		}
		return &out, nil
	case n.Op == OpFact && len(n.Args) == 0 && c.fact(n.Text) == nil && !(n.called && c.uses[n.Text] != nil):
		return word(n), nil // a word
	case n.Op == OpRef:
		if v, at, ok := in.get(n.Text); ok {
			if err := c.inLoop(n.Text, at); err != nil {
				return nil, err
			}
			if depth > maxDepth {
				return nil, tooDeep(n.tok)
			}
			return c.once(v, at, depth+1, true)
		}
	}
	return c.expand(n, in, depth)
}

// once expands what a name stands for. A const is the same each time.
func (c *checker) once(n *Node, at *scope, depth int, value bool) (*Node, error) {
	k := made{n, value}
	if x := c.made[k]; x != nil && at == c.consts {
		return x, nil
	}
	f := c.expand
	if value {
		f = c.expandValue
	}
	x, err := f(n, at, depth)
	if err == nil && at == c.consts {
		c.made[k] = x
	}
	return x, err
}

// fixed: there is no $name in it, so a part of a function is the same in each
// call.
func (c *checker) fixed(n *Node) bool {
	if n == nil {
		return true
	}
	if ok, done := c.free[n]; done {
		return ok
	}
	ok := n.Op != OpRef && (n.Op == OpRegex || !strings.Contains(n.Text, "$"))
	for _, k := range n.Kids {
		ok = ok && c.fixed(k)
	}
	for _, a := range n.Args {
		ok = ok && c.fixed(a.Value)
	}
	c.free[n] = ok
	return ok
}

// grow counts what names stand for.
func (c *checker) grow(n int, t token) error {
	if c.nodes += n; c.nodes > maxNodes {
		return tooLarge(t)
	}
	return nil
}

func tooDeep(t token) error {
	return errAt(t, "this goes too deep: at most %d levels", maxDepth)
}

func tooLarge(t token) error {
	return errAt(t, "the rules are too large once their names are filled in")
}

type made struct {
	n     *Node
	value bool
}

// expand puts what they stand for in place of names, and compiles the rest.
func (c *checker) expand(n *Node, in *scope, depth int) (*Node, error) {
	if depth > maxDepth {
		return nil, tooDeep(n.tok)
	}
	if n.Op == opSome && n.m == nil {
		var err error
		if n, err = c.collect(n, in, depth); err != nil {
			return nil, err
		}
	}
	if n.Op == opSome && !c.pre22 {
		return c.someSites(n, in, depth)
	}
	if n.Op == opSome || n.Op == opNone {
		return asOr(n)
	}
	if n.Op == OpElse {
		return nil, notInOrder(n)
	}
	if n.Op == opTrigger {
		return nil, errAt(n.tok, "%s stands only for the sites of an action, as in -> route(^|b.example, for: renewed 10m)", n.Text)
	}
	if n.Op == opLife {
		return nil, errAt(n.tok, "%s with a length of time goes only behind for:", n.Text)
	}
	if n.m != nil {
		return n, nil
	}
	if in != c.consts && c.fixed(n) {
		return c.once(n, c.consts, depth, false)
	}
	if depth > 0 {
		if err := c.grow(1, n.tok); err != nil {
			return nil, err
		}
	}
	switch n.Op {
	case OpAnd, OpOr, OpNot:
		out := &Node{Op: n.Op, tok: n.tok, m: newMatcher(more{})}
		for _, k := range n.Kids {
			k, err := c.expand(k, in, depth)
			if err != nil {
				return nil, err
			}
			out.Kids = append(out.Kids, k)
		}
		return out, nil
	case OpRef:
		if v, at, ok := in.get(n.Text); ok {
			if err := c.inLoop(n.Text, at); err != nil {
				return nil, err
			}
			return c.once(v, at, depth+1, false)
		}
		if v, ok := c.set.Vars[n.Text]; ok {
			return &Node{Op: OpRef, Text: n.Text, tok: n.tok, m: newMatcher(more{value: v})}, nil
		}
		return nil, errAt(n.tok, "there is no $%s", n.Text)
	case OpSite:
		text, err := c.inside(n.Text, in, n.tok, depth)
		if err != nil {
			return nil, err
		}
		return c.site(text, n.tok)
	case OpRegex:
		return c.site("/"+n.Text+"/", n.tok)
	case OpCalc:
		return nil, isBare(n)
	case OpAddr, OpNet:
		return address(n.Text, n.tok), nil
	case OpFact:
		return c.call(n, in, depth)
	case OpCompare:
		return c.compare(n, in, depth)
	}
	return nil, errAt(n.tok, "a site or a condition goes here, not a value")
}

func (c *checker) call(n *Node, in *scope, depth int) (*Node, error) {
	if fn := c.fns[n.Text]; fn != nil {
		if err := c.inLoop(n.Text, c.consts); err != nil {
			return nil, err
		}
		if fn.do != nil {
			return nil, errAt(n.tok, "%s is something to do: it goes behind ->", n.Text)
		}
		s, err := c.bind(fn, n.Args, in, n.tok, depth)
		if err != nil {
			return nil, err
		}
		return c.share(n, fn, s, depth)
	}
	if u := c.uses[n.Text]; u != nil {
		return c.ask(n, u, in, depth)
	}
	if f := functionOf(n.Text); f != nil && !f.Sign && c.fact(n.Text) == nil && n.called {
		if err := newer22(c.pre22, n.tok); err != nil {
			return nil, err
		}
		if _, err := c.calculate(n, in, depth); err != nil { // that first
			return nil, err
		}
		return nil, errAt(n.tok, "%s(...) alone is neither yes nor no: compare it, as in %s(...) == ...", n.Text, n.Text)
	}
	if n.Text == "site" { // for a path with signs of the language in it
		if len(n.Args) == 1 && (n.Args[0].Value.Op == OpText || c.isCalc(n.Args[0].Value)) {
			v, err := c.expandValue(n.Args[0].Value, in, depth)
			if err != nil {
				return nil, err
			}
			if v.Fills || v.Op == OpCalc {
				return nil, errAt(n.tok, "what site( ) names has to be known when saving")
			}
			return c.site(v.Text, n.tok)
		}
		return nil, errAt(n.tok, `site takes a text, as in site("example.com/a(b)")`)
	}
	f := c.fact(n.Text)
	if f == nil {
		if find(c.place.Facts, n.Text, func(f Fact) string { return f.Name }) != nil {
			return nil, newer(c.old, n.tok)
		}
		if len(n.Args) == 0 {
			return nil, errAt(n.tok, "%q is no site and no fact: write %s.example, or =%s for a device with that name", n.Text, n.Text, n.Text)
		}
		return nil, errAt(n.tok, "there is no %s( )", n.Text)
	}
	given := make([]Arg, 0, len(n.Args))
	for _, a := range n.Args {
		v, err := c.expandValue(a.Value, in, depth)
		if err != nil {
			return nil, err
		}
		given = append(given, Arg{Name: a.Name, Value: v})
	}
	return c.distribute(n, f, given)
}

const onlyFacts = "only a fact or a variable can be compared, as in method == POST"

func (c *checker) compare(n *Node, in *scope, depth int) (*Node, error) {
	if out, ok, err := c.bothKnown(n, in, depth); ok || err != nil {
		return out, err
	}
	left := n.Kids[0]
	side := c.expand
	if c.leads(left, in) {
		side = c.expandValue
	}
	l, err := side(left, in, depth)
	if err != nil {
		return nil, err
	}
	if l.m == nil { // it was known when saving
		return nil, errAt(left.tok, onlyFacts)
	}
	var right *Node
	if !c.pre22 {
		if right, err = c.expandValue(n.Kids[1], in, depth); err != nil {
			return nil, err
		}
		if out, err := c.anyOf(n, right, in, depth); out != nil || err != nil {
			return out, err
		}
	}
	if l.m.asks || l.Op == OpCall {
		// What is wrong with the value is so whatever the extension answers.
		if right == nil {
			if right, err = c.expandValue(n.Kids[1], in, depth); err != nil {
				return nil, err
			}
		}
		k := listed{right, ""}
		v, had := c.lists[k]
		if !had {
			if v, err = c.value(right, nil); err != nil {
				return nil, err
			}
			c.lists[k] = v
		}
		if right.m == nil {
			// A node of its own that keeps its size, so that it is counted once and not
			// for each question. The one of a const can also stand for a site.
			one := c.rights[right]
			if one == nil {
				x := *right
				x.m = newMatcher(more{})
				one = &x
				c.rights[right] = one
			}
			right = one
		}
		if n.Text == "matches" && v.Kind == Text && v.List == nil && v.re == nil {
			if v.re, err = c.glob(v.Text, right.tok); err != nil {
				return nil, err
			}
		}
		return c.compareAsked(n, l, right, v, map[string]*Node{})
	}
	var words []string
	if l.m.fact == nil && l.Op != OpRef && l.Op != OpCalc {
		return nil, errAt(left.tok, onlyFacts)
	}
	if l.m.fact != nil {
		words = l.m.fact.Words
	}
	if right == nil {
		if right, err = c.expandValue(n.Kids[1], in, depth); err != nil {
			return nil, err
		}
	}
	v, ok := c.lists[listed{right, left.Text}]
	if !ok {
		if v, err = c.value(right, words); err != nil {
			return nil, err
		}
		if right.Op == OpList {
			c.lists[listed{right, left.Text}] = v
		}
	}
	return c.comparedTo(n, l, right, v)
}

// compareAsked is compare for what an extension answers: of several questions each is
// compared by itself. What does not go with its answer leaves the rule without one.
// done: what came out for a function already, nil for what does not go with it.
func (c *checker) compareAsked(n, l, right *Node, v Value, done map[string]*Node) (*Node, error) {
	if l.Op == OpOr {
		out := &Node{Op: OpOr, tok: n.tok, m: newMatcher(more{})}
		for _, k := range l.Kids {
			k, err := c.compareAsked(n, k, right, v, done)
			if err != nil {
				return nil, err
			}
			out.Kids = append(out.Kids, k)
		}
		return out, nil
	}
	out := &Node{Op: OpCompare, Text: n.Text, Kids: []*Node{l, right}, tok: n.tok, m: newMatcher(more{})}
	if l.m.fact == nil {
		return out, nil
	}
	one, had := done[l.Text]
	if !had {
		var err error
		if one, err = c.comparedTo(n, l, right, v); err != nil {
			c.onSave(err)
		}
		done[l.Text] = one
	}
	if one == nil {
		out.Kids[0] = l.gone()
	} else {
		out.m.value = one.m.value
	}
	return out, nil
}

// comparedTo is the comparison of l with what stands on the right, v, if they go together.
func (c *checker) comparedTo(n, l, right *Node, v Value) (*Node, error) {
	c.walked(v)
	left, name := n.Kids[0], n.Kids[0].Text
	if l.Op == OpCalc {
		name = l.brief()
	}
	want := l.m.value.Kind
	if l.m.fact != nil {
		want = l.m.fact.Kind
	}
	each := v.List
	if each == nil {
		each = []Value{v}
	}
	is := func(kinds ...Kind) bool { return slices.Contains(kinds, want) }
	switch {
	case (n.Text == "in") != (v.List != nil || v.Range):
		if !c.pre22 {
			return nil, errAt(right.tok, "in goes with several values or a range, as in in (GET|POST) or in 400..499")
		}
		return nil, errAt(right.tok, "in goes with a list or a range, as in in [GET, POST] or in 400..499")
	case n.Text == "matches" && !is(Text, Word):
		return nil, errAt(left.tok, "%s is a %s: matches goes with a text; write %s in 400..499 for several", name, want, name)
	case n.Text == "matches" && v.Kind != Text:
		return nil, errAt(right.tok, `matches goes with "a text with *" or a /regular expression/`)
	case n.Text != "matches" && slices.ContainsFunc(each, func(x Value) bool { return x.re != nil }):
		return nil, errAt(right.tok, "a regular expression goes with matches, as in %s matches /.../", name)
	case n.Text == "contains" && (!is(Text) || v.Kind != Text):
		return nil, errAt(right.tok, "contains goes with a text in quotation marks, and a fact that is a text")
	case (n.Text[0] == '<' || n.Text[0] == '>') && !is(Number, Time, Long, Speed):
		return nil, errAt(left.tok, "%s is a %s: only numbers and times are more or less", name, want)
	}
	for _, x := range each {
		switch {
		case n.Text != "matches" && want != x.Kind:
			return nil, errAt(right.tok, "%s is a %s: this is a %s", name, want, x.Kind)
		case x.Range && x.Num > x.To && x.Kind != Time:
			return nil, errAt(right.tok, "a range goes from the lower to the higher")
		case l.m.fact != nil && l.m.fact.Max > 0 && max(x.Num, x.To) > l.m.fact.Max:
			return nil, errAt(right.tok, "%s goes up to %v", name, l.m.fact.Max)
		case l.m.fact != nil && l.m.fact.Capitals && x.Text != strings.ToUpper(x.Text):
			return nil, errAt(right.tok, "%s is in capital letters: write %s", name, strings.ToUpper(x.Text))
		}
	}
	if n.Text == "matches" && v.re == nil {
		var err error
		if v.re, err = c.glob(v.Text, right.tok); err != nil {
			return nil, err
		}
	}
	return &Node{Op: OpCompare, Text: n.Text, Kids: []*Node{l, right}, tok: n.tok, m: newMatcher(more{value: v})}, nil
}

// glob compiles a text in which * is anything.
func (c *checker) glob(text string, t token) (*regexp.Regexp, error) {
	return c.regex("", "(?s)^"+strings.ReplaceAll(regexp.QuoteMeta(text), `\*`, ".*")+"$", t)
}

// regex compiles one, as long as all of them together stay small.
func (c *checker) regex(flags, text string, t token) (*regexp.Regexp, error) {
	if err := c.count(text, t); err != nil {
		return nil, err
	}
	re, err := match.CompileRegexp(flags, text)
	if err != nil {
		return nil, errAt(t, "%v", err)
	}
	return re, nil
}

// count refuses one that does not fit in with those before it.
func (c *checker) count(text string, t token) error {
	x, err := syntax.Parse(text, syntax.Perl)
	if err != nil {
		return nil // told of where it is compiled
	}
	n := steps(x)
	if c.steps+n > maxSteps {
		return errAt(t, "this regular expression is too large, or all of them together are")
	}
	c.steps += n
	return nil
}

// steps is about how many a regular expression is compiled to.
func steps(x *syntax.Regexp) int {
	n := 1 + len(x.Rune)
	for _, s := range x.Sub {
		n += steps(s)
	}
	if x.Op == syntax.OpRepeat {
		n *= max(1, x.Min, x.Max)
	}
	return min(n, maxSteps+1)
}

// listed is a list as the values of a fact.
type listed struct {
	n    *Node
	fact string
}

// address is the node of an address, a network or a network number; nil if text is
// none.
func address(text string, t token) *Node {
	n := &Node{Op: OpAddr, Text: text, tok: t, m: newMatcher(more{})}
	var ok bool
	if n.m.net, ok = isAddress(text); !ok {
		if n.Op, n.Text = OpNet, strings.ToUpper(text); !asnRe.MatchString(text) {
			return nil
		}
	}
	return n
}

// site compiles a pattern for names with its path.
func (c *checker) site(text string, t token) (*Node, error) {
	n := &Node{Op: OpSite, Text: text, tok: t, m: &matcher{more: noMore}}
	if !c.pre22 && gluedNumbersRe.MatchString(text) {
		return nil, noSpace(t)
	}
	if text == "" || text[0] == '!' {
		return nil, errAt(t, "a site goes here, as in example.com")
	}
	// No site has an address for a name, so what reads as one is one here too:
	// of a group, with a $name in it, in site("...") or behind =.
	// A device can have the name as1, which =as1 is.
	bare := strings.TrimSuffix(text, "/")
	if _, ok := isAddress(strings.TrimPrefix(bare, "=")); ok && !strings.Contains(bare, "/") {
		bare = strings.TrimPrefix(bare, "=")
	}
	if n := address(bare, t); n != nil {
		return n, nil
	}
	if len(text) > maxSite {
		return nil, errAt(t, "this is too long for a site")
	}
	host, path := text, ""
	if text[0] != '/' {
		if i := strings.IndexByte(text, '/'); i >= 0 {
			host, path = text[:i], text[i:]
		}
		if len(host) > maxName {
			return nil, errAt(t, "this is too long for the name of a site")
		}
		if host == "*" {
			n.m.named, host = c.set, "**" // the pattern is not asked: Set.names is
		}
		if strings.Contains(host, ":") || strings.ContainsAny(path, "?#") {
			return nil, errAt(t, `no port and no ? here: write port == 8443, or param("id") == "1"`)
		}
	}
	if text[0] == '/' {
		if err := c.count(strings.TrimSuffix(text[1:], "/"), t); err != nil {
			return nil, err
		}
	}
	p, err := match.Parse(host)
	if err == nil && p.Mistake() != "" {
		err = fmt.Errorf("%s", p.Mistake())
	}
	if err != nil {
		return nil, errAt(t, "%v", err)
	}
	if p.Kind == match.Expression { // it would be many sites that count as one
		return nil, errAt(t, "a group goes outside of the text, as in (a.com|b.com)/news")
	}
	if p.Kind == match.Glob {
		stars, letters := strings.Count(strings.ReplaceAll(p.Value, "**", "*"), "*"), len(p.Value)-strings.Count(p.Value, "*")
		if letters > 253 {
			return nil, errAt(t, "no name has that many letters")
		}
		long := 0
		if stars > 1 || strings.Contains(p.Value, "?") { // else globMatch is quick
			long = len(p.Value) * max(1, stars)
		}
		if c.globs == maxGlobs || c.stars+long > maxStars {
			return nil, errAt(t, "there are too many names with a * or ?, or they are too long together")
		}
		c.globs++
		c.stars += long
		// What it was compiled to takes kilobytes and is not kept: globMatch does without.
	}
	n.m.site = pattern{Kind: p.Kind, Value: p.Value}
	if p.Kind == match.Regex {
		whole := p // a copy, so that only these go on the heap
		n.m.site.full = &whole
	}
	if stars := strings.Count(path, "*"); strings.Contains(path, "%") { // the path of a request is compared without
		if path, err = url.PathUnescape(path); err != nil || strings.Count(path, "*") != stars {
			return nil, errAt(t, "%% in a path goes with two digits, as in %%20, and is no *")
		}
	}
	if path != "" && path != "/" {
		if !c.place.Paths {
			return nil, errAt(t, "a policy does not see the path, as it is encrypted: write %s, or put this rule in the MITM tab", host)
		}
		n.m.path = strings.TrimRight(path, "/")
		n.m.two = twoStars(n.m.path)
		if strings.Contains(strings.TrimRight(n.m.path, "*"), "*") {
			if c.paths+len(n.m.path) > maxPaths {
				return nil, errAt(t, "the paths with a * are too long together")
			}
			c.paths += len(n.m.path)
		}
	}
	return n, nil
}

// inPath: * is any text up to the next /, at the end any text; ** any text. A
// path without a * at its end also has all that is below it.
func inPath(p, path string) bool {
	type back struct{ p, i int } // where to go on when one more letter is under the star
	var one, all back
	i, j := 0, 0
	for {
		switch {
		case j < len(p) && p[j] == '*':
			if j+1 == len(p) || j+2 == len(p) && p[j+1] == '*' {
				return true
			}
			if p[j+1] == '*' {
				j += 2
				all, one = back{j, i}, back{}
			} else {
				j++
				one = back{j, i}
			}
			continue
		case j == len(p) && (i == len(path) || path[i] == '/'):
			return true
		case j < len(p) && i < len(path) && p[j] == path[i]:
			i++
			j++
			continue
		}
		// Of the stars * comes first: it cannot go past a /, and then only the
		// ** before it can.
		switch {
		case one.p > 0 && one.i < len(path) && path[one.i] != '/':
			one.i++
			i, j = one.i, one.p
		case all.p > 0 && all.i < len(path):
			all.i++
			i, j, one = all.i, all.p, back{}
		default:
			return false
		}
	}
}

// has: the name fits the pattern of a site.
func (m *matcher) has(name string) bool {
	if m.site.Kind == match.Glob {
		return globMatch(m.site.Value, name)
	}
	return m.site.match(name)
}

// globMatch is what a name with stars means in match: * is any text up to the
// next dot, ** any text but none, ? one letter but a dot.
func globMatch(p, name string) bool {
	first, last := strings.IndexAny(p, "*?"), strings.LastIndexAny(p, "*?")
	begin, end := p[:first], p[last+1:]
	if len(name) < len(begin)+len(end) || !strings.HasPrefix(name, begin) || !strings.HasSuffix(name, end) {
		return false
	}
	switch p[first : last+1] {
	case "*":
		return strings.IndexByte(name[len(begin):len(name)-len(end)], '.') < 0
	case "**":
		return len(name) > len(begin)+len(end)
	}
	var a, b [128]bool // on: the places in p that fit what was read of the name
	on, next := a[:], b[:]
	if len(p) >= len(a) {
		on, next = make([]bool, len(p)+1), make([]bool, len(p)+1)
	}
	on, next = on[:len(p)+1], next[:len(p)+1]
	on[0] = true
	for i := 0; ; i++ {
		clear(next)
		some := false
		for j := range p {
			switch {
			case !on[j]:
				continue
			case p[j] == '*' && p[j+1:] != "" && p[j+1] == '*':
				next[j], next[j+2] = true, true
			case p[j] == '*':
				on[j+1] = true
				next[j] = next[j] || i < len(name) && name[i] != '.'
			case i < len(name) && (p[j] == name[i] || p[j] == '?' && name[i] != '.'):
				next[j+1] = true
			default:
				continue
			}
			some = true
		}
		if i == len(name) {
			return on[len(p)]
		}
		if !some {
			return false
		}
		on, next = next, on
	}
}

// twoStars: both * and ** are in a path.
func twoStars(p string) bool {
	return strings.Contains(p, "**") && strings.Contains(strings.ReplaceAll(p, "**", ""), "*")
}

// inPathOf2 is inPath for * and ** in one path: trying each place of the one
// for each of the other would take too long. on are the places in p that fit
// what was read of the path.
func inPathOf2(p, path string) bool {
	on, next := make([]bool, len(p)+1), make([]bool, len(p)+1)
	on[0] = true
	for i := 0; ; i++ {
		clear(next)
		for j := 0; j <= len(p); j++ {
			switch {
			case !on[j]:
			case j == len(p):
				if i == len(path) || path[i] == '/' {
					return true
				}
			case p[j] == '*':
				k := j + 1
				if k < len(p) && p[k] == '*' {
					k++
				}
				if k == len(p) {
					return true
				}
				on[k] = true
				if i < len(path) && (k == j+2 || path[i] != '/') {
					next[j] = true
				}
			case i < len(path) && p[j] == path[i]:
				next[j+1] = true
			}
		}
		if i == len(path) {
			return false
		}
		on, next = next, on
	}
}

// Value is what a fact is, or what it is compared with.
type Value struct {
	Kind Kind
	Text string
	Num  float64 // also Bool, Long (seconds), Speed (bytes a second), Time (minutes)
	List []Value
	// Range: Num to To.
	Range bool
	To    float64
	// Fold: capital letters do not count when a fact with this text is compared.
	Fold bool
	re   *regexp.Regexp
}

// Regexp of a /regular expression/; nil: it is a plain value.
func (v Value) Regexp() *regexp.Regexp { return v.re }

// Yes is a Bool.
func Yes(b bool) Value {
	if b {
		return Value{Kind: Bool, Num: 1}
	}
	return Value{Kind: Bool}
}

var (
	speedRe = regexp.MustCompile(`^([0-9]+)(KB|MB|Kbit|Mbit)$`)
	longRe  = regexp.MustCompile(`^([0-9]+)(ms|s|m|h|d)$`)
	timeRe  = regexp.MustCompile(`^([01][0-9]|2[0-3]):([0-5][0-9])$`)
)

func (c *checker) value(n *Node, words []string) (Value, error) {
	switch n.Op {
	case OpCalc:
		return Value{}, errAt(n.tok, "what goes here has to be known when saving. To compare two that change, write their difference on the left, as in $a - $b > 0")
	case OpCall:
		return Value{}, isAnswer(n)
	case opLife:
		v, err := c.value(n.Kids[0], nil)
		return Value{Kind: Life, Text: n.Text, Num: v.Num}, err
	case OpText:
		if n.Fills {
			return Value{}, errAt(n.tok, "this has to be known when saving: a var or a part of the request goes only in what an action writes")
		}
		return Value{Kind: Text, Text: n.Text}, nil
	case OpRegex:
		flags := ""
		if n.Fold {
			flags = "(?i)"
		}
		re, err := c.regex(flags, n.Text, n.tok)
		if err != nil {
			return Value{}, err
		}
		return Value{Kind: Text, Text: n.Text, re: re}, nil
	case OpList:
		v := Value{}
		for _, k := range n.Kids {
			x, err := c.value(k, words)
			if err != nil {
				return v, err
			}
			if len(v.List) > 0 && v.List[0].Kind != x.Kind || x.List != nil {
				return v, errAt(k.tok, "a list has values of one kind")
			}
			v.List, v.Kind = append(v.List, x), x.Kind
		}
		if v.List == nil {
			return v, errAt(n.tok, "this list is empty")
		}
		return v, nil
	case OpWord, OpFact:
		if len(n.Args) == 0 {
			return c.wordValue(n, words)
		}
	}
	return Value{}, errAt(n.tok, "a value goes here: a number, a word, or a text in quotation marks")
}

func (c *checker) wordValue(n *Node, words []string) (Value, error) {
	s := n.Text
	if a, b, ok := strings.Cut(s, ".."); ok {
		x, err := c.wordValue(&Node{Text: a, tok: n.tok}, nil)
		y, err2 := c.wordValue(&Node{Text: b, tok: n.tok}, nil)
		if err != nil || err2 != nil || x.Kind != y.Kind || x.Kind == Word || x.Kind == Bool {
			return x, errAt(n.tok, "a range has two numbers or times, as in 400..499 or 22:00..07:00")
		}
		x.Range, x.To = true, y.Num
		return x, nil
	}
	if v, err := strconv.ParseFloat(s, 64); err == nil && (s[0] >= '0' && s[0] <= '9' || !c.old && len(s) > 1 && s[0] == '-' && s[1] >= '0' && s[1] <= '9') {
		return Value{Kind: Number, Num: v}, nil
	}
	if m := timeRe.FindStringSubmatch(s); m != nil {
		h, _ := strconv.Atoi(m[1])
		mi, _ := strconv.Atoi(m[2])
		return Value{Kind: Time, Num: float64(h*60 + mi)}, nil
	}
	if m := longRe.FindStringSubmatch(s); m != nil {
		x, _ := strconv.ParseFloat(m[1], 64)
		unit := map[string]time.Duration{"ms": time.Millisecond, "s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}[m[2]]
		return Value{Kind: Long, Num: x * unit.Seconds()}, nil
	}
	if m := speedRe.FindStringSubmatch(s); m != nil {
		x, _ := strconv.ParseFloat(m[1], 64)
		return Value{Kind: Speed, Num: x * map[string]float64{"KB": 1e3, "MB": 1e6, "Kbit": 125, "Mbit": 125e3}[m[2]]}, nil
	}
	switch s {
	case "true", "false":
		return Yes(s == "true"), nil
	case "forever":
		return Value{Kind: Long, Num: -1}, nil
	}
	if words != nil && !slices.Contains(words, s) {
		return Value{}, errAt(n.tok, "%q is none of %s", s, strings.Join(words, ", "))
	}
	return Value{Kind: Word, Text: s}, nil
}
