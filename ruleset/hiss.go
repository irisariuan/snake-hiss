package ruleset

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
)

// A policy whose rules are written in Hiss, version 2 of the language, answers
// here what one of version 1 does in Match, so that whoever asks need not know
// which one it has. They remember in the same Sessions.
//
//	           Match, Looked, RefusesLookup, ...
//	          ┌──────────────┴──────────────┐
//	version 1: match.Set, steps    Hiss: program (hiss.Set)
//	          └──────────────┬──────────────┘
//	                      Sessions

// program are the rules of a policy in Hiss.
type program struct {
	srcs     []string // the texts that set was joined from
	switches []Switch // see Switches
	set      *hiss.Set
	about    *hiss.About
	asns     map[string]*Prefixes // by "AS13335"; nil: not known yet
	// steps has the rules that remember (for:) by their key, and lasts them.
	steps      steps
	keys       map[*hiss.Rule]string
	lasts      map[string][]*hiss.Rule
	extensions []string
	shares     []string
	dns        bool      // a rule refuses lookups
	lookups    bool      // a rule starts with a lookup
	minutes    []int     // of the day, at which a rule starts
	all        *hiss.All // see AllTraffic
}

// whom are the facts that say who connects.
var whom = []string{"app", "device", "group"}

// CompileHiss compiles the rules of a policy in Hiss. With errs some of its
// lines are left out: such a text is not to be used, as one of them may be what
// blocks a site or leaves it out.
func CompileHiss(text string, asn ASNPrefixes) (d *Rules, errs []error) {
	return CompileHissAll([]string{text}, asn)
}

// CompileHissAll is CompileHiss for a policy that uses rule lists: the texts are
// its own rules and those of each list, and decide together (hiss.Join).
func CompileHissAll(texts []string, asn ASNPrefixes) (d *Rules, errs []error) {
	return CompileHissWith(texts, asn, nil)
}

// CompileHissWith is CompileHissAll for a device that has these extensions. What is
// wrong with the names of theirs is in Set().OnSave. nil: what a rule asks their
// functions has no answer.
func CompileHissWith(texts []string, asn ASNPrefixes, have hiss.Extensions) (d *Rules, errs []error) {
	return CompileHissLists(texts, nil, asn, have)
}

// CompileHissLists is CompileHissWith for a policy whose text can say where a rule list
// counts. names are those of the lists that each text is from, none for the first
// (hiss.JoinLists). nil: the text names none, else that is an error.
func CompileHissLists(texts []string, names [][]string, asn ASNPrefixes, have hiss.Extensions) (d *Rules, errs []error) {
	var sets []*hiss.Set
	for _, text := range texts {
		set, bad := hiss.CompileWith(text, hiss.Connections, have)
		sets, errs = append(sets, set), append(errs, bad...)
	}
	var set *hiss.Set
	var err error
	if names == nil {
		set, err = hiss.Join(sets...)
	} else {
		set, err = hiss.JoinLists(names, sets...)
	}
	if err != nil {
		errs = append(errs, err)
	}
	return compiled(set, texts, asn), errs
}

// TimedOf has only the rules of a set that the clock starts (Due, Clock). texts are those
// that it is from. nil: there are none.
func TimedOf(set *hiss.Set, texts []string) *Rules {
	var rules []*hiss.Rule
	for _, r := range set.Rules {
		if r.Trigger == "time" {
			rules = append(rules, r)
		}
	}
	if len(rules) == 0 {
		return nil
	}
	return compiled(set.Having(rules), texts, nil)
}

// SettersOf has only the rules of a set that give variables their values when a device looks
// a site up or connects with it, and those that leave sites out (LookedUp, Holds). texts are
// those that it is from. nil: there are no variables, and nothing that ends connections.
func SettersOf(set *hiss.Set, texts []string) *Rules {
	if len(set.Vars) == 0 && !slices.ContainsFunc(set.Rules, func(r *hiss.Rule) bool { return r.Does("cut") != nil }) {
		return nil
	}
	var rules []*hiss.Rule
	for _, r := range set.Rules {
		if r.Out || r.Trigger != "time" && counts(r) || r.Excludes() && set.Contested() {
			rules = append(rules, r)
		}
	}
	return compiled(set.Having(rules), texts, nil)
}

// LookedUp tells rules in Hiss that a device looks these names up, for a router: it does not
// see which name a connection is for, so what a rule sets for a connection it sets then, and
// after what a rule sets on lookup(...). set: a variable may have another value now.
func (d *Rules) LookedUp(s *Sessions, policy int, device string, names []string, facts func(fact string, in map[string]*hiss.Node) (hiss.Value, bool)) (set bool) {
	if d == nil || d.hiss == nil || len(names) == 0 {
		return false
	}
	p := d.hiss
	first := false
	for _, on := range []string{"lookup", "connect"} {
		a := p.ask(policy, Flow{Device: device, Names: names, Sessions: s, Facts: facts})
		left, _, fit := a.leaves(names)
		if left {
			return set
		}
		a.c.Trigger, a.c.Outs = on, fit
		x := p.set.Decide(&a.c)
		steps := p.set.Steps(&x)
		values := p.values(a, steps)
		cut := cuts(steps)
		if len(values) == 0 && !cut {
			continue
		}
		if !first && !s.firstLook(policy, device, names[0]) {
			return false // for the other kind of address
		}
		first = true
		if len(values) > 0 {
			p.give(a, values)
			set = true
		}
		if cut {
			p.end(a, steps)
		}
	}
	return set
}

// Holds reports whether a condition on variables (convert.Conditions) fits for a device now.
func (d *Rules) Holds(s *Sessions, policy int, device string, n *hiss.Node) bool {
	if d == nil || d.hiss == nil {
		return false
	}
	a := d.hiss.ask(policy, Flow{Device: device, Sessions: s})
	return d.hiss.set.Fits(&hiss.Rule{Target: n}, &a.c) == hiss.YesSure
}

func compiled(set *hiss.Set, texts []string, asn ASNPrefixes) (d *Rules) {
	p := &program{srcs: texts, set: set, asns: map[string]*Prefixes{}, keys: map[*hiss.Rule]string{}, lasts: map[string][]*hiss.Rule{}, steps: steps{rules: map[string]bool{}}}
	p.about = p.set.About(whom...)
	d = Compile("", nil, nil, nil, nil)
	d.hiss = p
	p.set.Walk(func(n *hiss.Node) {
		switch {
		case n.Op == hiss.OpNet:
			if _, had := p.asns[n.Text]; had {
				break
			}
			p.asns[n.Text] = nil
			if num, err := strconv.Atoi(n.Text[2:]); err == nil {
				d.asns = append(d.asns, num)
				if asn != nil {
					p.asns[n.Text] = asn(num)
				}
				if p.asns[n.Text] == nil {
					d.noList = append(d.noList, num)
				}
			}
		case n.Op == hiss.OpFact && n.Text == "extension":
			if name := n.Args[0].Value.Value().Text; !slices.Contains(p.extensions, name) {
				p.extensions = append(p.extensions, name)
			}
		}
	})
	for _, u := range p.set.Uses {
		if !slices.ContainsFunc(p.extensions, func(name string) bool { return match.ExtensionKey(name) == match.ExtensionKey(u.Extension) }) {
			p.extensions = append(p.extensions, u.Extension)
		}
	}
	for _, r := range p.set.Rules {
		d.routes = d.routes || r.Does("route") != nil || r.Does("redirect") != nil
		p.lookups = p.lookups || r.Trigger == "lookup"
		if r.Trigger == "time" && !slices.Contains(p.minutes, r.Minute) {
			p.minutes = append(p.minutes, r.Minute)
		}
		for _, do := range r.Do {
			if do.Name == "set" {
				continue
			}
			if do.Arg("for") != nil {
				k := p.key(r)
				p.keys[r], p.steps.rules[k] = k, true
				p.lasts[k] = append(p.lasts[k], r)
			}
			p.dns = p.dns || yes(do.Arg("dns"))
			p.steps.reverse = p.steps.reverse || yes(do.Arg("reverse_dns"))
			for _, s := range shared(do) {
				if s != match.ShareGlobal && !slices.Contains(p.shares, s) {
					p.shares = append(p.shares, s)
				}
			}
		}
	}
	p.switches = switches(p.set)
	d.steps.reverse, d.steps.rules = p.steps.reverse, p.steps.rules
	d.shares = len(p.shares) > 0
	return d
}

// Hiss: the rules are written in version 2 of the language.
func (d *Rules) Hiss() bool { return d.hiss != nil }

// Set are the rules in Hiss, for what else goes by them, as the policy's MITM tab;
// nil: they are in version 1.
func (d *Rules) Set() *hiss.Set {
	if d.hiss == nil {
		return nil
	}
	return d.hiss.set
}

// Cuts reports whether the rules can end connections that are open (Answer.Cuts).
func (d *Rules) Cuts() bool { return d.hiss != nil && d.hiss.set.Cuts() }

// Ends reports whether a rule ends connections once, with cut(...) (Sessions.Cut).
func (d *Rules) Ends() bool {
	return d.hiss != nil && slices.ContainsFunc(d.hiss.set.Rules, func(r *hiss.Rule) bool { return r.Does("cut") != nil })
}

// About says whether rules in Hiss can do something for who opens the flow, and
// whether one takes all that it opens, as app("curl") alone does. Only f.Facts
// is looked at.
func (d *Rules) About(f Flow) (some, whole bool) {
	return d.hiss.about.Ask(func(fact string, in map[string]*hiss.Node) (hiss.Value, bool) {
		if f.Facts == nil {
			return hiss.Value{}, false
		}
		return f.Facts(fact, in)
	})
}

// AllTraffic are these rules for a policy that takes all traffic besides what they take,
// where lines like app("Slack") say whose (hiss.Set.AllTraffic). It is for a policy whose
// text is in version 2.2 or a later one. used: the policy's other rules count too.
func (d *Rules) AllTraffic(used bool) *Rules {
	if d.hiss == nil {
		return d
	}
	p := d.hiss
	set, all := p.set.AllTraffic(used, whom...)
	out := compiled(set, p.srcs, func(asn int) *Prefixes { return p.asns["AS"+strconv.Itoa(asn)] })
	out.hiss.all = all
	return out
}

// TakesAll says whether all traffic of who opens the flow is taken, and whether a line names
// them for that. Only f.Facts is looked at. Without AllTraffic it is that of everybody.
func (d *Rules) TakesAll(f Flow) (sure hiss.Sure, named bool) {
	if d.hiss == nil || d.hiss.all == nil {
		return hiss.YesSure, false
	}
	return d.hiss.all.Of(func(fact string, in map[string]*hiss.Node) (hiss.Value, bool) {
		if f.Facts == nil {
			return hiss.Value{}, false
		}
		return f.Facts(fact, in)
	})
}

func yes(n *hiss.Node) bool { return n != nil && n.Value().Num != 0 }

func shared(do *hiss.Do) (out []string) {
	n := do.Arg("share")
	if n == nil {
		return nil
	}
	v := n.Value()
	if v.List == nil {
		v.List = []hiss.Value{v}
	}
	for _, x := range v.List {
		if s := x.String(); strings.EqualFold(s, match.ShareGlobal) {
			out = append(out, match.ShareGlobal)
		} else {
			out = append(out, s)
		}
	}
	return out
}

// text is the rule as it stands in the rules, without the lines around it.
func (p *program) text(r *hiss.Rule) string {
	src := p.srcs[r.Part]
	return strings.Join(strings.Fields(src[r.Pos:min(r.End, len(src))]), " ")
}

// asked is one time that the rules are asked.
type asked struct {
	*program
	f      Flow
	policy int
	c      hiss.Case
	vars   map[string]hiss.Value
	open   map[*hiss.Node]bool // connected(...)
	port   int                 // where the redirect leads that was decided on; 0: as it is
	now    time.Time
	// needs is the first extension without an answer, failed that one gave none
	// or failed. With maybe such a one is not known; else it said nothing.
	needs  string
	failed bool
	maybe  bool
}

func (p *program) ask(policy int, f Flow) *asked {
	a := &asked{program: p, f: f, policy: policy, open: map[*hiss.Node]bool{}, now: time.Now(), maybe: true}
	if f.Sessions != nil {
		a.now = f.Sessions.Now()
		if len(p.set.Vars) > 0 {
			a.vars = f.Sessions.varsOf(varKey{policy: policy, device: f.Device}, p.set)
		}
	}
	// A network whose list is not there has no address, for all but the lines
	// with ! (leaves).
	a.c = hiss.Case{Names: f.Names, Addr: f.Dst, NoAddr: true, NoOuts: true, Ask: a.fact, Network: func(as string, ip netip.Addr) (bool, bool) {
		list := p.asns[as]
		return list != nil && list.Contains(ip), true
	}, Var: func(name string) (hiss.Value, bool) {
		v, ok := a.vars[name]
		return v, ok
	}}
	a.c.Call, a.c.Silent = a.call, a.silent
	return a
}

// call tells the answer of a function of an extension.
func (a *asked) call(q *hiss.Call) (v hiss.Value, ok bool) {
	if a.f.NoSteps {
		return v, false
	}
	t, _ := a.f.Extensions.answer(q)
	a.failed = a.failed || t.Failed
	return t.Value, !t.Failed && !t.Watches
}

// silent: the extension only watches, or what it does not answer will not be known.
func (a *asked) silent(q *hiss.Call) bool {
	if a.f.NoSteps {
		return false
	}
	t, _ := a.f.Extensions.answer(q)
	return t.Watches || t.Failed && !a.maybe
}

// waits goes through the questions to functions on which it hangs whether the rule
// fits, by any way that leads to it (look, leaves), until f says false.
func (a *asked) waits(r *hiss.Rule, f func(q *hiss.Call) bool) {
	c := a.c
	if r.Out {
		c = a.outs()
	}
	c.Names = a.f.Names
	on := true
	each := func() {
		if on {
			a.set.EachWait(r, &c, func(q *hiss.Call) bool { on = f(q); return on })
		}
	}
	each()
	if a.f.Lead.IsValid() && !r.Out {
		addr, ask := c.Addr, c.Ask
		a.led(&c)
		each()
		c.Addr, c.Ask = addr, ask
	}
	if len(a.f.Names) == 0 && len(a.f.Reverse) > 0 && a.steps.reverse {
		c.Names = a.f.Reverse
		each()
	}
}

// asks is the first question whose answer could change the decision; nil: none.
func (a *asked) asks(open []*hiss.Rule, v *view) (out *hiss.Call) {
	for _, r := range open {
		if !a.matters(r, v) {
			continue
		}
		a.waits(r, func(q *hiss.Call) bool {
			if _, asked := a.f.Extensions.answer(q); !asked {
				out = q
			}
			return out == nil
		})
		if out != nil {
			return out
		}
	}
	return nil
}

func (a *asked) fact(fact string, in map[string]*hiss.Node) (v hiss.Value, ok bool) {
	switch fact {
	case "connected":
		if a.f.Lookup || a.f.NoSteps {
			return v, false
		}
		site := in["to"]
		on, had := a.open[site]
		if !had {
			on = a.f.Sessions != nil && a.f.Sessions.connected(a.f.Device, site.Site)
			a.open[site] = on
		}
		return hiss.Yes(on), true
	case "extension":
		if a.f.NoSteps {
			return v, false
		}
		name := in["name"].Value().Text
		x, answered := a.f.Extensions.get(name)
		if !answered && a.needs == "" {
			a.needs = name
		}
		if !answered || x.Failed {
			a.failed = true
			return v, !a.maybe
		}
		for _, s := range []struct {
			on   bool
			word string
		}{{x.Block, "block"}, {x.Yes, "yes"}, {x.Word != "", x.Word}} {
			if s.on {
				v.Kind = hiss.Text
				v.List = append(v.List, hiss.Value{Kind: hiss.Text, Text: s.word, Fold: true})
			}
		}
		return v, true
	case "time", "weekday", "night_of":
		return clock(a.now, fact)
	}
	if a.f.Facts == nil || a.f.Lookup && (fact == "port" || fact == "protocol") {
		return v, false
	}
	return a.f.Facts(fact, in)
}

// leaves asks the lines with !. As they open a way, one counts only if it is
// certain with the address, the list of a network or an extension as something
// not known, where the other rules take that for a no: !not 10.0.0.0/8 leaves no
// lookup out.
//
// fit are those that fit, where a rule could come before them (Case.Outs).
func (a *asked) leaves(names []string) (left bool, open, fit []*hiss.Rule) {
	c := a.outs()
	c.Names = names
	one, open, fit := a.set.LeavesOut(&c)
	return one != nil, open, fit
}

// outs is the case for the lines with !.
func (a *asked) outs() hiss.Case {
	c := a.c
	c.NoAddr = false
	c.Network = func(as string, ip netip.Addr) (bool, bool) {
		list := a.asns[as]
		return list != nil && list.Contains(ip), list != nil
	}
	return c
}

// led has c ask for what the redirect leads to: its address, and its port.
func (a *asked) led(c *hiss.Case) {
	c.Addr = a.f.Lead
	if ask := c.Ask; a.port > 0 {
		c.Ask = func(fact string, in map[string]*hiss.Node) (hiss.Value, bool) {
			if fact == "port" {
				return hiss.Value{Kind: hiss.Number, Num: float64(a.port)}, true
			}
			return ask(fact, in)
		}
	}
}

// view is what the rules say of a flow, by all that it can be asked of.
type view struct {
	d hiss.Decision
	// lead is the same for the address that a redirect leads to: what refuses
	// addresses goes by that one.
	lead hiss.Decision
	// open are the rules that could fit once more is known, of all of these.
	open []*hiss.Rule
	f    Flow
}

func (p *program) look(a *asked, f Flow) (v view) {
	v.d, v.f = p.set.Decide(&a.c), f
	v.open = v.d.Open
	if f.NoSteps {
		return v
	}
	if len(f.Names) == 0 && len(f.Reverse) > 0 && p.steps.reverse {
		p.reverse(a, &v)
	}
	if f.Lead.IsValid() && !f.PastDrops && v.d.Left == nil {
		c := a.c
		c.Outs, c.CouldLeave = nil, nil // they are for where the connection was to go
		if a.port = 0; v.d.One != nil && v.d.One.Does("redirect") != nil {
			_, a.port = v.d.One.Does("redirect").Leads()
		}
		a.led(&c)
		v.lead = p.set.Decide(&c)
		for _, r := range v.lead.Open {
			if what(r) == "drop" {
				v.open = append(v.open, r)
			}
		}
	}
	return v
}

// match is Match.
func (p *program) match(policy int, f Flow) Answer {
	a := p.ask(policy, f)
	left, outs, fit := a.leaves(f.Names)
	if left {
		p.past(a)
		return Answer{What: Leave}
	}
	a.c.Outs, a.c.CouldLeave = fit, outs
	if f.PastDrops {
		a.c.Without = "drop"
	}
	v := p.look(a, f)
	if f.NoSteps {
		if v.d.Left != nil {
			return Answer{What: Leave}
		}
		return p.decided(&v.d)
	}
	open := append(outs, v.open...)
	var stop *hiss.Rule // blocks, as an extension with on_fail: drop failed
	if a.failed {
		// A route for the address that a redirect leads to can come before its drop.
		ask := append(slices.Clone(open), v.lead.Waiting()...)
		if a.needs != "" && slices.ContainsFunc(ask, func(r *hiss.Rule) bool { return a.matters(r, &v) }) {
			f.Extensions.note(a.needs)
		} else if q := a.asks(ask, &v); q != nil && f.Extensions != nil && f.Extensions.call == nil {
			f.Extensions.call = q
		}
		if i := slices.IndexFunc(open, func(r *hiss.Rule) bool { return a.drops(r, &v) }); i >= 0 {
			stop = open[i]
		}
		b := *a
		b.maybe = false
		b.c.Ask, b.c.Call, b.c.Silent, b.c.Names = b.fact, b.call, b.silent, f.Names
		a = &b
		_, a.c.CouldLeave, _ = a.leaves(f.Names)
		v = p.look(a, f)
	}
	d := &v.d
	f = v.f

	out := p.unsure(a, &v, open, stop)
	switch {
	case out.What != None || v.d.Left != nil && out.Unsure != "":
	case v.d.Left != nil:
		out = Answer{What: Leave}
	default:
		unsure := out.Unsure
		if out = p.decided(d); out.What == None {
			out.Unsure = unsure
		}
	}
	sure := p.sure(a, d, open)
	if !f.Lookup && out.What != Leave {
		out = p.remember(a, d, f, out, sure)
	}
	out.Cuts = out.Cuts && sure
	if f.Opening && f.Sessions != nil {
		if p.do(a, p.set.Steps(d)); d.Left != nil && d.Left.Stops() == "" {
			p.past(a)
		}
		f.Sessions.Changed()
	}
	return out
}

// past does what counts for a connection that is left out.
func (p *program) past(a *asked) {
	if a.f.Opening && a.f.Sessions != nil {
		if steps := p.set.Past(&a.c); len(steps) > 0 {
			p.do(a, steps)
			a.f.Sessions.Changed()
		}
	}
}

// sure: none of these rules, of which it is not known whether they fit, can change what was
// decided. Only then does a drop end what is open.
func (p *program) sure(a *asked, d *hiss.Decision, open []*hiss.Rule) bool {
	return d.Sure() && !slices.ContainsFunc(open, func(r *hiss.Rule) bool { return p.set.CouldChange(r, d, &a.c) })
}

// matters: what an extension says about r could change the decision. Nothing is
// asked of a script when the answer is certain without it.
func (a *asked) matters(r *hiss.Rule, v *view) bool {
	if v.d.Left != nil { // only what it does not stop
		return v.d.Left.Stops() != "" && counts(r) || slices.Contains(v.d.Waiting(), r)
	}
	return r.Out || counts(r) || v.d.One == nil || slices.Contains(v.d.Waiting(), r) || slices.Contains(v.lead.Waiting(), r) ||
		a.keys[r] != "" && what(r) == what(v.d.One) // it says the same, and is kept (for:)
}

// counts: r does something whatever else fits.
func counts(r *hiss.Rule) bool { return r.Does("set") != nil || r.Does("cut") != nil }

// what r does with the connection itself.
func what(r *hiss.Rule) string {
	if r != nil {
		for _, d := range r.Do {
			if d.Name != "set" && d.Name != "cut" {
				return d.Name
			}
		}
	}
	return ""
}

// decided is what a decision says. Where a list and the policy say different things and
// nothing tells which counts, the connection is blocked.
func (p *program) decided(d *hiss.Decision) Answer {
	if d.Against != nil {
		return Answer{What: Drop, Rule: p.text(d.One), Against: p.text(d.Against), Cuts: d.Cuts()}
	}
	out := p.answer(d.One)
	if out.What == Drop {
		out.DropType, out.Cuts = typeOf(d.Arg("reply")), d.Cuts() && d.Sure()
	}
	return out
}

func (p *program) answer(r *hiss.Rule) Answer {
	switch what(r) {
	case "drop":
		return Answer{What: Drop, Rule: p.text(r), DropType: dropType(r)}
	case "redirect":
		to, port := r.Does("redirect").Leads()
		return Answer{What: Route, Rule: p.text(r), To: to[0], Port: port, others: strings.Join(to[1:], " ")}
	case "route":
		return Answer{What: Route, Rule: p.text(r)}
	}
	return Answer{}
}

func dropType(r *hiss.Rule) string { return typeOf(r.Does("drop").Arg("reply")) }

func typeOf(n *hiss.Node) string {
	if n != nil {
		if n.Value().Text == "pretend" {
			return match.TypePretend
		}
		return match.TypeReject
	}
	return ""
}

// blocks is the rule that blocks, or that could once more is known; nil: none.
func blocks(d *hiss.Decision) *hiss.Rule {
	if what(d.One) == "drop" {
		return d.One
	}
	for _, r := range d.Waiting() {
		if what(r) == "drop" {
			return r
		}
	}
	return nil
}

// unsure is what follows from what is not known. An extension that failed says
// nothing, and what it could have said is told (Unsure), as in version 1. For all
// else a rule that blocks counts while it could still fit: what is not known
// never opens a way. open are the rules that could fit if the extensions that
// failed had said something, those with ! too.
func (p *program) unsure(a *asked, v *view, open []*hiss.Rule, stop *hiss.Rule) (out Answer) {
	d, f := &v.d, v.f
	if what(d.One) == "drop" {
		return out
	}
	if stop != nil && !f.PastDrops {
		return Answer{What: Drop, Rule: p.text(stop)}
	}
	if !f.Lookup { // blocking is for connections
		if r := cmp.Or(blocks(d), blocks(&v.lead)); r != nil {
			return p.answer(r)
		}
	}
	if d.One != nil {
		return out
	}
	if f.Lookup {
		if r := p.leads(a, d, f); r != nil {
			out = p.answer(r)
			out.To, out.Port, out.others = "", 0, "" // not known yet
			return out
		}
	}
	for _, r := range open {
		if d.Stopped(r) {
			continue
		}
		if w := what(r); !r.Out && w != "" && w != "drop" {
			out.Unsure = p.text(r)
			break
		}
	}
	return out
}

// leads is a rule by which connections to the name could go. The name is asked
// for there, whatever the conditions say of them: they are not there yet, and a
// route that is kept (for:) outlasts its condition.
func (p *program) leads(a *asked, d *hiss.Decision, f Flow) *hiss.Rule {
	if len(f.Names) == 0 {
		return nil
	}
	named := func(r *hiss.Rule) bool {
		return slices.ContainsFunc(f.Names, r.Names) && (d.Left == nil || slices.Contains(d.Waiting(), r))
	}
	for _, r := range d.Open {
		if w := what(r); w != "" && w != "drop" && named(r) {
			return r
		}
	}
	if len(p.steps.rules) == 0 {
		return nil
	}
	c := a.whom(f.Names)
	for _, r := range p.set.Could(&c, "route") {
		if r.Does("route").Arg("for") != nil && named(r) {
			return r
		}
	}
	return nil
}

// whom is a case in which only the names are known and who connects.
func (a *asked) whom(names []string) hiss.Case {
	return hiss.Case{Names: names, NoVars: true, Ask: func(fact string, in map[string]*hiss.Node) (hiss.Value, bool) {
		if !slices.Contains(whom, fact) {
			return hiss.Value{}, false
		}
		return a.fact(fact, in)
	}}
}

// drops: the rule asks an extension that failed, with on_fail: drop.
func (a *asked) drops(r *hiss.Rule, v *view) (out bool) {
	if a.matters(r, v) { // else nobody asked
		if a.dropsIn(r.Target) {
			return true
		}
		a.waits(r, func(q *hiss.Call) bool {
			t, _ := a.f.Extensions.answer(q)
			out = q.Drop && t.Failed
			return !out
		})
	}
	return out
}

func (a *asked) dropsIn(n *hiss.Node) bool {
	if n.Op == hiss.OpFact && n.Text == "extension" {
		for _, x := range n.Args {
			if x.Name == "on_fail" && x.Value.Value().Text == "drop" {
				said, answered := a.f.Extensions.get(n.Args[0].Value.Value().Text)
				return !answered || said.Failed
			}
		}
	}
	return slices.ContainsFunc(n.Kids, a.dropsIn)
}

// reverse adds what the names say that the address itself has. They count for a
// line that leaves out and for rules with reverse_dns.
func (p *program) reverse(a *asked, v *view) {
	left, outs, fit := a.leaves(v.f.Reverse)
	if left {
		v.f.Reverse, v.f.leftOut = nil, true
		return
	}
	fit = append(fit, a.c.Outs...) // these are for the address
	v.open = append(v.open, outs...)
	if v.d.One != nil {
		return
	}
	defer func() {
		if !v.f.reverse && len(fit) > 0 {
			v.f.Reverse, v.f.leftOut = nil, true
		}
	}()
	c := a.c
	c.Names = v.f.Reverse
	fitting := p.set.Fitting(&c, "route")
	for _, r := range p.set.Could(&c, "route") {
		if r.Trigger != "connect" || !yes(r.Does("route").Arg("reverse_dns")) || slices.ContainsFunc(fit, func(o *hiss.Rule) bool { return p.set.Over(o, r) > 0 }) {
			continue
		}
		if !slices.Contains(fitting, r) {
			v.open = append(v.open, r)
			continue
		}
		v.d.Left, v.d.One, v.d.With, v.f.reverse = nil, r, []*hiss.Rule{r}, true
		v.f.Names, a.c = v.f.Reverse, c
		return
	}
}

// strength is the order in which actions count.
func strength(a Answer) int {
	switch {
	case a.What == Drop:
		return 0
	case a.To != "":
		return 1
	case a.What == Route:
		return 2
	}
	return 3
}

// remember joins what the rules say now with what they said before for as long
// as for: tells, and keeps it when the connection is opened.
func (p *program) remember(a *asked, d *hiss.Decision, f Flow, now Answer, sure bool) Answer {
	s := f.Sessions
	if s == nil || len(p.steps.rules) == 0 || !f.Dst.IsValid() {
		return now
	}
	// The rules are asked before Sessions are locked.
	fits := p.stillFit(a, f)
	var acts []action
	if f.Opening && now.What != None && d.One != nil && now.Rule == p.text(d.One) {
		acts = p.lasting(a, d)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	k, id, x, had := s.before(a.policy, f, fits, p.weigh)
	before := Answer{}
	if had {
		before = Answer{What: Route, Rule: ShownRule(x.rule)}
		if x.drop {
			before.What, before.DropType, before.Cuts = Drop, x.dropType, !x.keeps && slices.ContainsFunc(p.lasts[x.rule], (*hiss.Rule).Cuts)
		}
	}
	stronger := strength(before) < strength(now)
	if had && now.What != None {
		n := 0
		if now.What == Drop { // as it is not known whether it is to be blocked
			n = hiss.MaxPriority + 1
		}
		if d.One != nil && now.Rule == p.text(d.One) {
			n, _ = p.set.Weight(d.One)
		}
		if was := p.weigh(x); was != n {
			stronger = was > n
		}
	}
	if had && f.Opening && x.renews() && (stronger || before.What == now.What) {
		x.used = s.Now()
		s.m[k][id] = x
	}
	if stronger {
		return before
	}
	for _, act := range acts {
		act.reverse, act.keeps = f.reverse, act.keeps || !sure
		s.keep(p, a.policy, f, act, fits)
	}
	return now
}

// weigh is what prioritize says of the rule of a session.
func (p *program) weigh(x session) int {
	rules := p.lasts[x.rule]
	if len(rules) == 0 {
		return 0
	}
	n := -hiss.MaxPriority
	for _, r := range rules {
		was, _ := p.set.Weight(r)
		n = max(n, was)
	}
	return n
}

// before is the strongest thing that a rule in Hiss said before of the flow and
// that still counts: by prioritize, then a drop, then the latest. s.mu is held.
func (s *Sessions) before(policy int, f Flow, fits func(x session) bool, weigh func(x session) int) (at devAddr, by site, best session, ok bool) {
	addr := f.Dst.Unmap()
	look := func(k devAddr, id site, x session) {
		switch {
		case id.policy != policy || f.leftOut && x.reverse || !fits(x) || !s.alive(k, x):
		case len(f.Names) > 0 && !s.ByAddress && x.name != f.Names[0]:
		// Which site is not known: what other devices found out does not say it.
		case len(f.Names) == 0 && !s.ByAddress && x.by != "" && x.by != f.Device:
		case ok && weigh(x) != weigh(best):
			if weigh(x) > weigh(best) {
				at, by, best = k, id, x
			}
		case ok && (best.drop && !x.drop || best.drop == x.drop && !x.at.After(best.at)):
		default:
			at, by, best, ok = k, id, x, true
		}
	}
	for _, k := range [2]devAddr{{f.Device, addr}, {everyone, addr}} {
		for id, x := range s.m[k] {
			look(k, id, x)
		}
	}
	s.eachShared(devAddr{f.Device, addr}, nil, look)
	return at, by, best, ok
}

// keep keeps what a rule in Hiss decided for the flow. Each rule has a session of
// its own, so that one for an app does not end what another says of others. With
// ByAddress there is only one: a drop takes the place of a route, else one that is for
// others stays while it lasts. s.mu is held.
func (s *Sessions) keep(p *program, policy int, f Flow, act action, fits func(x session) bool) {
	id := s.siteOf(policy, f.Names, act.rule)
	for _, k := range [2]devAddr{{f.Device, f.Dst.Unmap()}, {everyone, f.Dst.Unmap()}} {
		if k.device == everyone && (s.ByAddress || !slices.Contains(act.opts.Share, match.ShareGlobal)) {
			continue
		}
		var cur *session
		if x, had := s.m[k][id]; had && s.alive(k, x) {
			if !fits(x) && p.steps.rules[x.rule] && (x.drop || !act.drop) {
				continue
			}
			x, _ = s.seen(k, x)
			cur = &x
		}
		name := ""
		if len(f.Names) > 0 {
			name = f.Names[0]
		}
		s.put(k, id, *act.apply(s, cur, name, f.Device, s.Now()))
	}
}

// siteOf is site for a rule, which counts by itself in Hiss.
func (s *Sessions) siteOf(policy int, names []string, rule string) site {
	name := ""
	if len(names) > 0 {
		name = names[0]
	}
	id := s.site(policy, name)
	if !s.ByAddress && ShownRule(rule) != rule {
		id.rule = rule
	}
	return id
}

// stillFit says which sessions at the flow's address still count for it: those
// whose rule could be for its name and for who opens it. When it has no name,
// that is the one that the session was made for. Whom another device shares its
// session with is for share: to say, not for what the rule asks of a device.
func (p *program) stillFit(a *asked, f Flow) func(x session) bool {
	type kept struct {
		rule, name string
		theirs     bool
	}
	of := func(x session) kept { return kept{x.rule, x.name, x.by != f.Device} }
	fit := map[kept]bool{}
	for _, x := range f.Sessions.at(a.policy, f.Device, f.Dst.Unmap()) {
		k := of(x)
		if _, had := fit[k]; had {
			continue
		}
		names := f.Names
		if len(names) == 0 {
			names = []string{x.name}
		} else if x.name != names[0] && !f.Sessions.ByAddress {
			continue // of another site there, see before
		}
		c := a.whom(names)
		if k.theirs {
			c.Ask = nil
		}
		fit[k] = slices.ContainsFunc(p.lasts[x.rule], func(r *hiss.Rule) bool { return p.set.CouldFit(r, &c) })
	}
	return func(x session) bool { return fit[of(x)] }
}

// at are the policy's sessions for an address: the device's and those that
// others share.
func (s *Sessions) at(policy int, device string, addr netip.Addr) (out []session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	add := func(device string) {
		for id, x := range s.m[devAddr{device, addr}] {
			if id.policy == policy {
				out = append(out, x)
			}
		}
	}
	add(device)
	add(everyone)
	for other := range s.named[addr] {
		if other != device {
			add(other)
		}
	}
	return out
}

// lasting is what is kept for a while of what was decided. In a text in version 2 it is
// what the rule keeps that fits and does the same for the longest time; else each of
// those that count (hiss.Decision.With) keeps its own, the longest last.
func (p *program) lasting(a *asked, d *hiss.Decision) (out []action) {
	w := what(d.One)
	if w != "drop" && w != "route" {
		return nil
	}
	longer := func(x, y action) bool { return y.opts.TTL >= 0 && (x.opts.TTL < 0 || x.opts.TTL > y.opts.TTL) }
	if p.set.OldPolicy() {
		for _, r := range p.set.Fitting(&a.c, w) {
			if x, lasts := p.kept(r, w); lasts && (len(out) == 0 || longer(x, out[0])) {
				out = []action{x}
			}
		}
		return out
	}
	for _, r := range d.With {
		if x, lasts := p.kept(r, w); lasts {
			if x.drop {
				x.opts.Type, x.keeps = typeOf(d.Arg("reply")), !d.Cuts() || !d.Sure()
			}
			out = append(out, x)
		}
	}
	slices.SortStableFunc(out, func(x, y action) int {
		switch {
		case longer(x, y):
			return 1
		case longer(y, x):
			return -1
		}
		return 0
	})
	return out
}

// kept is what is kept of a rule that says for how long.
func (p *program) kept(r *hiss.Rule, w string) (act action, ok bool) {
	do := r.Does(w)
	life, long, ok := r.Lifetime(do)
	if !ok {
		return act, false
	}
	act = action{rule: p.key(r), drop: w == "drop", life: life, opts: match.Opts{TTL: seconds(long), Share: shared(do), OnLookup: r.Trigger == "lookup" && life != hiss.Idle}}
	if act.drop {
		act.opts.Type, act.keeps = dropType(r), !r.Cuts()
	}
	return act, true
}

// seconds is a length of time; below 0: for ever.
func seconds(n float64) time.Duration {
	if n < 0 {
		return match.Forever
	}
	return time.Duration(n * float64(time.Second))
}

// key is the rule's text as sessions have it. The sum behind it is of all that
// the rule says with what stands around it, so that a session ends when a const
// or an if is changed and the line is not.
func (p *program) key(r *hiss.Rule) string {
	if k, ok := p.keys[r]; ok {
		return k
	}
	h := sha256.Sum256([]byte(r.Key()))
	return p.text(r) + keyMark + hex.EncodeToString(h[:6])
}

const keyMark = " # "

// ShownRule is the rule of a session (SavedSession.Rule) as a person wrote it.
func ShownRule(rule string) string {
	if i := len(rule) - len(keyMark) - 12; i > 0 && rule[i:i+len(keyMark)] == keyMark {
		return rule[:i]
	}
	return rule
}

// do gives variables their values. All values are from before.
func (p *program) do(a *asked, steps []hiss.Step) {
	s := a.f.Sessions
	// once: it is not the other half of a lookup that was there already. What the program
	// asks itself gives values, and is no lookup for cut(...).
	once := func(what string) bool {
		return a.c.Trigger != "lookup" || s.firstLook(a.policy, a.f.Device+what, a.f.Names[0])
	}
	if set := p.values(a, steps); len(set) > 0 && s != nil && once("") {
		p.give(a, set)
	}
	if s != nil && !a.f.Again && cuts(steps) && once("\ncut") {
		p.end(a, steps)
	}
}

// Ending are connections that cut(...) ends, once.
type Ending struct {
	Policy int
	// Device is whose they are, and Everyone that of all devices that the policy is for: the
	// clock started it.
	Device   string
	Everyone bool
	// By are the names of the connection or lookup that started the rule. That connection
	// goes on.
	By []string
	// Addr is where it goes, which tells it from others if By is empty.
	Addr netip.Addr
	// Fits reports whether a connection is one of them, by its names and where it goes.
	Fits func(names []string, addr netip.Addr) bool
}

// lateCut is how long after its time the clock still ends connections: what is open after the
// device slept is not what the rule is about.
const lateCut = 2 * time.Minute

// cuts reports whether one of the steps ends open connections.
func cuts(steps []hiss.Step) bool {
	return slices.ContainsFunc(steps, func(st hiss.Step) bool { return st.Do.Name == "cut" })
}

// end tells of what cut(...) ends.
func (p *program) end(a *asked, steps []hiss.Step) {
	s := a.f.Sessions
	if s.Cut == nil {
		return
	}
	e := Ending{Policy: a.policy, Device: a.f.Device, By: slices.Clone(a.f.Names), Addr: a.f.Dst}
	if e.Device == clockSets {
		if e.Device, e.Everyone = "", true; s.Now().Sub(a.now) > lateCut {
			return
		}
	}
	var do []*hiss.Do
	for _, st := range steps {
		if st.Do.Name == "cut" {
			do = append(do, st.Do)
		}
	}
	at := a.outs() // a list of a network that is not there has no address
	e.Fits = func(names []string, addr netip.Addr) bool {
		c := hiss.Case{Names: names, Addr: addr, Network: at.Network}
		return slices.ContainsFunc(do, func(d *hiss.Do) bool { return p.set.Ends(d, e.By, e.Addr, &c) })
	}
	s.Cut(e)
}

func (p *program) values(a *asked, steps []hiss.Step) (set []varSet) {
	for _, st := range steps {
		if st.Do.Name == "set" {
			plain := func(n *hiss.Node) (hiss.Value, bool) { return p.set.Eval(n, &a.c) }
			value := func(n *hiss.Node) (hiss.Value, bool) {
				if n.Op == hiss.OpCalc {
					return p.set.Safely(n, &a.c, safe)
				}
				return plain(n)
			}
			if x, ok := newVar(p.set, st.Do, value, plain); ok {
				x.safe = safe
				set = append(set, x)
			}
		}
	}
	return set
}

// safe is for what a policy's rules work out. MITM rules can put that in a page, as both have
// the variables outside of a block. Spaces and other letters can do no harm there.
var safe = strings.NewReplacer("&", "&amp;", "<", "%3C", ">", "%3E", `"`, "%22", "'", "%27", "`", "%60").Replace

func (p *program) give(a *asked, set []varSet) {
	a.f.Sessions.setVars(varKey{policy: a.policy, device: a.f.Device}, set, p.set, a.now)
}

// newVar is what set(...) says. value works the new value out, and plain tells a fact as it is.
func newVar(rules *hiss.Set, do *hiss.Do, value, plain func(n *hiss.Node) (hiss.Value, bool)) (x varSet, ok bool) {
	to := do.Arg("to")
	x.name = do.Arg("var").Text
	if turns(to) {
		// Worked out when it is set: two at once turn it twice.
		x.v.Kind, x.turn = hiss.Bool, to
	} else if to.Op == hiss.OpCalc && slices.Contains(to.Within(), x.name) {
		// So is $n + 1: two at once count twice. All else of it is known now.
		if x.turn, ok = to.Own(x.name, plain); !ok {
			return x, false
		}
		x.v.Kind = to.Value().Kind
	} else {
		if x.v, ok = value(to); !ok || to.Op == hiss.OpCalc && x.v.Kind == "" { // nothing comes out: it stays as it is
			return x, false
		}
		if len(x.v.List) > 0 { // several headers with that name
			x.v = x.v.List[0]
		}
		if x.v.Kind == "" { // there is none
			x.v = hiss.Value{Kind: rules.Vars[x.name].Kind}
		}
	}
	if n := do.Arg("for"); n != nil && n.Value().Num >= 0 {
		if x.long = seconds(n.Value().Num); n.Value().Text == hiss.Fixed {
			x.fixed = do.String()
		}
	}
	return x, true
}

// Vars are the variables of the rules that a policy has for another place than
// its connections, as its MITM tab, for one device.
type Vars struct {
	s   *Sessions
	key varKey
	set *hiss.Set
	// Safe writes what a request or an answer says so that it can stand in a page.
	Safe func(text string) string
}

// Vars are those of rules for this place. They end with the policy, see Prune.
func (s *Sessions) Vars(policy int, device, place string, rules *hiss.Set) *Vars {
	return &Vars{s: s, key: varKey{policy: policy, device: device, place: place}, set: rules}
}

// Now tells them as they are now, for Case.Var.
func (v *Vars) Now() func(name string) (hiss.Value, bool) {
	now := v.s.varsOf(v.key, v.set)
	return func(name string) (hiss.Value, bool) { x, ok := now[name]; return x, ok }
}

// Do carries out a set(...). value works the new value out, and plain tells a fact as it is,
// before it was made safe.
//
// was: "not $n" goes by value too, not by what $n is now.
func (v *Vars) Do(do *hiss.Do, was bool, value, plain func(n *hiss.Node) (hiss.Value, bool)) {
	if x, ok := newVar(v.set, do, value, plain); ok {
		x.safe = v.Safe
		if was && x.turn != nil {
			if x.v, ok = value(x.turn); !ok || x.v.Kind == "" {
				return
			}
			if len(x.v.List) > 0 {
				x.v = x.v.List[0]
			}
			x.turn = nil
		}
		v.s.setVars(v.key, []varSet{x}, v.set, v.s.Now())
	}
}

// Fact answers what Sessions knows by itself: the time, and which sites the
// device is connected with.
func (s *Sessions) Fact(device, fact string, in map[string]*hiss.Node) (v hiss.Value, ok bool) {
	if fact == "connected" {
		return hiss.Yes(s.connected(device, in["to"].Site)), true
	}
	if s.Clock != nil {
		now, known := s.Clock()
		if !known {
			return v, false
		}
		return clock(now, fact)
	}
	return clock(s.Now(), fact)
}

func day(d time.Weekday) hiss.Value {
	return hiss.Value{Kind: hiss.Word, Text: strings.ToLower(d.String()[:3])}
}

// nightOf is the day on which the night began: one goes from noon to noon.
func nightOf(d time.Weekday, minute int) hiss.Value {
	if minute < 12*60 {
		d = (d + 6) % 7
	}
	return day(d)
}

// TimeFact answers time, weekday and night_of.
func TimeFact(now time.Time, fact string) (v hiss.Value, ok bool) { return clock(now, fact) }

func clock(now time.Time, fact string) (v hiss.Value, ok bool) {
	switch fact {
	case "time":
		return hiss.Value{Kind: hiss.Time, Num: float64(now.Hour()*60 + now.Minute())}, true
	case "weekday":
		return day(now.Weekday()), true
	case "night_of":
		return nightOf(now.Weekday(), now.Hour()*60+now.Minute()), true
	}
	return v, false
}

// turns: it is "not $n", which asks for nothing but variables.
func turns(n *hiss.Node) bool {
	return n.Op == hiss.OpNot && (n.Kids[0].Op == hiss.OpRef || turns(n.Kids[0]))
}

// looked is Looked.
func (p *program) looked(policy int, f Flow, addrs []netip.Addr) {
	if len(addrs) == 0 || !p.lookups {
		return
	}
	s := f.Sessions
	f = Flow{Device: f.Device, Names: f.Names, Sessions: s, Facts: f.Facts, Again: f.Again}
	a := p.ask(policy, f)
	a.c.Trigger = "lookup"
	type kept struct {
		f    Flow
		acts []action
		fits func(session) bool
	}
	var all []kept
	var steps []hiss.Step
	for _, f.Dst = range addrs {
		a.c.Addr = f.Dst
		left, could, fit := a.leaves(f.Names)
		if left {
			continue
		}
		a.c.Outs, a.c.CouldLeave = fit, could
		d := p.set.Decide(&a.c)
		steps = append(steps, p.set.Steps(&d, steps...)...)
		x := kept{f: f}
		// While something is not known, what blocks does.
		if r := blocks(&d); r != nil && r != d.One {
			if act, lasts := p.kept(r, "drop"); lasts {
				act.keeps = true
				x.acts = []action{act}
			}
		} else {
			x.acts = p.lasting(a, &d)
			if !p.sure(a, &d, could) {
				for i := range x.acts {
					x.acts[i].keeps = true
				}
			}
		}
		if len(x.acts) > 0 {
			x.fits = p.stillFit(a, f)
			all = append(all, x)
		}
	}
	s.mu.Lock()
	for _, x := range all {
		// With ByAddress a route does not take the place of a drop.
		for _, act := range x.acts {
			if _, _, was, had := s.before(policy, x.f, x.fits, p.weigh); !had || !s.ByAddress || !was.drop || act.drop {
				s.keep(p, policy, x.f, act, x.fits)
			}
		}
	}
	s.mu.Unlock()
	p.do(a, steps)
}

// Joined tells rules in Hiss that this device came onto a network, or left it, and
// gives back what they turn on or off, as Clock does.
func (d *Rules) Joined(s *Sessions, policy int, network string, on bool) []Turn {
	if d.hiss == nil {
		return nil
	}
	a := d.hiss.ask(policy, Flow{Sessions: s})
	a.c.Trigger = "leave"
	if on {
		a.c.Trigger = "join"
	}
	a.f.Facts = func(fact string, in map[string]*hiss.Node) (hiss.Value, bool) {
		return hiss.Yes(in["name"].Value().Text == network), fact == "network"
	}
	x := d.hiss.set.Decide(&a.c)
	steps := d.hiss.set.Steps(&x)
	d.hiss.do(a, steps)
	return switched(steps)
}

// Switch is what a rule with on join(...) or on leave(...) does to a policy.
type Switch struct {
	Turn
	Leave bool // with on leave
}

// Switches are what the rules can turn on or off when the network changes, each once.
// While it is not known where the device is, a policy that one of them could turn on
// has to count as on.
func (d *Rules) Switches() []Switch {
	if d == nil || d.hiss == nil {
		return nil
	}
	return d.hiss.switches
}

func switches(s *hiss.Set) (out []Switch) {
	had := map[Switch]bool{}
	for _, r := range s.Rules {
		if r.Trigger != "join" && r.Trigger != "leave" {
			continue
		}
		for _, do := range r.Do {
			if on := do.Name == "turn_on"; on || do.Name == "turn_off" {
				if x := (Switch{Turn{do.Arg("policy").Text, on}, r.Trigger == "leave"}); !had[x] {
					had[x] = true
					out = append(out, x)
				}
			}
		}
	}
	return out
}

// Started tells rules in Hiss that an extension started one of its triggers, with a
// text, while it looked at the traffic of f.Device. Of f only Sessions and Facts count
// too.
func (d *Rules) Started(policy int, f Flow, extension, trigger, text string) {
	if d.hiss == nil {
		return
	}
	a := d.hiss.ask(policy, Flow{Device: f.Device, Sessions: f.Sessions, Facts: f.Facts})
	a.c.Trigger, a.c.With = hiss.Started(extension, trigger), text
	x := d.hiss.set.Decide(&a.c)
	d.hiss.do(a, d.hiss.set.Steps(&x))
}

// Turn is a policy, by its name, that a rule turns on or off.
type Turn struct {
	Policy string
	On     bool
}

// maxAsleep is how far back rules for the clock are caught up on.
const maxAsleep = 24 * time.Hour

// Moment is when on time(...) starts something.
type Moment struct {
	At     time.Time
	Day    time.Time // noon of the day that the time belongs to
	Minute int       // of that day, as the rule says it
}

// Compare orders moments: of two at once, as when the clocks go forward, the one
// that is earlier by the rules is first.
func (m Moment) Compare(o Moment) int {
	return cmp.Or(m.At.Compare(o.At), m.Day.Compare(o.Day), m.Minute-o.Minute)
}

// Due are the moments after from and not after to at which on time(...) of rules
// in Hiss starts, in order, each once. It goes back a day at most. A time of day
// that the clocks leave out in spring comes an hour later or earlier.
func (d *Rules) Due(from, to time.Time) (out []Moment) {
	if !d.Timed() {
		return nil
	}
	// The wall clock counts, also while the device slept.
	from, to = from.Round(0), to.Round(0)
	if to.Sub(from) > maxAsleep {
		from = to.Add(-maxAsleep)
	}
	from = from.In(to.Location())
	// A time at midnight that is left out may be on the day before.
	for day := time.Date(from.Year(), from.Month(), from.Day(), 12, 0, 0, 0, to.Location()); !day.After(to.Add(36 * time.Hour)); day = day.AddDate(0, 0, 1) {
		for _, m := range d.hiss.minutes {
			if at := time.Date(day.Year(), day.Month(), day.Day(), m/60, m%60, 0, 0, day.Location()); at.After(from) && !at.After(to) {
				out = append(out, Moment{at, day, m})
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Moment) int { return a.Compare(b) })
	return out
}

// Timed reports whether some rule starts by the clock.
func (d *Rules) Timed() bool { return d != nil && d.hiss != nil && len(d.hiss.minutes) > 0 }

// Clock tells rules in Hiss that a moment of Due is there: they set their
// variables, and what they turn on or off is given back, each policy once. If one
// line turns it on and another one off, it is on, whatever their order.
func (d *Rules) Clock(s *Sessions, policy int, at Moment, facts func(fact string, in map[string]*hiss.Node) (hiss.Value, bool)) []Turn {
	if !d.Timed() {
		return nil
	}
	p := d.hiss
	a := p.ask(policy, Flow{Device: clockSets, Sessions: s, Facts: facts})
	a.now = at.At // for: counts from then
	a.c.Trigger = "time"
	ask := a.c.Ask
	a.c.Ask = func(fact string, in map[string]*hiss.Node) (hiss.Value, bool) {
		switch fact {
		case "time":
			return hiss.Value{Kind: hiss.Time, Num: float64(at.Minute)}, true
		case "weekday":
			return clock(at.Day, fact)
		case "night_of":
			return nightOf(at.Day.Weekday(), at.Minute), true
		}
		return ask(fact, in)
	}
	x := p.set.Decide(&a.c)
	steps := p.set.Steps(&x)
	p.do(a, steps)
	return switched(steps)
}

// switched are what steps turn on or off, each policy once.
func switched(steps []hiss.Step) (out []Turn) {
	at := map[string]int{}
	for _, st := range steps {
		on := st.Do.Name == "turn_on"
		if !on && st.Do.Name != "turn_off" {
			continue
		}
		name := st.Do.Arg("policy").Text
		if i, had := at[name]; had {
			out[i].On = out[i].On || on
		} else {
			at[name] = len(out)
			out = append(out, Turn{name, on})
		}
	}
	return out
}

// Turns are the names of the policies that rules in Hiss turn on or off.
func Turns(s *hiss.Set) (out []string) {
	had := map[string]bool{}
	for _, r := range s.Rules {
		for _, do := range r.Do {
			if do.Name == "turn_on" || do.Name == "turn_off" {
				if n := do.Arg("policy").Text; !had[n] {
					had[n] = true
					out = append(out, n)
				}
			}
		}
	}
	return out
}

// RoutesByLookup reports whether the lookup of f.Names[0] itself would, by a rule
// in Hiss with on lookup and for:, have the connections that follow go by the
// policy (Looked). What only may be so does not count. The
// address is not known yet: a condition on it counts as a no. f is as for Looked.
func (d *Rules) RoutesByLookup(policy int, f Flow) bool {
	if d.hiss == nil || !d.hiss.lookups || len(f.Names) == 0 {
		return false
	}
	p := d.hiss
	f = Flow{Device: f.Device, Names: f.Names, Sessions: f.Sessions, Facts: f.Facts} // as in looked
	a := p.ask(policy, f)
	left, could, fit := a.leaves(f.Names)
	if left {
		return false
	}
	a.c.Trigger, a.c.Outs, a.c.CouldLeave = "lookup", fit, could
	x := p.set.Decide(&a.c)
	if r := blocks(&x); r != nil || what(x.One) != "route" {
		return false
	}
	return len(p.lasting(a, &x)) > 0
}

func (p *program) refusesLookup(policy int, f Flow) (string, bool) {
	a := p.ask(policy, f)
	left, _, fit := a.leaves(f.Names)
	if left {
		return "", false
	}
	a.c.Outs = fit
	x := p.set.Decide(&a.c)
	if x.Left != nil || x.One != nil && what(x.One) != "drop" {
		return "", false // it comes before all that block
	}
	if !p.set.OldPolicy() {
		if what(x.One) == "drop" && yes(x.Arg("dns")) {
			return p.text(x.One), true
		}
		return "", false
	}
	for _, r := range p.set.Fitting(&a.c, "drop") {
		if yes(r.Does("drop").Arg("dns")) {
			return p.text(r), true
		}
	}
	return "", false
}

// ---- what Sessions has for them ----

// varKey is a variable of a policy for a device.
type varKey struct {
	policy       int
	device, name string
	place        string // "": its connections, see Vars
}

type varValue struct {
	v     hiss.Value
	at    time.Time
	until time.Time // zero: as long as Snake runs
	fixed string    // of its varSet
}

// of is the key of one variable of the rules. One that the policy's connections have too
// is kept as theirs.
func (k varKey) of(rules *hiss.Set, name string) varKey {
	if k.name = name; rules.Shares(name) {
		k.place = ""
	}
	return k
}

type varSet struct {
	name string
	v    hiss.Value
	turn *hiss.Node          // instead of v
	safe func(string) string // for the texts that turn works out, see Set.Safely
	long time.Duration       // 0: as long as Snake runs
	// fixed is the action that says for: fixed. Its time goes on, whatever value it gives, until
	// something else sets the variable.
	fixed string
}

// varsOf are the variables that were set and still hold. One that the rules now
// have with another kind of value is as it was written.
func (s *Sessions) varsOf(k varKey, rules *hiss.Set) map[string]hiss.Value {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.vars) == 0 {
		return nil
	}
	now := s.Now()
	out := map[string]hiss.Value{}
	for name, was := range rules.Vars {
		if v, ok := s.held(k.of(rules, name), was.Kind, now); ok && rules.Can(name, v) {
			out[name] = v
		}
	}
	return out
}

// clockSets is the device of what the clock sets: it counts for each device, until
// one sets the variable itself.
const clockSets = "\x00"

// held is what a variable was set to and still holds: the newer of what the device
// set and what the clock did.
func (s *Sessions) held(k varKey, kind hiss.Kind, now time.Time) (v hiss.Value, ok bool) {
	var at time.Time
	for _, k.device = range []string{k.device, clockSets} {
		x, had := s.vars[k]
		switch {
		case !had:
		case !x.until.IsZero() && !now.Before(x.until):
			delete(s.vars, k)
		case x.v.Kind == kind && (!ok || x.at.After(at)):
			v, at, ok = x.v, x.at, true
		}
	}
	return v, ok
}

// maxVars bounds the variables of all devices together.
const maxVars = 1 << 14

// setVars gives variables their values, as of now.
func (s *Sessions) setVars(k varKey, set []varSet, rules *hiss.Set, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vars == nil {
		s.vars = map[varKey]varValue{}
	}
	if len(s.vars) >= maxVars { // those set longest ago go, a quarter
		var at []time.Time
		for _, v := range s.vars {
			at = append(at, v.at)
		}
		slices.SortFunc(at, time.Time.Compare)
		for k, v := range s.vars {
			if !v.at.After(at[len(at)/4]) {
				delete(s.vars, k)
			}
		}
	}
	was := map[string]hiss.Value{}
	for name, w := range rules.Vars {
		if v, ok := s.held(k.of(rules, name), w.Kind, now); ok && rules.Can(name, v) {
			was[name] = v
		}
	}
	for _, x := range set {
		v := varValue{v: x.v, at: now, fixed: x.fixed}
		if x.turn != nil {
			at := &hiss.Case{Var: func(name string) (hiss.Value, bool) { v, ok := was[name]; return v, ok }}
			if x.safe != nil && x.turn.Op == hiss.OpCalc {
				v.v, _ = rules.Safely(x.turn, at, x.safe)
			} else {
				v.v, _ = rules.Eval(x.turn, at)
			}
			if len(v.v.List) > 0 {
				v.v = v.v.List[0]
			}
			if v.v.Kind == "" { // nothing comes out: it stays as it is
				continue
			}
		}
		if x.long > 0 {
			v.until = now.Add(x.long)
		}
		at := k.of(rules, x.name)
		if o, had := s.vars[at]; had && x.fixed != "" && o.fixed == x.fixed && now.Before(o.until) {
			v.until = o.until
		}
		s.vars[at] = v
		if k.device == clockSets { // another action for every device: the next time of a fixed is a first one
			for o, v := range s.vars {
				if o.device != clockSets && o.policy == at.policy && o.name == at.name && v.fixed != "" {
					v.fixed = ""
					s.vars[o] = v
				}
			}
		}
	}
}

// oneLookup: an app asks for the IPv4 and the IPv6 addresses of a name at the
// same time, which is one lookup for a rule that switches something.
const oneLookup = 2 * time.Second

func (s *Sessions) firstLook(policy int, device, name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	for k, at := range s.looks {
		if now.Sub(at) >= oneLookup || now.Before(at) {
			delete(s.looks, k)
		}
	}
	k := varKey{policy: policy, device: device, name: name}
	if _, had := s.looks[k]; had {
		return false
	}
	if s.looks == nil {
		s.looks = map[varKey]time.Time{}
	}
	s.looks[k] = now
	return true
}

// connected: the device has a connection to such a site now.
func (s *Sessions) connected(device string, site func(name string) bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for n := range s.names[device] {
		if site(n) {
			return true
		}
	}
	return false
}
