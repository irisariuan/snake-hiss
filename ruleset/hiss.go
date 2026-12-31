package ruleset

import (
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
	src   string
	set   *hiss.Set
	about *hiss.About
	asns  map[string]*Prefixes // by "AS13335"; nil: not known yet
	// steps has the texts of the rules that remember (for:).
	steps      steps
	extensions []string
	shares     []string
	dns        bool // a rule refuses lookups
	lookups    bool // a rule starts with a lookup
}

// whom are the facts that say who connects.
var whom = []string{"app", "device", "group"}

// CompileHiss compiles the rules of a policy in Hiss. With errs some of its
// lines are left out: such a text is not to be used, as one of them may be what
// blocks a site or leaves it out.
func CompileHiss(text string, asn ASNPrefixes) (d *Rules, errs []error) {
	p := &program{src: text, asns: map[string]*Prefixes{}, steps: steps{rules: map[string]bool{}}}
	p.set, errs = hiss.Compile(text, hiss.Connections)
	p.about = p.set.About(whom...)
	d = Compile("", nil, nil, nil, nil)
	d.hiss = p
	seen := map[*hiss.Node]bool{}
	var walk func(n *hiss.Node)
	walk = func(n *hiss.Node) {
		if seen[n] { // the condition of an if is in all its rules
			return
		}
		seen[n] = true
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
		for _, k := range n.Kids {
			walk(k)
		}
	}
	for _, r := range p.set.Rules {
		walk(r.Target)
		p.lookups = p.lookups || r.Trigger == "lookup"
		for _, do := range r.Do {
			if do.Name == "set" {
				if to := do.Arg("to"); to.Op == hiss.OpFact || to.Op == hiss.OpNot {
					walk(to)
				}
				continue
			}
			if do.Arg("for") != nil {
				p.steps.rules[p.text(r)] = true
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
	d.steps.reverse, d.steps.rules = p.steps.reverse, p.steps.rules
	d.shares = len(p.shares) > 0
	d.routes = true // a policy for whole apps says so by a rule
	return d, errs
}

// Hiss: the rules are written in version 2 of the language.
func (d *Rules) Hiss() bool { return d.hiss != nil }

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
	return strings.Join(strings.Fields(p.src[r.Pos:min(r.End, len(p.src))]), " ")
}

// asked is one time that the rules are asked.
type asked struct {
	*program
	f      Flow
	policy int
	c      hiss.Case
	vars   map[string]hiss.Value
	open   map[*hiss.Node]bool // connected(...)
	now    time.Time
	needs  string // the first extension without an answer
	// maybe: an extension that failed counts as not known, to see what it could
	// have changed.
	maybe bool
}

func (p *program) ask(policy int, f Flow) *asked {
	a := &asked{program: p, f: f, policy: policy, open: map[*hiss.Node]bool{}, now: time.Now()}
	if f.Sessions != nil {
		a.now = f.Sessions.Now()
		if len(p.set.Vars) > 0 {
			a.vars = f.Sessions.varsOf(policy, f.Device, p.set.Vars)
		}
	}
	a.c = hiss.Case{Names: f.Names, Addr: f.Dst, NoAddr: true, Ask: a.fact, Network: func(as string, ip netip.Addr) bool {
		list := p.asns[as]
		return list != nil && list.Contains(ip)
	}, Var: func(name string) (hiss.Value, bool) {
		v, ok := a.vars[name]
		return v, ok
	}}
	return a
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
		switch {
		case !answered && a.needs == "":
			a.needs = name
			fallthrough
		case !answered || x.Failed:
			return v, !a.maybe
		}
		for _, s := range []struct {
			on   bool
			word string
		}{{x.Block, "block"}, {x.Yes, "yes"}, {x.Word != "", strings.ToLower(x.Word)}} {
			if s.on {
				v.Kind = hiss.Text
				v.List = append(v.List, hiss.Value{Kind: hiss.Text, Text: s.word})
			}
		}
		return v, true
	case "time":
		return hiss.Value{Kind: hiss.Time, Num: float64(a.now.Hour()*60 + a.now.Minute())}, true
	case "weekday":
		return hiss.Value{Kind: hiss.Word, Text: strings.ToLower(a.now.Weekday().String()[:3])}, true
	}
	if a.f.Facts == nil || a.f.Lookup && (fact == "port" || fact == "protocol") {
		return v, false
	}
	return a.f.Facts(fact, in)
}

// match is Match.
func (p *program) match(policy int, f Flow) Answer {
	a := p.ask(policy, f)
	if f.PastDrops {
		a.c.Without = "drop"
	}
	d := p.set.Decide(&a.c)
	if a.needs != "" && !f.NoSteps && p.matters(a, &d) {
		f.Extensions.note(a.needs)
	}
	if d.Left != nil {
		return Answer{What: Leave}
	}
	if f.Lead.IsValid() && !f.PastDrops && what(d.One) != "drop" {
		// What refuses addresses goes by the one that the flow goes to now.
		c := a.c
		c.Addr = f.Lead
		if x := p.set.Decide(&c); what(x.One) == "drop" {
			d = x
		}
	}
	if len(f.Names) == 0 && len(f.Reverse) > 0 && p.steps.reverse {
		d, f = p.reverse(a, d, f)
	}
	if f.NoSteps {
		return p.answer(d.One)
	}

	out := p.unsure(a, &d, f)
	if out.What == None {
		unsure := out.Unsure
		if out = p.answer(d.One); out.What == None {
			out.Unsure = unsure
		}
	}
	if !f.Lookup {
		out = p.remember(a, &d, f, out)
	}
	if f.Opening && f.Sessions != nil {
		p.do(a, &d)
		f.Sessions.Changed()
	}
	return out
}

func what(r *hiss.Rule) string {
	if r != nil {
		for _, d := range r.Do {
			if d.Name != "set" {
				return d.Name
			}
		}
	}
	return ""
}

func (p *program) answer(r *hiss.Rule) Answer {
	switch what(r) {
	case "drop":
		return Answer{What: Drop, Rule: p.text(r), DropType: dropType(r)}
	case "redirect":
		return Answer{What: Route, Rule: p.text(r), To: strings.TrimPrefix(r.Does("redirect").Arg("to").Text, "=")}
	case "route":
		return Answer{What: Route, Rule: p.text(r)}
	}
	return Answer{}
}

func dropType(r *hiss.Rule) string {
	if n := r.Does("drop").Arg("reply"); n != nil {
		if n.Value().Text == "pretend" {
			return match.TypePretend
		}
		return match.TypeReject
	}
	return ""
}

// matters: what an extension says could change something. Nothing is asked of a
// script when the answer is certain without it.
func (p *program) matters(a *asked, d *hiss.Decision) bool {
	if d.Left != nil {
		return false
	}
	x := p.set.Decide(&a.perhaps().c)
	return x.Left == nil && (!x.Sure() || slices.ContainsFunc(x.Open, func(r *hiss.Rule) bool { return r.Does("set") != nil }))
}

// perhaps asks the same without knowing what the extensions would say that
// failed.
func (a *asked) perhaps() *asked {
	b := *a
	b.maybe = true
	b.c.Ask = b.fact
	return &b
}

// unsure is what follows from what is not known. An extension that failed says
// nothing, and what it could have said is told (Unsure), as in version 1. For all
// else a rule that blocks counts while it could still fit, and one that leaves
// out does not: what is not known never opens a way.
func (p *program) unsure(a *asked, d *hiss.Decision, f Flow) Answer {
	var out Answer
	name := ""
	if len(f.Names) > 0 {
		name = f.Names[0]
	}
	for _, r := range d.Open {
		switch w := what(r); {
		case r.Out || w == "":
		case w == "drop":
			if !f.Lookup && what(d.One) != "drop" { // blocking is for connections
				return p.answer(r)
			}
		case d.One == nil && f.Lookup && r.Names(name):
			// The name is asked for where its connections may go, whatever
			// the conditions say of them.
			if out.What == None {
				out = p.answer(r)
				out.To = ""
			}
		case d.One == nil && out.Unsure == "":
			out.Unsure = p.text(r)
		}
	}
	if len(p.extensions) == 0 || what(d.One) == "drop" {
		return out
	}
	x := p.set.Decide(&a.perhaps().c)
	for _, r := range x.Open {
		switch w := what(r); {
		case r.Out || w == "" || slices.Contains(d.Open, r):
		case !f.PastDrops && a.drops(r.Target):
			return Answer{What: Drop, Rule: p.text(r)}
		case w != "drop" && d.One == nil && out.What == None && out.Unsure == "":
			out.Unsure = p.text(r)
		}
	}
	return out
}

// drops: an extension that failed and has on_fail: drop is asked in n.
func (a *asked) drops(n *hiss.Node) bool {
	if n.Op == hiss.OpFact && n.Text == "extension" {
		for _, x := range n.Args {
			if x.Name == "on_fail" && x.Value.Value().Text == "drop" {
				said, answered := a.f.Extensions.get(n.Args[0].Value.Value().Text)
				return !answered || said.Failed
			}
		}
	}
	return slices.ContainsFunc(n.Kids, a.drops)
}

// reverse is the decision with the names that the address itself has. They
// count for a line that leaves out and for rules with reverse_dns.
func (p *program) reverse(a *asked, d hiss.Decision, f Flow) (hiss.Decision, Flow) {
	c := a.c
	c.Names = f.Reverse
	x := p.set.Decide(&c)
	if x.Left != nil {
		f.Reverse, f.leftOut = nil, true
		return d, f
	}
	if d.One != nil {
		return d, f
	}
	for _, r := range p.set.Fitting(&c, "route") {
		if yes(r.Does("route").Arg("reverse_dns")) {
			d.One, f.reverse = r, true
			f.Names, a.c = f.Reverse, c
			break
		}
	}
	return d, f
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
func (p *program) remember(a *asked, d *hiss.Decision, f Flow, now Answer) Answer {
	s := f.Sessions
	if s == nil || len(p.steps.rules) == 0 || !f.Dst.IsValid() {
		return now
	}
	why := whenAsked
	if f.Opening {
		why = whenOpened
	}
	always := func(rule string) bool { return p.steps.rules[rule] }
	s.mu.Lock()
	defer s.mu.Unlock()
	rule, found, drop := p.steps.locked(s, a.policy, f, nil, always, whenAsked)
	before := Answer{What: found, Rule: rule, DropType: drop}
	if strength(before) < strength(now) {
		p.steps.locked(s, a.policy, f, nil, always, why)
		return before
	}
	if act, ok := p.lasting(a, d.One); ok && now.Rule == p.text(d.One) && f.Opening {
		act.reverse = f.reverse
		p.steps.locked(s, a.policy, f, []action{act}, always, whenOpened)
	} else if before.What == now.What && before.What != None {
		p.steps.locked(s, a.policy, f, nil, always, why)
	}
	return now
}

// lasting is what a rule keeps for a while, by the rule that fits and does the
// same for the longest time.
func (p *program) lasting(a *asked, one *hiss.Rule) (act action, ok bool) {
	w := what(one)
	if w != "drop" && w != "route" {
		return act, false
	}
	long := 0.0
	for _, r := range p.set.Fitting(&a.c, w) {
		do := r.Does(w)
		n := do.Arg("for")
		if n == nil {
			continue
		}
		if t := n.Value().Num; !ok || long >= 0 && (t < 0 || t > long) {
			ok, long = true, t
			act = action{rule: p.text(r), drop: w == "drop", opts: match.Opts{TTL: seconds(t), Share: shared(do), OnLookup: r.Trigger == "lookup"}}
			if act.drop {
				act.opts.Type = dropType(r)
			}
		}
	}
	return act, ok
}

// seconds is a length of time; below 0: for ever.
func seconds(n float64) time.Duration {
	if n < 0 {
		return match.Forever
	}
	return time.Duration(n * float64(time.Second))
}

// do gives variables their values. All values are from before.
func (p *program) do(a *asked, d *hiss.Decision) {
	var set []varSet
	for _, st := range p.set.Steps(d) {
		if st.Do.Name != "set" {
			continue
		}
		v, ok := p.set.Eval(st.Do.Arg("to"), &a.c)
		if !ok {
			continue
		}
		x := varSet{name: st.Do.Arg("var").Text, v: v}
		if n := st.Do.Arg("for"); n != nil && n.Value().Num >= 0 {
			x.long = seconds(n.Value().Num)
		}
		set = append(set, x)
	}
	if len(set) > 0 && (a.c.Trigger != "lookup" || a.f.Sessions.firstLook(a.policy, a.f.Device, a.f.Names[0])) {
		a.f.Sessions.setVars(a.policy, a.f.Device, set)
	}
}

// looked is Looked.
func (p *program) looked(policy int, f Flow, addrs []netip.Addr) {
	if len(addrs) == 0 || !p.lookups {
		return
	}
	s := f.Sessions
	a := p.ask(policy, f)
	a.c.Trigger = "lookup"
	d := p.set.Decide(&a.c)
	if d.Left != nil {
		return
	}
	if act, ok := p.lasting(a, d.One); ok && d.Sure() {
		always := func(rule string) bool { return p.steps.rules[rule] }
		s.mu.Lock()
		for _, f.Dst = range addrs {
			// A line that leaves an address out counts for it here too.
			c := a.c
			c.Addr = f.Dst
			if x := p.set.Decide(&c); x.Left != nil {
				continue
			}
			_, found, _ := p.steps.locked(s, policy, f, nil, always, whenAsked)
			if found != Drop || act.drop {
				p.steps.locked(s, policy, f, []action{act}, always, whenLooked)
			}
		}
		s.mu.Unlock()
	}
	p.do(a, &d)
}

// Joined tells rules in Hiss that this device came onto a network, or left it.
func (d *Rules) Joined(s *Sessions, policy int, network string, on bool) {
	if d.hiss == nil {
		return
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
	d.hiss.do(a, &x)
}

func (p *program) refusesLookup(policy int, f Flow) (string, bool) {
	a := p.ask(policy, f)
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
}

type varValue struct {
	v     hiss.Value
	until time.Time // zero: as long as Snake runs
}

type varSet struct {
	name string
	v    hiss.Value
	long time.Duration // 0: as long as Snake runs
}

// varsOf are the variables that were set and still hold. One that the rules now
// have with another kind of value is as it was written.
func (s *Sessions) varsOf(policy int, device string, vars map[string]hiss.Value) map[string]hiss.Value {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.vars) == 0 {
		return nil
	}
	now := s.Now()
	out := map[string]hiss.Value{}
	for name, was := range vars {
		k := varKey{policy, device, name}
		x, ok := s.vars[k]
		switch {
		case !ok:
		case !x.until.IsZero() && !now.Before(x.until):
			delete(s.vars, k)
		case x.v.Kind == was.Kind:
			out[name] = x.v
		}
	}
	return out
}

func (s *Sessions) setVars(policy int, device string, set []varSet) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vars == nil {
		s.vars = map[varKey]varValue{}
	}
	for _, x := range set {
		v := varValue{v: x.v}
		if x.long > 0 {
			v.until = s.Now().Add(x.long)
		}
		s.vars[varKey{policy, device, x.name}] = v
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
	k := varKey{policy, device, name}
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
