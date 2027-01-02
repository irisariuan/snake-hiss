package convert

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
)

// RouterRule is a rule of version 1, and where the one in Hiss stands that it is
// from.
type RouterRule struct {
	Pos, End int
	Part     int // of the texts of hiss.Join
	// Line of a policy's rules, or cidr:192.0.2.0/24 and asn:13335 for what stands
	// in lists of its own there (match.Parse does not read these two).
	Line string
	// Port is where a redirect leads, if it is another port; version 1 has no word for it.
	Port int
	// Keeps: it is a drop that leaves open connections alone, as drop(cut: false). A router
	// ends them otherwise, whatever the version of the text.
	Keeps bool
}

// ForRouter writes the rules of a policy in Hiss as rules of version 1. A router
// carries those out: its firewall goes by addresses, which it learns when a device
// looks a name up. So what a rule asks for beside the name and the address is not
// there to be asked.
//
//	ads.example and not ok.ads.example -> drop   ==>  drop:and:(ads.example, not:ok.ads.example)
//	example.com and port == 443 -> drop          ==>  an error: a router does not see the port
//
// Each rule either does the same there or is an error with a reason for the person,
// but for what LANGUAGE.md says ("On a router"). With errors the rules are not to be
// used: what is missing may be a site that was left out.
func ForRouter(s *hiss.Set) (rules []RouterRule, errs []RouterError) {
	left := maxOrdered
	return forRouterUpTo(s, &left, map[string]error{})
}

// forRouterUpTo is ForRouter with a limit, see inOrder. had are the lines that reads has
// seen.
func forRouterUpTo(s *hiss.Set, left *int, had map[string]error) (rules []RouterRule, errs []RouterError) {
	if s.Lost {
		errs = append(errs, RouterError{Text: "a line that says what to leave out cannot be read"})
	}
	old := s.Ordered()
	if !old {
		s, errs = inOrder(s, errs, left)
	}
	c := &toRouter{ports: map[string]int{}, plain: map[string]bool{}, asks: map[string]bool{}, fails: map[string]bool{}, read: map[string]*match.Pattern{}}
	byName := -1                // the last rule that leads a name elsewhere
	for i, r := range s.Rules { // what others of them need
		for _, n := range split(r.Target, hiss.OpOr) {
			if n.Op == hiss.OpSite && plainRoute(r) {
				c.plain[strings.ToLower(n.Text)] = true
			}
			if n.Op == hiss.OpSite && r.Does("redirect") != nil {
				byName = i
			}
		}
		if x, ok := answerOf(r.Target); ok {
			name := match.ExtensionKey(x.Value)
			c.asks[name] = c.asks[name] || x.Is != "block" && plainRoute(r)
			c.fails[name] = c.fails[name] || x.OnFailBlock
		}
	}
	fail := func(r *hiss.Rule, text string) {
		errs = append(errs, RouterError{r.Pos, r.End, r.Part, text})
	}
	// Of the rules that remember, version 1 goes by the last one that fits, and
	// Hiss by drop before route.
	var last []RouterRule
	for i, r := range s.Rules {
		if i < byName && r.Does("redirect") != nil && has(r.Target, hiss.OpAddr) {
			fail(r, "a router looks at redirects of names first: put this one for an address below them")
			continue
		}
		lines, blocks, err := c.rule(r)
		if err != nil {
			fail(r, err.Error())
			continue
		}
		for _, l := range lines {
			err, ok := had[l]
			if !ok {
				err = reads(l)
				had[l] = err
			}
			if err != nil {
				fail(r, err.Error())
				break
			}
			x := RouterRule{Pos: r.Pos, End: r.End, Part: r.Part, Line: l}
			if do := r.Does("drop"); do != nil && do.Arg("cut") != nil {
				x.Keeps = !r.Cuts()
			}
			if do := r.Does("redirect"); do != nil {
				_, x.Port = do.Leads()
			}
			if blocks {
				last = append(last, x)
			} else {
				rules = append(rules, x)
			}
		}
	}
	asked, routes := c.find(c.asked), c.find(c.routes)
	for _, d := range c.drops {
		if d.when && len(c.asked) > 0 {
			out := leftOut(d.names)
			if p, ok := asked.meets(d.names, func(p match.Pattern) bool { return !out[strings.ToLower(p.Raw)] }); ok {
				fail(d.rule, fmt.Sprintf("a router does not block a site that a connected(...) of this policy asks for: leave it out, as in and not %s", p.Raw))
				continue
			}
		}
		if _, ok := routes.meets(d.names, nil); ok && d.lasts {
			fail(d.rule, "on a router a rule with route and for:, connected(...) or a variable, would end this block too early: name other sites there")
		}
	}
	if !old {
		// The longest time counts, and in version 1 the last line.
		for _, list := range [][]RouterRule{rules, last} {
			slices.SortStableFunc(list, func(a, b RouterRule) int { return cmp.Compare(ttl(a.Line), ttl(b.Line)) })
		}
	}
	rules = append(rules, last...)
	keeps := map[string]bool{} // a line that says nothing of it goes by one that does
	for _, x := range rules {
		keeps[x.Line] = keeps[x.Line] || x.Keeps
	}
	for i := range rules {
		rules[i].Keeps = keeps[rules[i].Line]
	}
	return rules, errs
}

// RouterError is why a rule cannot be done, and where it stands.
type RouterError struct {
	Pos, End int
	Part     int // of the texts of hiss.Join
	Text     string
}

func (e RouterError) Error() string { return e.Text }

type toRouter struct {
	ports map[string]int  // where redirects lead, and to which port (0: it stays)
	plain map[string]bool // sites with a line of their own
	asks  map[string]bool // extensions that a line routes by
	fails map[string]bool // those that block when they give no answer
	// asked are the sites that connected(...) needs: a router takes them before all
	// that is done with a connection there is.
	asked []match.Pattern
	// drops are rules that block by what was, and routes the names of those that
	// take something for a time.
	drops  []dropped
	routes []match.Pattern
	read   map[string]*match.Pattern // each pattern once; nil: it cannot be read
}

type dropped struct {
	rule  *hiss.Rule
	names *hiss.Node
	when  bool // it asks connected(...)
	lasts bool // it goes on when it does not fit any more
}

func (c *toRouter) pattern(text string) *match.Pattern {
	p, ok := c.read[text]
	if !ok {
		if x, err := match.Parse(text); err == nil {
			p = &x
		}
		c.read[text] = p
	}
	return p
}

// sites are the patterns in a condition that are not behind a "not".
func (c *toRouter) sites(n *hiss.Node) (out []match.Pattern) {
	switch n.Op {
	case hiss.OpSite:
		if p := c.pattern(n.Text); p != nil {
			out = append(out, *p)
		}
	case hiss.OpAnd, hiss.OpOr:
		for _, k := range n.Kids {
			out = append(out, c.sites(k)...)
		}
	}
	return out
}

// leftOut are the sites that a condition has "and not" with.
func leftOut(n *hiss.Node) map[string]bool {
	out := map[string]bool{}
	for _, k := range split(n, hiss.OpAnd) {
		if k.Op == hiss.OpNot {
			for _, x := range split(k.Kids[0], hiss.OpOr) {
				if x.Op == hiss.OpSite {
					out[strings.ToLower(x.Text)] = true
				}
			}
		}
	}
	return out
}

// finder finds patterns that can have a name in common with others, without a
// look at each.
type finder struct {
	c    *toRouter
	all  []match.Pattern
	wide []int            // those that can be anywhere, as ~word
	at   map[string][]int // by under
	in   map[string][]int // by each name that they are at or below
}

func (c *toRouter) find(list []match.Pattern) *finder {
	f := &finder{c: c, at: map[string][]int{}, in: map[string][]int{}}
	seen := map[string]bool{}
	for _, p := range list {
		if seen[p.Raw] {
			continue
		}
		seen[p.Raw] = true
		u, n := under(p), len(f.all)
		f.all = append(f.all, p)
		if u == "" {
			f.wide = append(f.wide, n)
			continue
		}
		f.at[u] = append(f.at[u], n)
		for ok := true; ok; _, u, ok = strings.Cut(u, ".") {
			f.in[u] = append(f.in[u], n)
		}
	}
	return f
}

// meets gives back a pattern, of those that count, with which some name can fit
// both. If that is hard to tell it says so too.
func (f *finder) meets(n *hiss.Node, counts func(match.Pattern) bool) (p match.Pattern, ok bool) {
	if len(f.all) == 0 {
		return p, false
	}
	seen := make([]bool, len(f.all))
	try := func(at []int) bool {
		for _, i := range at {
			if !seen[i] {
				seen[i] = true
				if p = f.all[i]; (counts == nil || counts(p)) && f.c.mayHave(n, under(p)) {
					return true
				}
			}
		}
		return false
	}
	if try(f.wide) {
		return p, true
	}
	for _, q := range f.c.sites(n) {
		u := under(q)
		if u == "" {
			for i := range f.all {
				if try([]int{i}) {
					return p, true
				}
			}
			return p, false
		}
		if try(f.in[u]) {
			return p, true
		}
		for _, u, up := strings.Cut(u, "."); up; _, u, up = strings.Cut(u, ".") {
			if try(f.at[u]) {
				return p, true
			}
		}
	}
	return p, false
}

// mayHave: some name at or below at ("": any) can fit.
func (c *toRouter) mayHave(n *hiss.Node, at string) bool {
	switch n.Op {
	case hiss.OpAnd: // each part has to
		return !slices.ContainsFunc(n.Kids, func(k *hiss.Node) bool { return !c.mayHave(k, at) })
	case hiss.OpOr:
		return slices.ContainsFunc(n.Kids, func(k *hiss.Node) bool { return c.mayHave(k, at) })
	case hiss.OpNot:
		return true
	}
	p := c.pattern(n.Text)
	if p == nil || at == "" {
		return true
	}
	b := under(*p)
	below := func(a, b string) bool {
		return len(a) == len(b) && a == b || len(a) > len(b) && a[len(a)-len(b)-1] == '.' && strings.HasSuffix(a, b)
	}
	return b == "" || below(at, b) || below(b, at)
}

// reads makes sure that a line is a rule.
func reads(line string) error {
	if strings.HasPrefix(line, "cidr:") || strings.HasPrefix(line, "asn:") { // among others these stand by themselves
		return nil
	}
	if _, errs := match.Compile([]string{line}); len(errs) > 0 {
		return fmt.Errorf("a router cannot do this: %s", errs[0].Error)
	}
	if m := match.MistakeIn(line); m != "" {
		return fmt.Errorf("a router cannot do this: %s", m)
	}
	return nil
}

func plainRoute(r *hiss.Rule) bool {
	return !r.Out && (r.Trigger == "" || r.Trigger == "connect") && len(r.Do) == 1 && r.Do[0].Name == "route" && len(r.Do[0].Args) == 0
}

// split are the parts between "or", or "and".
func split(n *hiss.Node, op hiss.Op) (out []*hiss.Node) {
	if n == nil {
		return nil
	}
	if n.Op != op {
		return []*hiss.Node{n}
	}
	for _, k := range n.Kids {
		out = append(out, split(k, op)...)
	}
	return out
}

// answerOf reads extension("pick") == "work".
func answerOf(n *hiss.Node) (p match.Pattern, ok bool) {
	if n == nil || n.Op != hiss.OpCompare || n.Text != "==" || n.Kids[0].Op != hiss.OpFact || n.Kids[0].Text != "extension" {
		return p, false
	}
	p.Kind = match.Script
	for _, a := range n.Kids[0].Args {
		switch a.Name {
		case "name":
			p.Value = a.Value.Value().Text
		case "on_fail":
			p.OnFailBlock = true
		}
	}
	if v := n.Value(); v.Regexp() == nil && v.List == nil {
		p.Is = strings.ToLower(v.Text)
	}
	return p, p.Value != "" && p.Is != ""
}

// rule writes one rule. blocks: it remembers, and blocks.
func (c *toRouter) rule(r *hiss.Rule) (lines []string, blocks bool, err error) {
	switch r.Trigger {
	case "", "connect", "lookup":
	case "time":
		if why := started(r); why != "" {
			return nil, false, errors.New(why)
		}
		return nil, false, nil
	case "join", "leave":
		return nil, false, errors.New("a router stays on its own network, so on join and on leave never start there")
	default:
		return nil, false, fmt.Errorf("a router cannot do on %s yet: put this rule in a Snake App", r.Trigger)
	}
	if err := canAsk(r.Target); err != nil {
		return nil, false, err
	}
	if set, rest := sets(r); len(set) > 0 {
		if err := canSet(r, set); err != nil {
			return nil, false, err
		}
		if r = rest; len(r.Do) == 0 {
			return nil, false, nil
		}
	}
	if r.Out {
		if r.Stops() != "" {
			return nil, false, fmt.Errorf("on a router what is left out is left out of all: write exclude without (%s)", r.Stops())
		}
		for _, n := range split(r.Target, hiss.OpOr) {
			if n.Op != hiss.OpSite {
				return nil, false, errors.New("on a router ! leaves out names of sites only, each by itself")
			}
			lines = append(lines, "!"+n.Text)
		}
		return lines, false, nil
	}
	if len(r.Do) != 1 {
		return nil, false, errors.New("on a router a rule does one thing: write a line for each")
	}
	do := r.Do[0]
	switch do.Name {
	case "drop", "route":
	case "redirect":
		return c.redirect(r, do)
	default:
		return nil, false, fmt.Errorf("a router cannot do %s yet: put this rule in a Snake App", do.Name)
	}
	if x, ok := answerOf(r.Target); ok {
		return c.extension(x, do)
	}
	o, err := options(do)
	if err != nil {
		return nil, false, err
	}
	switch life, _, _ := r.Lifetime(do); {
	case life == hiss.Fixed:
		return nil, false, errors.New("a router cannot end it at a fixed time yet: write renewed or idle")
	case life == hiss.Renewed && do.Name == "route" && r.Trigger != "lookup":
		return nil, false, errors.New("a router does not see each new connection of a route: write idle, or begin the line with on lookup(...)")
	case life != hiss.Idle:
		o.OnLookup = r.Trigger == "lookup"
	}
	// What asks for a connection there is, and what for the site.
	var when, names []*hiss.Node
	for _, n := range split(r.Target, hiss.OpAnd) {
		if asks, sites := has(n, hiss.OpFact) || anyVar(n), has(n, hiss.OpSite, hiss.OpAddr, hiss.OpNet); asks && sites {
			return nil, false, errors.New("on a router an or cannot have a site on one side and connected(...) or a variable on the other: write two rules")
		} else if asks {
			when = append(when, n)
		} else {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil, false, errors.New("on a router a rule names the sites that it is for, as in connected(a.example) and b.example, or ** and $work")
	}
	lasts := o.TTL != 0
	if len(when) > 0 {
		return c.when(r, when, names, do.Name, o)
	}
	if lasts || o.ReverseDNS {
		x, err := expression(&hiss.Node{Op: hiss.OpAnd, Kids: names})
		if err != nil {
			return nil, false, err
		}
		c.remembers(r, names, do.Name, false, r.Trigger == "lookup")
		return []string{match.Command(do.Name, o) + x}, do.Name == "drop", nil
	}
	if len(names) > 1 {
		names = []*hiss.Node{{Op: hiss.OpAnd, Kids: names}}
	}
	for _, n := range split(names[0], hiss.OpOr) { // a line for each
		l, err := single(n, do.Name, o)
		if err != nil {
			return nil, false, err
		}
		lines = append(lines, l)
	}
	return lines, false, nil
}

// single writes a rule that counts for as long as it fits.
func single(n *hiss.Node, do string, o match.Opts) (l string, err error) {
	switch n.Op {
	case hiss.OpSite:
		l = n.Text
	case hiss.OpAddr:
		l = "cidr:" + n.Text
	case hiss.OpNet:
		l = "asn:" + strings.TrimPrefix(strings.ToUpper(n.Text), "AS")
	default:
		if do == "route" {
			return "", errors.New("on a router a rule that routes names each site by itself: leave out others with a line of their own, as in !ads.example.com, or say with for: how long it holds")
		}
		if l, err = expression(n); err != nil {
			return "", err
		}
	}
	if do == "route" {
		return l, nil
	}
	if o.BlockDNS && (n.Op == hiss.OpAddr || n.Op == hiss.OpNet) {
		return "", errors.New("dns: true is for names: which of them leads to an address is not known before it is looked up")
	}
	return match.Command(do, o) + l, nil
}

func (c *toRouter) redirect(r *hiss.Rule, do *hiss.Do) (lines []string, _ bool, err error) {
	to, port := do.Leads()
	if len(to) > 1 {
		return nil, false, errors.New("on a router redirect takes one destination, without else: a router only says where a name leads, so it does not learn that a connection failed")
	}
	if why := c.samePort(do.Arg("to").Text, port); why != "" {
		return nil, false, errors.New(why)
	}
	for _, n := range split(r.Target, hiss.OpOr) {
		from := n.Text
		switch n.Op {
		case hiss.OpSite:
		case hiss.OpAddr:
			from = "cidr:" + from
		default:
			if anyVar(n) {
				return nil, false, errors.New("on a router a redirect cannot ask a variable: where a name leads stays in the memory of a device, so a new value would count too late")
			}
			return nil, false, errors.New("on a router redirect is for a site or an address by itself, as in old.example -> redirect(new.example)")
		}
		lines = append(lines, "redirect:"+from+";to:"+do.Arg("to").Text)
	}
	return lines, false, nil
}

// samePort says why a redirect cannot lead to this port: a router goes by the address that
// a device was led to, so there is one port for it.
func (c *toRouter) samePort(to string, port int) string {
	to = strings.ToLower(strings.TrimSuffix(to, "."))
	if a, err := netip.ParseAddr(strings.Trim(to, "[]")); err == nil {
		to = a.Unmap().String()
	}
	if was, ok := c.ports[to]; ok && was != port {
		return "on a router all redirects to one place lead to the same port: it only sees the address that a device goes to, not which rule led it there"
	}
	c.ports[to] = port
	return ""
}

func (c *toRouter) extension(p match.Pattern, do *hiss.Do) ([]string, bool, error) {
	name := match.ExtensionKey(p.Value)
	if p.Is == "block" {
		// Version 1 always blocks if that is the answer.
		if do.Name == "drop" && len(do.Args) == 0 && c.asks[name] {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("on a router an extension blocks beside a rule that routes by it, as in extension('%s') == 'yes' -> route", p.Value)
	}
	if do.Name != "route" || len(do.Args) > 0 {
		return nil, false, errors.New("on a router an extension only says whether the policy takes a connection: extension('NAME') == 'WORD' -> route")
	}
	l := "extension:"
	if c.fails[name] {
		l = "extension[onfail=block]:"
	}
	l += p.Value
	if p.Is != "yes" {
		l += ";is:" + p.Is
	}
	// A name with a sign in it could be read as another one.
	if got, err := match.Parse(l); err != nil || got.Value != p.Value || got.Is != p.Is && (got.Is != "" || p.Is != "yes") {
		return nil, false, errors.New("this is no name of an extension, or no word that one answers")
	}
	return []string{l}, false, nil
}

// remembers notes a rule that goes by what was.
func (c *toRouter) remembers(r *hiss.Rule, names []*hiss.Node, do string, when, lasts bool) {
	n := &hiss.Node{Op: hiss.OpAnd, Kids: names}
	if do == "drop" {
		c.drops = append(c.drops, dropped{r, n, when, lasts})
	} else {
		c.routes = append(c.routes, c.sites(n)...)
	}
}

// when writes a rule that asks for a connection there is.
func (c *toRouter) when(r *hiss.Rule, when, names []*hiss.Node, do string, o match.Opts) ([]string, bool, error) {
	cond, err := written(&hiss.Node{Op: hiss.OpAnd, Kids: when}, func(n *hiss.Node) (string, error) {
		if asksVar(n) {
			return condition(n), nil
		}
		if n.Op != hiss.OpFact || n.Text != "connected" {
			return "", errors.New("on a router connected(...) only goes with others of its kind and with variables")
		}
		return n.Args[0].Value.Text, nil
	})
	if err != nil {
		return nil, false, err
	}
	x, err := expression(&hiss.Node{Op: hiss.OpAnd, Kids: names})
	if err != nil {
		return nil, false, err
	}
	act := match.Command(do, o) + x
	l := "if:" + cond + ";then:" + act
	rt, err := match.ParseRoute(l)
	if err != nil {
		// Only what is not there is asked for: the other way round it can be read.
		// Nothing is ever called nothing.invalid (RFC 6761).
		if r2, err2 := match.ParseRoute("if:not:" + cond + ";then:route:=nothing.invalid;else:" + act); err2 == nil {
			l, rt, err = r2.Raw, r2, nil
		}
	}
	if err != nil {
		return nil, false, fmt.Errorf("a router cannot do this: %v", err)
	}
	for _, p := range asked(rt) { // it takes them, so as to see connections to them
		if s, err := site(*p.Atom); err != nil || !c.plain[strings.ToLower(s)] && !c.plain[strings.ToLower(p.Atom.Raw)] {
			return nil, false, fmt.Errorf("a router sees connections to a site only if this policy takes it: add a line %s", p.Atom.Raw)
		}
		c.asked = append(c.asked, *p.Atom)
	}
	c.remembers(r, names, do, true, o.TTL != 0)
	return []string{l}, do == "drop", nil
}

func has(n *hiss.Node, ops ...hiss.Op) bool {
	return slices.Contains(ops, n.Op) || n.Op != hiss.OpFact && slices.ContainsFunc(n.Kids, func(k *hiss.Node) bool { return has(k, ops...) })
}

// written writes a condition as version 1 has it.
func written(n *hiss.Node, atom func(*hiss.Node) (string, error)) (string, error) {
	switch n.Op {
	case hiss.OpNot:
		s, err := written(n.Kids[0], atom)
		return "not:" + s, err
	case hiss.OpAnd, hiss.OpOr:
		var out []string
		for _, k := range split(n, n.Op) {
			s, err := written(k, atom)
			if err != nil {
				return "", err
			}
			out = append(out, s)
		}
		if len(out) == 1 {
			return out[0], nil
		}
		return string(n.Op) + ":(" + strings.Join(out, ", ") + ")", nil
	}
	return atom(n)
}

// expression writes a condition of sites.
func expression(n *hiss.Node) (string, error) {
	if !needsName(n) {
		return "", errors.New("on a router not only leaves something out of other sites: write ** and not ads.example.com for every other one")
	}
	return written(n, func(n *hiss.Node) (string, error) {
		if n.Op != hiss.OpSite {
			return "", errors.New("on a router addresses and networks have a line of their own, without and, not or for:")
		}
		if strings.ContainsAny(n.Text, " \t") {
			return "", errors.New("on a router write a space in a regular expression as \\s")
		}
		return n.Text, nil
	})
}

// needsName: it needs the name of a site to fit.
func needsName(n *hiss.Node) bool {
	switch n.Op {
	case hiss.OpAnd:
		return slices.ContainsFunc(n.Kids, needsName)
	case hiss.OpOr:
		return !slices.ContainsFunc(n.Kids, func(k *hiss.Node) bool { return !needsName(k) })
	}
	return n.Op != hiss.OpNot
}

// canAsk says why a router cannot ask for something.
func canAsk(n *hiss.Node) error {
	why := ""
	switch n.Op {
	case hiss.OpSite:
		if n.Text == "*" {
			why = "on a router * alone does not go in a policy's rules: name the sites, or write ** for every one"
		}
	case hiss.OpCall:
		why = "a router cannot ask the functions of an extension in a policy's rules yet: put this rule in a Snake App, or in the MITM tab"
	case hiss.OpFact:
		switch n.Text {
		case "connected", "extension", "time", "weekday", "night_of": // of these a rule says more than what time it is
			return nil
		case "port", "protocol":
			why = fmt.Sprintf("a router takes and blocks by address, so a rule cannot ask for the %s", n.Text)
		case "app":
			why = "a router does not see which app connects: put this rule in a Snake App"
		case "device", "group":
			why = "on a router choose the devices in the policy, not in a rule"
		case "network":
			why = "a router stays on its own network: leave network(...) out"
		default:
			why = fmt.Sprintf("a router cannot ask for %s yet", n.Text)
		}
	case hiss.OpCompare:
		if _, ok := answerOf(n); !ok && n.Kids[0].Text == "extension" {
			why = "on a router ask an extension for one word, as in extension('NAME') == 'WORD'"
		}
	}
	if why != "" {
		return errors.New(why)
	}
	for _, k := range n.Kids {
		if err := canAsk(k); err != nil {
			return err
		}
	}
	return nil
}

func options(do *hiss.Do) (o match.Opts, err error) {
	for _, a := range do.Args {
		v := a.Value.Value()
		switch a.Name {
		case "reply":
			o.Type = map[string]string{"refuse": match.TypeReject, "pretend": match.TypePretend}[v.Text]
		case "cut": // RouterRule.Keeps
		case "dns":
			o.BlockDNS = v.Num != 0
		case "reverse_dns":
			o.ReverseDNS = v.Num != 0
		case "for":
			o.TTL = time.Duration(v.Num * float64(time.Second))
		case "share":
			if v.List == nil {
				v.List = []hiss.Value{v}
			}
			for _, x := range v.List {
				o.Share = append(o.Share, x.String())
			}
		default:
			return o, fmt.Errorf("a router cannot do %s: yet", a.Name)
		}
	}
	if len(o.Share) > 0 && o.TTL == 0 {
		return o, errors.New("share: goes with for:, which says how long it holds")
	}
	if o.TTL == 0 {
		return o, nil
	}
	if o.BlockDNS {
		return o, errors.New("on a router dns: true does not go with for:")
	}
	// As it is read back: a name with a sign in it would be more than one.
	r, err := match.ParseRoute(match.Command("route", match.Opts{TTL: o.TTL, Share: o.Share}) + "a.example")
	if err != nil {
		return o, fmt.Errorf("a router cannot do this: %v", err)
	}
	if got := r.Then.Opts; got.TTL != o.TTL || !reflect.DeepEqual(lower(got.Share), lower(o.Share)) {
		return o, errors.New("a router cannot read who else it is for, or for how long")
	}
	return o, nil
}

func lower(list []string) (out []string) {
	for _, s := range list {
		out = append(out, strings.ToLower(s))
	}
	return out
}
