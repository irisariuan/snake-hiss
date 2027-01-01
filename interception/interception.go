// Package interception carries out the rules that a policy's MITM tab has in
// version 2 of the language: which sites are opened, and what is done with their
// requests and answers. For the traffic it makes rules of package content, which
// also those of version 1 are read to.
//
//	rules, errs := interception.Compile(text, policy)
//	if rules.Opens(conn) { exchange.Rules = rules.For(conn) }
//
// What is not known, as the app that a connection is from, never makes less of
// what blocks: such a drop counts. A line with ! of which it is not known if it
// is for a connection leaves that one closed.
package interception

import (
	"cmp"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/content"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// Set is the action of a content rule that gives a variable a value. It is done
// by Rule.Did.
const Set = "set"

// Rules are those of a MITM tab.
type Rules struct {
	set   *hiss.Set
	rules []*rule // that do more than to open a site, those that set first
	// outs are the lines with ! that ask for something of the request.
	outs []*hiss.Rule
	asks map[*hiss.Rule]bool
	shut bool
	any  bool
	// compared are the rules of which some do not go together, if the lines have no
	// order: counts has the same. torn blocks, see blocksTorn.
	compared []*hiss.Rule
	counts   map[*hiss.Rule]bool
	torn     []*content.Rule
	// changes are all that change something, and changed has their numbers, by their rule.
	changes *changes
	changed map[*content.Rule]int
	// fakes has the place of each part that answers by itself, see faked.
	fakes map[*part]int
}

// Compile reads the text of a MITM tab. policy, if not nil, are the policy's
// rules for connections: * has the sites that they take. Lines with a mistake are
// left out and told of; if one says what is to be left out, no site is opened.
func Compile(text string, policy *hiss.Set) (*Rules, []error) {
	return CompileAll([]string{text}, policy)
}

// CompileAll is Compile for a policy that uses rule lists: the texts are its own one and
// those of the lists, and decide together (hiss.Join).
func CompileAll(texts []string, policy *hiss.Set) (*Rules, []error) {
	var sets []*hiss.Set
	var errs []error
	for _, text := range texts {
		s, bad := hiss.Compile(text, hiss.Interception)
		sets, errs = append(sets, s), append(errs, bad...)
	}
	s, err := hiss.Join(sets...)
	if err != nil {
		errs = append(errs, err)
	}
	if policy != nil {
		s.Also = []*hiss.Set{policy.Naming()}
	}
	d := &Rules{set: s, asks: map[*hiss.Rule]bool{}, shut: s.Lost}
	for _, r := range s.Rules {
		x, err := make1(s, r, texts[r.Part])
		if err != nil { // the check has told of it
			d.shut = d.shut || r.Out
			continue
		}
		if r.Out {
			if x.path || x.request {
				d.outs, d.asks[r] = append(d.outs, r), true
			}
			continue
		}
		if d.any = true; len(x.parts) > 0 {
			d.rules = append(d.rules, x)
		}
	}
	if s.Ordered() {
		return d, errs
	}
	d.counts = map[*hiss.Rule]bool{}
	for _, x := range d.rules {
		if x.Excludes() || x.Does("set") != nil {
			d.counts[x.Rule] = true
			d.compared = append(d.compared, x.Rule)
		}
	}
	for _, x := range d.rules {
		x.rivals = x.Excludes() && slices.ContainsFunc(d.compared, func(o *hiss.Rule) bool { return o != x.Rule && o.Excludes() && !hiss.Apart(o, x.Rule) })
	}
	d.changes, d.changed = compare(s, d.rules), map[*content.Rule]int{}
	for i, c := range d.changes.all {
		d.changed[c.w] = i
	}
	if !s.OldPolicy() {
		d.fakes = faked(s, d.rules)
	}
	if len(texts) > 1 {
		d.torn, _, _ = (&part{do: &hiss.Do{Name: "drop"}}).make(s, nil)
	}
	return d, errs
}

// faked is the order in which those that answer by themselves are asked, as the first one
// of which the text is found does. So one that waits for a text stands before those that are
// certain: whether it comes before them is known once the text is found.
func faked(s *hiss.Set, rules []*rule) map[*part]int {
	type fake struct {
		r *hiss.Rule
		p *part
	}
	var list []fake
	for _, x := range rules {
		for i := range x.parts {
			if p := &x.parts[i]; p.do.Name == "fake" {
				list = append(list, fake{x.Rule, p})
			}
		}
	}
	order := func(a, b fake) int {
		x, _ := s.Weight(a.r)
		y, _ := s.Weight(b.r)
		waits := 0
		if (a.p.atom == nil) != (b.p.atom == nil) {
			if waits = 1; a.p.atom != nil {
				waits = -1
			}
		}
		return cmp.Or(y-x, waits, a.r.Part-b.r.Part, b.r.Priority()-a.r.Priority())
	}
	slices.SortStableFunc(list, order)
	out := map[*part]int{}
	for len(list) > 0 {
		// Of the same number the smaller site comes first.
		k := 0
		for i := 1; i < len(list) && list[0].p.atom != nil && order(list[0], list[i]) == 0; i++ {
			if hiss.Smaller(list[i].r, list[k].r) {
				k = i
			}
		}
		out[list[k].p] = len(out)
		list = slices.Delete(list, k, k+1)
	}
	return out
}

// Set are the rules as the language has them, for * in the policy's own rules
// (hiss.Set.Also).
func (d *Rules) Set() *hiss.Set { return d.set }

// Conn is what is known of a connection.
type Conn struct {
	Site   string // its name, in small letters
	Addr   netip.Addr
	Device string
	Policy int
	// Facts tells app, device, group, network, port and protocol. ok false: that
	// is not known. nil: none of them is.
	Facts func(fact string, in map[string]*hiss.Node) (v hiss.Value, ok bool)
	// Sessions has the variables, and which sites the device is connected with.
	// nil: a variable is as it was written.
	Sessions *ruleset.Sessions
}

// Any reports whether some site can be opened.
func (d *Rules) Any() bool { return d != nil && d.any && !d.shut }

// Opens reports whether the site of a connection is opened: a rule names it that
// can be for the connection, and no line with ! leaves it out.
func (d *Rules) Opens(c Conn) bool {
	if !d.Any() || c.Site == "" || d.Excludes(c) {
		return false
	}
	return slices.ContainsFunc(d.set.Could(d.of(c).ask(nil, ""), ""), func(r *hiss.Rule) bool { return r.Covers(c.Site) })
}

// Excludes reports whether a line with ! leaves the site out, whatever else
// opens it. One that is for some requests only does not.
func (d *Rules) Excludes(c Conn) bool {
	if d == nil {
		return false
	}
	if d.shut {
		return true
	}
	left, open := d.set.LeavesOut(d.of(c).ask(nil, ""))
	return left != nil || slices.ContainsFunc(open, func(r *hiss.Rule) bool { return !d.asks[r] })
}

// conn is a connection that the rules are asked about.
type conn struct {
	*Rules
	Conn
	vars *ruleset.Vars
	mu   sync.Mutex
	made map[*part]filled
}

func (d *Rules) of(c Conn) *conn {
	x := &conn{Rules: d, Conn: c}
	if c.Sessions != nil && len(d.set.Vars) > 0 {
		x.vars = c.Sessions.Vars(c.Policy, c.Device, hiss.Interception.Name, d.set)
	}
	return x
}

// ask is what the rules are asked with. q nil: there is no request yet.
func (c *conn) ask(q *content.Request, host string) *hiss.Case {
	x := &hiss.Case{Names: []string{c.Site}, Addr: c.Addr, Ask: func(fact string, in map[string]*hiss.Node) (v hiss.Value, ok bool) {
		switch fact {
		case "connected", "time", "weekday":
			if c.Sessions == nil {
				return v, false
			}
			return c.Sessions.Fact(c.Device, fact, in)
		case "method", "param", "request_header", "request_headers", "request_url":
			if q == nil {
				return v, false
			}
			return ofRequest(q, fact, in)
		case "status", "response_header", "response_headers":
			if q == nil || q.Status <= 0 {
				return v, false
			}
			return ofAnswer(q, fact, in)
		case "anywhere", "request_body", "response_body", "messages", "messages_sent", "messages_received":
			return v, false
		}
		if c.Facts == nil {
			return v, false
		}
		return c.Facts(fact, in)
	}}
	if q != nil {
		x.Names, x.Path = []string{q.Host}, q.Path
	}
	if c.vars != nil {
		x.Var = c.vars.Now()
	}
	return x
}

// spare is how much a rule may write that has something of the request in it.
func spare() *atomic.Int64 {
	n := &atomic.Int64{}
	n.Store(maxSpare)
	return n
}

func texts(list []string) hiss.Value {
	var v hiss.Value // none: it is known that there is none
	for _, s := range list {
		v.Kind = hiss.Text
		v.List = append(v.List, hiss.Value{Kind: hiss.Text, Text: s})
	}
	return v
}

func header(h map[string][]string, in map[string]*hiss.Node) hiss.Value {
	var out []string
	for name, list := range h {
		if strings.EqualFold(name, in["name"].Text) {
			for _, s := range list {
				out = append(out, strings.TrimSpace(s))
			}
		}
	}
	return texts(out)
}

func ofRequest(q *content.Request, fact string, in map[string]*hiss.Node) (v hiss.Value, ok bool) {
	switch fact {
	case "method":
		return hiss.Value{Kind: hiss.Word, Text: strings.ToUpper(q.Method)}, true
	case "param":
		return texts(q.Query.Values(in["name"].Text)), true
	case "request_header":
		return header(q.Header, in), true
	case "request_headers":
		return texts(content.HeaderLines(q.Header)), true
	}
	if q.URL == nil {
		return v, false
	}
	return hiss.Value{Kind: hiss.Text, Text: content.Address(q.URL, q.Host)}, true
}

func ofAnswer(q *content.Request, fact string, in map[string]*hiss.Node) (hiss.Value, bool) {
	switch fact {
	case "status":
		return hiss.Value{Kind: hiss.Number, Num: float64(q.Status)}, true
	case "response_header":
		return header(q.Answer, in), true
	}
	return texts(content.HeaderLines(q.Answer)), true
}

// For are the rules for the contents of a connection, in the order in which they
// are done. Each is asked again for each request (content.Rule.Make), so what
// they say of the time or a variable is what it is then.
func (d *Rules) For(c Conn) []*content.Rule {
	if !d.Any() {
		return nil
	}
	x := d.of(c)
	var set, out []*content.Rule
	where := map[*content.Rule]spot{}
	// Whose connection it is does not change, as other facts do.
	who := &hiss.Case{Names: []string{c.Site}, NoVars: true, Ask: func(fact string, in map[string]*hiss.Node) (v hiss.Value, ok bool) {
		if c.Facts == nil || fact != "app" && fact != "device" && fact != "group" {
			return v, false
		}
		return c.Facts(fact, in)
	}}
	for _, r := range d.rules {
		if !d.set.CouldFit(r.Rule, who) {
			continue
		}
		for i := range r.parts {
			p := &r.parts[i]
			for j, w := range p.rules {
				w := *w
				w.Host, w.Index, w.Name = func(site string) bool { return site == c.Site || d.near(r, site) }, r.index, r.label
				var ch *change
				if d.changes != nil {
					if n, had := d.changed[p.rules[j]]; had {
						ch = d.changes.all[n]
					}
					at := d.place(r, p, &w, ch)
					w.Together, where[&w] = at.together, at
				}
				w.Some, w.Late = r.some || len(d.outs) > 0 || r.rivals || ch != nil && d.changes.tangled, r.heads
				w.Make = func(q content.Request) *content.Rule { return x.make(r, p, j, &w, q, false) }
				if ch != nil && ch.before != nil {
					// It sees what its own text made, and nothing of what another one did.
					w := w
					w.Make = func(q content.Request) *content.Rule { return x.make(r, p, j, &w, q, true) }
					where[&w] = spot{rank: 2}
					out = append(out, &w)
				}
				if w.Action == Set {
					set = append(set, &w)
				} else {
					out = append(out, &w)
				}
			}
		}
	}
	for _, w := range d.torn {
		w := *w
		w.Host, w.Some = func(site string) bool { return true }, true
		w.Make = func(q content.Request) *content.Rule { return x.blocksTorn(&w, q) }
		out = append(out, &w)
	}
	if d.changes != nil {
		slices.SortStableFunc(out, func(a, b *content.Rule) int { return where[a].order(where[b]) })
	}
	// What blocks ends it: a variable that is set as well comes before.
	return append(set, out...)
}

// near: the rule can be for a site, whatever else it asks for. One that names
// none is for all that are opened.
func (d *Rules) near(r *rule, site string) bool {
	return d.set.CouldFit(r.Rule, &hiss.Case{Names: []string{site}, NoVars: true})
}

// fitting are the rules to compare that certainly fit a request now.
func (c *conn) fitting(x *hiss.Case, w *content.Rule, q content.Request) []*hiss.Rule {
	get := func() any {
		var out []*hiss.Rule
		for _, r := range c.compared {
			if c.set.Fits(r, x) == hiss.YesSure {
				out = append(out, r)
			}
		}
		return out
	}
	type at struct {
		c      *conn
		status int
	}
	return now(w, q).First(at{c, q.Status}, get).([]*hiss.Rule)
}

// now keeps what is the same for all rules that are asked: variables and the time change
// between two messages.
func now(w *content.Rule, q content.Request) *content.Done {
	if w.Where == content.InMessage {
		return q.Asked
	}
	return q.Done
}

// keeping are the changes that are made, see kept.
type keeping struct {
	is           bits
	one, against *hiss.Rule
}

func (c *conn) keeps(x *hiss.Case, w *content.Rule, q content.Request) keeping {
	get := func() any {
		is, one, against := c.changes.kept(func(r *hiss.Rule) bool { return c.set.Fits(r, x) == hiss.YesSure })
		return keeping{is, one, against}
	}
	type at struct {
		c      *conn
		status int
		keeps  bool
	}
	return now(w, q).First(at{c, q.Status, true}, get).(keeping)
}

// blocksTorn blocks a request for which a list and the policy, or two lists, say
// different things and nothing tells which counts. It is refused when rules are saved,
// so only a list that changed by itself can bring it. (Of two that both wait for a text in
// what is sent the first counts.)
func (c *conn) blocksTorn(w *content.Rule, q content.Request) *content.Rule {
	x := c.ask(&q, q.Host)
	if c.vars != nil {
		x.Var = q.Done.First(c, func() any { return x.Var }).(func(string) (hiss.Value, bool))
	}
	if slices.ContainsFunc(c.outs, func(o *hiss.Rule) bool { return c.set.Fits(o, x) == hiss.YesSure }) {
		return nil
	}
	_, one, against := c.set.Counts(c.fitting(x, w, q), x)
	if against == nil && c.changes.tangled {
		k := c.keeps(x, w, q)
		one, against = k.one, k.against
	}
	if against == nil {
		return nil
	}
	out := *w
	for _, r := range c.rules {
		if r.Rule == one {
			out.Index, out.Name = r.index, r.label
		}
	}
	out.Make, out.Some = nil, false
	return &out
}

// make is Rule.Make: w is the rule as it is written, the one at j of the part. What looks
// for a text stands at two places if its own text can have changed that one: behind is the
// one behind these changes, and only one of the two is for a request.
func (c *conn) make(r *rule, p *part, j int, w *content.Rule, q content.Request, behind bool) *content.Rule {
	x := c.ask(&q, q.Host)
	// Whether a rule is for a request goes by the variables as they were when it
	// began, so what it sets itself never blocks it halfway. What is written has
	// them as they are now, and each message goes by them anew.
	current := *x
	if c.vars != nil && w.Where != content.InMessage {
		x.Var = q.Done.First(c, func() any { return x.Var }).(func(string) (hiss.Value, bool))
	}
	// What blocks counts also if it is not known whether it is for this one.
	blocks := p.do.Name == "drop" || p.do.Name == "run" && p.do.Arg("on_fail") != nil
	for _, o := range c.outs {
		if is := c.set.Fits(o, x); is == hiss.YesSure || is == hiss.Maybe && !blocks {
			return nil
		}
	}
	is := c.set.Fits(&hiss.Rule{Target: p.target}, x)
	switch is {
	case hiss.No:
		return nil
	case hiss.Maybe:
		// It waits for the answer, or a fact is missing.
		if q.Status != content.AnyStatus && (!blocks || r.late && q.Status == 0) {
			return nil
		}
	}
	// does finds what counts of those that fit and those of which a text was found.
	var does func(found []*hiss.Rule) func(*hiss.Rule, *hiss.Do) bool
	one := r.Rule
	if c.counts[r.Rule] && (p.do.Name == "set" || p.do.Name == "drop" || p.do.Name == "fake" || p.do.Name == "rewrite") {
		list := c.fitting(x, w, q)
		own := !slices.Contains(list, r.Rule)
		if own { // with the text that was found, so that is asked no more
			found := *one
			found.Target, one = p.target, &found
		}
		does = func(found []*hiss.Rule) func(*hiss.Rule, *hiss.Do) bool {
			list := append(slices.Clone(list), found...)
			slices.SortStableFunc(list, func(a, b *hiss.Rule) int { return cmp.Or(a.Part-b.Part, a.Pos-b.Pos) })
			does, _, _ := c.set.Counts(list, x)
			return does
		}
		var is func(*hiss.Rule, *hiss.Do) bool
		if own {
			is = does([]*hiss.Rule{one})
		} else {
			type at struct {
				c      *conn
				counts int
			}
			is = now(w, q).First(at{c, q.Status}, func() any { return does(nil) }).(func(*hiss.Rule, *hiss.Do) bool)
		}
		if !is(one, p.do) {
			return nil
		}
	}
	if n, had := c.changed[p.rules[j]]; had && c.changes.tangled && q.Status != content.AnyStatus {
		switch ch := c.changes.all[n]; {
		case ch.looks:
			if ch.before != nil && behind != ch.before.meets(c.keeps(x, w, q).is) {
				return nil
			}
		case is == hiss.Maybe: // it blocks, so nothing else takes its place
		case !c.keeps(x, w, q).is.has(n):
			return nil
		}
	}
	// A drop is asked at each place, as what it goes by may have changed. The
	// others are done once for a request, and for each message.
	once := p.do.Name == "record" || p.do.Name == "set"
	if once && w.Where != content.InMessage && q.Done.Has(p.do) {
		return nil
	}
	text := func(n *hiss.Node) (string, bool) { return c.text(n, &current, w, &q) }
	out := *w
	if fills(p.do) {
		now := c.filled(p, text)
		if j >= len(now) {
			return nil // what came of it is no such text, header or path
		}
		out = *now[j]
		out.Host, out.Index, out.Name, out.Late = w.Host, w.Index, w.Name, w.Late
		out.Spare = spare()
	}
	out.Make, out.Some = nil, false
	if once {
		done := q.Done
		if done == nil || w.Where == content.InMessage {
			done = &content.Done{}
		}
		sets := now(w, q).First(setsOf{c}, func() any { return &setting{} }).(*setting)
		out.Did = func() {
			if !done.Add(p.do) || out.Action != Set || c.vars == nil {
				return
			}
			sets.add(given{one, one != r.Rule, p.do, func() {
				c.vars.Do(p.do, func(n *hiss.Node) (hiss.Value, bool) { return c.value(n, &current, text) })
			}}, does)
		}
	}
	return &out
}

// setsOf is the key of those of a connection.
type setsOf struct{ c *conn }

// setting are the rules that give variables a value, for one request or message.
type setting struct {
	mu   sync.Mutex
	all  []given
	last map[string]*hiss.Do // what gave each variable its value
}

// given is one of them. found: it waited for a text.
type given struct {
	rule  *hiss.Rule
	found bool
	do    *hiss.Do
	set   func()
}

// add gives the variable the value of the one that counts, of those that were added. One
// that was found earlier can count again, if the new one only takes another one away.
func (s *setting) add(g given, does func([]*hiss.Rule) func(*hiss.Rule, *hiss.Do) bool) {
	if does == nil {
		g.set()
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.all = append(s.all, g)
	var found []*hiss.Rule
	for _, x := range s.all {
		if x.found {
			found = append(found, x.rule)
		}
	}
	name := g.do.Args[0].Value.Text
	is := does(found)
	for _, x := range s.all {
		if x.do.Args[0].Value.Text != name || !is(x.rule, x.do) {
			continue
		}
		if s.last[name] != x.do {
			if s.last == nil {
				s.last = map[string]*hiss.Do{}
			}
			s.last[name] = x.do
			x.set()
		}
		return
	}
}

// value is what a variable becomes. What is from the request or the answer is
// written as $path is: the variable can be put into a page later.
func (c *conn) value(n *hiss.Node, x *hiss.Case, text func(n *hiss.Node) (string, bool)) (v hiss.Value, ok bool) {
	if n.Fills {
		s, ok := text(n)
		return hiss.Value{Kind: hiss.Text, Text: s}, ok
	}
	if v, ok = c.set.Eval(n, x); n.Op != hiss.OpFact {
		return v, ok
	}
	if len(v.List) > 0 {
		v = v.List[0]
	}
	if v.Kind == hiss.Text {
		v.Text = content.Safe(v.Text, true)
	}
	return v, ok
}

// filled are the rules of a part with what "$name" stands for now. Those of the
// time before are kept, as each place of a request asks for the same.
func (c *conn) filled(p *part, text func(n *hiss.Node) (string, bool)) []*content.Rule {
	var key strings.Builder
	for _, a := range p.do.Args {
		for _, n := range append([]*hiss.Node{a.Value}, a.Value.Kids...) {
			if later(n) && n.Op != hiss.OpList {
				s, _ := text(n)
				key.WriteString(s + "\x00")
			}
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	was, had := c.made[p]
	if !had || was.key != key.String() {
		was.key = key.String()
		was.rules, _, _ = p.make(c.set, text)
		if c.made == nil {
			c.made = map[*part]filled{}
		}
		c.made[p] = was
	}
	return was.rules
}

type filled struct {
	key   string
	rules []*content.Rule
}

// text is an argument for a request. Its parts are written so that they cannot
// be a tag or end a text, as they may come from whoever made a link.
func (c *conn) text(n *hiss.Node, x *hiss.Case, w *content.Rule, q *content.Request) (string, bool) {
	if !n.Fills {
		v, ok := c.set.Eval(n, x)
		return v.String(), ok
	}
	var parts map[string]string
	return c.set.Text(n, x, func(name string) (string, bool) {
		if parts == nil {
			u := q.URL
			if u == nil {
				return "", false
			}
			if u.Path == "" {
				u = &url.URL{Scheme: u.Scheme, Path: "/", RawQuery: u.RawQuery}
			}
			parts = content.Parts(q.Method, q.Host, u, markup(w, q))
		}
		s, ok := parts[name]
		return s, ok
	})
}

// markup: what is written may be read as HTML. A variable may end up there.
func markup(w *content.Rule, q *content.Request) bool {
	kind := ""
	switch {
	case w.Action == Set:
		return true
	case w.Fake != nil:
		kind = w.Fake.Header.Get("Content-Type")
	case w.Direction == content.Download && (w.Where == content.Body || w.Where == content.Whole):
		kind = q.Answer.Get("Content-Type")
	}
	kind = strings.ToLower(kind)
	return strings.Contains(kind, "html") || strings.Contains(kind, "xml")
}
