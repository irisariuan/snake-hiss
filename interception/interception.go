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
}

// Compile reads the text of a MITM tab. policy, if not nil, are the policy's
// rules for connections: * has the sites that they take. Lines with a mistake are
// left out and told of; if one says what is to be left out, no site is opened.
func Compile(text string, policy *hiss.Set) (*Rules, []error) {
	s, errs := hiss.Compile(text, hiss.Interception)
	if policy != nil {
		s.Also = []*hiss.Set{policy}
	}
	d := &Rules{set: s, asks: map[*hiss.Rule]bool{}, shut: s.Lost}
	for _, r := range s.Rules {
		x, err := make1(s, r, text)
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
	return d, errs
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
	for _, r := range d.rules {
		if !d.near(r, c.Site) {
			continue
		}
		for i := range r.parts {
			p := &r.parts[i]
			for j, w := range p.rules {
				w := *w
				w.Host, w.Index, w.Name = func(site string) bool { return site == c.Site || d.near(r, site) }, r.index, r.label
				w.Some, w.Late = r.some || len(d.outs) > 0, r.late
				w.Make = func(q content.Request) *content.Rule { return x.make(r, p, j, &w, q) }
				if w.Action == Set {
					set = append(set, &w)
				} else {
					out = append(out, &w)
				}
			}
		}
	}
	// What blocks ends it: a variable that is set as well comes before.
	return append(set, out...)
}

// near: the rule can be for a site, whatever else it asks for. One that names
// none is for all that are opened.
func (d *Rules) near(r *rule, site string) bool {
	return d.set.CouldFit(r.Rule, &hiss.Case{Names: []string{site}, NoVars: true})
}

// make is Rule.Make: w is the rule as it is written, the one at j of the part.
func (c *conn) make(r *rule, p *part, j int, w *content.Rule, q content.Request) *content.Rule {
	x := c.ask(&q, q.Host)
	if len(c.outs) > 0 {
		for _, o := range c.outs {
			if c.set.Fits(o, x) == hiss.YesSure {
				return nil
			}
		}
	}
	when := func(target *hiss.Node, status int) bool {
		x := x
		if status != q.Status {
			before := q
			before.Status = status
			x = c.ask(&before, q.Host)
		}
		switch c.set.Fits(&hiss.Rule{Target: target}, x) {
		case hiss.YesSure:
			return true
		case hiss.No:
			return false
		}
		// Not known: it waits for the answer, or a fact is missing.
		return status == content.AnyStatus || (!r.late || status > 0) && p.do.Name == "drop"
	}
	switch {
	case !when(p.target, q.Status):
		return nil
	case p.after && when(p.target, 0): // it was done with the request
		return nil
	case p.atom != nil && p.whole != nil && when(p.whole, q.Status): // so is this, whatever is in there
		return nil
	}
	text := func(n *hiss.Node) (string, bool) { return c.text(n, x, w, &q) }
	out := *w
	out.Make, out.Some, out.Late = nil, false, false
	if fills(p.do) {
		now, _, err := p.make(c.set, text)
		if err != nil || j >= len(now) {
			return nil // what came of it is no such text, header or path
		}
		out = *now[j]
		out.Host, out.Index, out.Name = w.Host, w.Index, w.Name
		out.Spare = spare()
	}
	if out.Action == Set {
		var once sync.Once
		out.Did = func() {
			once.Do(func() {
				if c.vars != nil {
					c.vars.Do(p.do, x, text)
				}
			})
		}
	}
	return &out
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
