package convert

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
)

// Policy converts the rules of a policy: its apps (app:..., and !app: for those
// it leaves out), sites, addresses and networks, each line as a person writes it.
// A policy with a switch for all traffic takes ** besides.
func Policy(lines []string, o Options) Result {
	lines = each(lines)
	c := &converter{Options: o, place: hiss.Connections, tags: map[string]*tag{}, told: map[string]bool{}}
	c.findTags(lines)
	kinds := map[string]int{}
	groups := match.Group(lines)
	for _, l := range groups {
		c.findFirst(strings.TrimSpace(l.Text))
	}
	c.early()
	texts := make([]string, len(groups))
	for i, l := range groups {
		texts[i] = l.Text
	}
	already := c.already(texts, func(i int) bool {
		s := strings.TrimSpace(texts[i])
		return match.IsRoute(s) || dropRe.MatchString(s) || s[0] == '@'
	})
	for i, l := range groups {
		r := &rule{line: l.First + 1, old: strings.TrimSpace(l.Text)}
		c.rules = append(c.rules, r)
		if already[i] {
			c.lose(r, errNewer.Error())
		} else if err := c.policy(r, kinds); err != nil {
			c.lose(r, err.Error())
		} else if strings.Contains(r.old, "\n") && strings.Contains(r.old, "#") {
			c.note(r.line, "the comments inside of this rule are gone")
		}
	}
	if kinds["rules"] > 1 && kinds["drop"] > 0 && kinds["route"] > 0 {
		c.note(kinds["at"], "of several if:, route: and drop[ttl=...]: rules for one lookup the last one counted: now drop comes before route")
	}
	c.join()
	c.define()
	return c.finish()
}

// join puts apps and sites together: a policy that has both takes those sites
// from those apps alone. If its rules for sites only block or leave out, it takes
// all else of the apps.
func (c *converter) join() {
	var apps []string
	some, routes := false, false
	for _, r := range c.rules {
		if r.app != "" && !slices.Contains(apps, r.app) {
			apps = append(apps, r.app)
		}
		some, routes = some || r.plain, routes || r.plain && r.routes
	}
	if len(apps) == 0 || !some {
		return
	}
	c.who = apps[0]
	if len(apps) > 1 {
		name := c.free("apps")
		c.who = "$" + name
		c.rules = append([]*rule{{line: 1, defines: true, new: []string{"const " + name + " = " + strings.Join(apps, " or ")}}}, c.rules...)
	}
	if routes {
		for _, r := range c.rules {
			if r.app != "" {
				r.new, r.comment, r.key = nil, "# "+r.old+": see the if below", ""
			}
		}
	}
}

func (c *converter) policy(r *rule, kinds map[string]int) error {
	s := r.old
	if s == "" || strings.HasPrefix(s, "#") {
		r.comment = s
		return nil
	}
	if s[0] == '@' { // @name and the like, about a rule list
		r.comment = "# " + s
		return nil
	}
	if !match.IsRoute(s) && appRe.MatchString(s) {
		return c.appLine(r)
	}
	r.plain, r.routes = true, s[0] != '!' && !dropRe.MatchString(s)
	if match.IsRoute(s) {
		return c.route(r, kinds)
	}
	bare := match.StripComment(s)
	if !strings.Contains(s, "\n") {
		r.comment = strings.TrimSpace(strings.TrimPrefix(s, bare))
		if !strings.HasPrefix(r.comment, "#") {
			r.comment = ""
		}
	}
	if a, out, err := address(bare); a != "" || err != nil {
		if err != nil {
			return err
		}
		if out {
			r.new = []string{"!" + a}
		} else {
			r.is(a, "", fourth)
		}
		return nil
	}
	return c.domain(r, bare, "", kinds)
}

var dropRe = regexp.MustCompile(`(?i)^drop\s*[:\[]`)

// address reads cidr:, ip:, asn: and an address alone.
func address(s string) (a string, out bool, err error) {
	s, out = strings.CutPrefix(s, "!")
	s = strings.TrimSpace(s)
	word, v, ok := strings.Cut(s, ":")
	switch word = strings.ToLower(strings.TrimSpace(word)); {
	case ok && word == "asn":
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(v)), "AS"), 10, 32)
		if err != nil || out {
			return "", out, errors.New("a network number, as in asn:13335")
		}
		return "AS" + strconv.FormatUint(n, 10), out, nil
	case ok && (word == "cidr" || word == "ip"):
		s = strings.TrimSpace(v)
	default:
		ok = false
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String(), out, nil
	}
	if p, err := netip.ParseAddr(s); err == nil {
		if p.Zone() != "" {
			return "", out, fmt.Errorf("%q: an address goes without its zone, the part from %% on", s)
		}
		return p.String(), out, nil
	}
	if ok {
		return "", out, fmt.Errorf("%q is no address", s)
	}
	return "", out, nil
}

// domain converts a rule for names, with app in front of it if it is for one
// app only.
func (c *converter) domain(r *rule, s, app string, kinds map[string]int) error {
	set, errs := match.Compile([]string{s})
	if len(errs) > 0 {
		return errors.New(errs[0].Error)
	}
	p, err := match.Parse(s)
	if err != nil {
		return err
	}
	if m := p.Mistake(); m != "" {
		return errors.New(m)
	}
	with := func(target string) string {
		if app == "" {
			return target
		}
		if strings.Contains(target, " or ") {
			target = "(" + target + ")"
		}
		return app + " and " + target
	}
	switch p.Kind {
	case match.Script:
		c.extension(r, p)
		return nil
	case match.ASN:
		if app != "" {
			return errors.New("version 1 does not block a network number for one app, so the rule never counted")
		}
		r.is("AS"+strings.TrimPrefix(p.Value, "AS"), drop(p.Opts), first)
		r.dns = p.Opts.BlockDNS
		return nil
	case match.CIDR:
		one := p.Value
		if n, err := netip.ParsePrefix(one); err == nil && n.IsSingleIP() {
			one = n.Addr().String()
		}
		a := with(one)
		switch {
		case p.To != "" && !p.Browser:
			r.is(a, " -> redirect("+p.To+")", second)
			r.own = app != ""
		case p.Drop || p.Browser:
			r.is(a, drop(p.Opts), first)
			r.dns = p.Opts.BlockDNS
		default:
			r.is(a, "", fourth)
		}
		return nil
	}
	target, err := c.target(p)
	if err != nil {
		return err
	}
	target = with(target)
	if groupRe.MatchString(p.Value) { // the same as (www.example|api.example)
		if x, err := tree(p.Value); err == nil {
			if s, err := names(x); err == nil {
				defer func() {
					if r.key != "" {
						r.key = with(s)
					}
				}()
			}
		}
	}
	switch {
	case p.Negate:
		r.new = []string{leave(target)}
	case p.Browser:
		c.note(r.line, "redirect[mode=browser]: is gone, and such a rule blocks its site")
		r.is(target, " -> drop", second)
	case p.To != "":
		r.is(target, " -> redirect("+p.To+")", second)
		r.own = app != ""
	case p.Drop && len(set.Steps) > 0:
		if app != "" {
			return errors.New("version 1 does not block for a time for one app, so the rule never counted")
		}
		kinds["drop"], kinds["at"] = 1, r.line
		kinds["rules"]++
		return c.session(r, target, "drop", p.Opts, true)
	case p.Drop:
		r.is(target, drop(p.Opts), first)
		r.dns = p.Opts.BlockDNS
	case p.Session:
		return c.session(r, target, "route", p.Opts, false)
	default:
		r.is(target, routes(target, nil), fourth)
	}
	return nil
}

// routes is what a line that routes says of it: nothing if that goes without
// saying.
func routes(target string, in []string) string {
	if len(in) == 0 && !strings.Contains(target, "not ") {
		return ""
	}
	return " -> route" + args(in)
}

// groupRe is a name with a group in it, and not a group of whole names.
var groupRe = regexp.MustCompile(`^[a-z0-9.-]*\([a-z0-9.|-]+\)[a-z0-9.-]*$`)

// target is what a pattern is for.
func (c *converter) target(p match.Pattern) (string, error) {
	if p.Kind != match.Expression {
		return site(p)
	}
	if groupRe.MatchString(p.Value) {
		return p.Value, nil // (www|api).example means the same in both
	}
	x, err := tree(p.Value)
	if err != nil {
		return "", err
	}
	return names(x)
}

// leave writes a line that leaves a target out.
func leave(target string) string {
	if strings.Contains(target, " ") {
		target = "(" + target + ")"
	}
	return "!" + target
}

func drop(o match.Opts) string {
	return " -> drop" + args(dropArgs(o))
}

func dropArgs(o match.Opts) (out []string) {
	switch o.Type {
	case match.TypePretend:
		out = append(out, "reply: pretend")
	case match.TypeReject:
		out = append(out, "reply: refuse")
	}
	if o.BlockDNS {
		out = append(out, "dns: true")
	}
	return out
}

func args(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return "(" + strings.Join(list, ", ") + ")"
}

const noSession = "this rule did not say how long it holds, and the settings did: now it counts only while it fits. Write how long, as in -> route(for: 10m)"

// session converts a rule that remembers something for a device. step: of
// several for the same the last one counts.
func (c *converter) session(r *rule, target, do string, o match.Opts, step bool) error {
	target, do, sets, err := c.step(r, target, do, o)
	if err != nil {
		return err
	}
	for _, s := range sets {
		if strings.HasPrefix(s, "var ") {
			c.vars = append(c.vars, &rule{line: r.line, defines: true, new: []string{s}})
		} else {
			r.new = append(r.new, s)
		}
	}
	rank := third
	if strings.HasPrefix(do, " -> drop") {
		rank = first + 1
	}
	r.is(target, do, rank)
	r.step = step
	return nil
}

// step is a rule that remembers, as a target and what is done. sets are lines
// that go in front.
func (c *converter) step(r *rule, target, do string, o match.Opts) (_, _ string, sets []string, err error) {
	bad := func(s string) (string, string, []string, error) { return "", "", nil, errors.New(s) }
	var in []string
	if do == "drop" {
		in = dropArgs(o)
	} else if o.ReverseDNS {
		in = append(in, "reverse_dns: true")
	}
	if do == "route" && strings.Contains(target, "not ") {
		c.once(r.line, "not: in a route: or if: rule left out a site by the name asked for or an alias of it, each by itself: now it leaves it out if any of these names fits")
	}
	done := func() string {
		if do == "drop" {
			return " -> drop" + args(in)
		}
		return routes(target, in)
	}
	if o.Permanent() {
		switch {
		case len(o.Share) > 0:
			return bad("a rule that holds for ever (ttl=-1) for other devices has no form in version 2")
		case o.SetMode() == match.SetOff:
			return bad("set=off ends what another rule began, which has no form in version 2: a var that both set can do it, as in on lookup(off.example) -> set($on, false)")
		case o.SetMode() == match.SetOn:
			c.once(r.line, "a rule that holds for ever (ttl=-1) began to count with the first lookup: now it always counts")
			return target, done(), nil, nil
		}
		v := c.free(fmt.Sprintf("switched_%d", len(c.vars)+1))
		on := "on lookup(" + target + ")"
		if strings.Contains(target, " ") {
			on = "on lookup(**) and (" + target + ")"
			target = "(" + target + ")"
		}
		target += " and $" + v
		return target, done(), []string{"var " + v + " = false", on + " -> set($" + v + ", not $" + v + ")"}, nil
	}
	ttl := o.TTL
	if ttl == 0 {
		ttl = c.Session
	}
	switch {
	case ttl > 0:
		in = append(in, "for: "+long(ttl))
	case o.OnLookup || len(o.Share) > 0 || do == "drop" && !o.Plain():
		return bad("say how long it holds (ttl=)")
	default:
		c.once(r.line, noSession)
	}
	var who []string
	for _, s := range o.Share {
		if strings.EqualFold(s, match.ShareGlobal) { // that is all the others too
			who = []string{"global"}
			break
		}
		who = append(who, text(s))
	}
	if len(who) == 1 {
		in = append(in, "share: "+who[0])
	} else if len(who) > 1 {
		in = append(in, "share: ["+strings.Join(who, ", ")+"]")
	}
	if o.OnLookup {
		if strings.Contains(target, " ") {
			target = "on lookup(**) and (" + target + ")"
		} else if strings.HasPrefix(target, "(") {
			target = "on lookup" + target
		} else {
			target = "on lookup(" + target + ")"
		}
	}
	return target, done(), nil, nil
}

func (c *converter) extension(r *rule, p match.Pattern) {
	in := text(p.Value)
	if p.OnFailBlock {
		in += ", on_fail: drop"
	}
	say := "yes"
	if p.Is != "" {
		say = strings.ToLower(p.Is)
	}
	r.new = []string{
		"extension(" + in + ") == " + text(say) + " -> route",
		"extension(" + in + ") == 'block' -> drop",
	}
}

// findFirst keeps the sites that come before what an if: blocks: those that an
// if: asks about, and those of session: rules.
func (c *converter) findFirst(s string) {
	if match.IsRoute(s) {
		if rt, err := match.ParseRoute(s); err == nil && rt.If != nil {
			for _, x := range rt.If.Positive() {
				c.before = append(c.before, *x.Atom)
			}
		}
	} else if p, err := match.Parse(s); err == nil && p.Session {
		c.before = append(c.before, p.Plain())
	}
}

// under is a name that all sites of a pattern are or are below; "": any.
func under(p match.Pattern) string {
	switch p.Kind {
	case match.Suffix, match.Exact, match.Subdomains:
		return p.Value
	case match.Glob:
		_, s, _ := strings.Cut(p.Value[strings.LastIndexAny(p.Value, "*?")+1:], ".")
		return s
	}
	return ""
}

// early are the sites that come before what an if: blocks, to be found by name.
type early struct {
	all  []string         // each once
	wide []string         // those that can be anywhere, as ~word
	at   map[string][]int // by under
	in   map[string][]int // by each name that they are at or below
	// The names of a const for all, and for those of wide; "": not needed.
	allName, wideName string
}

// early sorts the sites that c.before has.
func (c *converter) early() {
	e := &c.first
	e.at, e.in = map[string][]int{}, map[string][]int{}
	seen := map[string]bool{}
	for _, p := range c.before {
		s, err := c.target(p)
		if err != nil || seen[s] { // a rule with a mistake is lost itself
			continue
		}
		seen[s] = true
		e.all = append(e.all, s)
		u, n := under(p), len(e.all)-1
		if u == "" {
			e.wide = append(e.wide, s)
			continue
		}
		e.at[u] = append(e.at[u], n)
		for ok := true; ok; _, u, ok = strings.Cut(u, ".") {
			e.in[u] = append(e.in[u], n)
		}
	}
}

// maxOut is how many sites a rule leaves out by itself: more are a const.
const maxOut = 5

// near are the sites found by name that can also fit x; all: it takes all to
// be sure, or there are more than maxOut.
func (e *early) near(x *match.Expr) (list []string, all bool) {
	atoms := x.Positive()
	if nameless(x) || slices.ContainsFunc(atoms, func(a *match.Expr) bool { return under(*a.Atom) == "" }) {
		return nil, true
	}
	add := func(at []int) {
		for _, n := range at {
			if len(list) > maxOut {
				return
			}
			if !slices.Contains(list, e.all[n]) {
				list = append(list, e.all[n])
			}
		}
	}
	for _, a := range atoms {
		u := under(*a.Atom)
		add(e.in[u])
		for _, u, ok := strings.Cut(u, "."); ok; _, u, ok = strings.Cut(u, ".") {
			add(e.at[u])
		}
	}
	return list, len(list) > maxOut
}

// but leaves the sites out of a drop in an if: that come before it.
func (c *converter) but(target string, x *match.Expr) string {
	e := &c.first
	short := func(list []string, name *string, base string) []string {
		if len(list) <= maxOut {
			return list
		}
		if *name == "" {
			*name = c.free(base)
			c.vars = append(c.vars, &rule{defines: true, line: 1, new: []string{"const " + *name + " = " + strings.Join(list, " or ")}})
		}
		return []string{"$" + *name}
	}
	list, all := e.near(x)
	if all {
		list = short(e.all, &e.allName, "asked")
	} else {
		list = append(list, short(e.wide, &e.wideName, "asked_words")...)
	}
	if len(list) == 0 {
		return target
	}
	not := strings.Join(list, " or ")
	if strings.Contains(not, " ") {
		not = "(" + not + ")"
	}
	if strings.Contains(target, " or ") {
		target = "(" + target + ")"
	}
	return target + " and not " + not
}

// route converts if: and route: rules.
func (c *converter) route(r *rule, kinds map[string]int) error {
	rt, err := match.ParseRoute(r.old)
	if err != nil {
		return err
	}
	if m := rt.Mistake(); m != "" {
		return errors.New(m)
	}
	kinds["at"] = r.line
	kinds["rules"]++
	r.routes = slices.ContainsFunc(rt.Branches(), func(a *match.Action) bool { return a.Kind == match.ActRoute })
	if rt.If == nil {
		target, err := names(rt.Then.Expr)
		if err != nil {
			return err
		}
		kinds[rt.Then.Kind] = 1
		return c.session(r, target, rt.Then.Kind, rt.Then.Opts, true)
	}
	branch := func(a *match.Action, but *match.Action) ([]string, error) {
		if a == nil {
			return nil, nil
		}
		kinds[a.Kind] = 1
		target, err := names(a.Expr)
		if err != nil {
			return nil, err
		}
		if but != nil && but.Kind == a.Kind {
			if same, err := names(but.Expr); err != nil || same == target {
				return nil, err // the branch before it has all of it
			}
		}
		if but != nil && but.Kind != a.Kind {
			not, err := expr(but.Expr, true, site)
			if err != nil {
				return nil, err
			}
			if strings.Contains(target, " ") {
				target = "(" + target + ")"
			}
			target += " and not " + not
		}
		if a.Kind == match.ActDrop {
			c.once(r.line, "a site that an if: asks about came before what an if: blocks, also as an alias of a blocked site: now the block counts for such an alias")
			target = c.but(target, a.Expr)
		}
		if a.Opts.Permanent() {
			return nil, errors.New("what holds for ever (ttl=-1) once an if: began it has no form in version 2")
		}
		target, do, _, err := c.step(r, target, a.Kind, a.Opts)
		return []string{target + do}, err
	}
	then, err := branch(rt.Then, nil)
	if err != nil {
		return err
	}
	other, err := branch(rt.Else, nil)
	if err != nil {
		return err
	}
	if rt.Finally != nil {
		// It is for what the branch before it does not have.
		a, err := branch(rt.Finally, rt.Then)
		if err != nil {
			return err
		}
		b, err := branch(rt.Finally, rt.Else)
		if err != nil {
			return err
		}
		then, other = append(then, a...), append(other, b...)
	}
	cond, err := expr(rt.If, false, func(p match.Pattern) (string, error) {
		if p.Kind == match.Expression {
			return "", errors.New("a group in an if: is written out")
		}
		s, err := site(p)
		return "connected(" + s + ")", err
	})
	if err != nil {
		return err
	}
	r.new = append(r.new, "if "+cond+" {")
	r.new = append(r.new, then...)
	if len(other) > 0 {
		r.new = append(r.new, "} else {")
		r.new = append(r.new, other...)
	}
	r.new = append(r.new, "}")
	// What it asks about is taken too.
	if len(rt.If.Positive()) > 0 {
		c.once(r.line, "an if: also takes the sites that it asks about: they have a line of their own now, and so a lone * in the MITM tab opens them too")
	}
	for _, x := range rt.If.Positive() {
		s, err := site(*x.Atom)
		if err != nil {
			return err
		}
		e := &rule{line: r.line, old: r.old, plain: true, extra: true, comment: "# the if above asks about it"}
		e.is(s, "", fourth)
		c.rules = append(c.rules, e)
	}
	return nil
}

// Apps.

var appRe = regexp.MustCompile(`(?i)^!?\s*app\s*[:\[]`)

// tag is an app's name for other lines: a const.
type tag struct {
	name string
	apps []string
	line int
}

var wordRe = regexp.MustCompile(`[^a-z0-9]+`)

// findTags reads the lines that give a tag, as they can stand behind those that
// use it.
func (c *converter) findTags(lines []string) {
	for i, l := range lines {
		l = strings.TrimSpace(l)
		if !appRe.MatchString(l) || strings.HasPrefix(l, "!") {
			continue
		}
		o, rest, err := appOptions(l)
		if err != nil || o.tag == "" || !isApp(rest, o) {
			continue
		}
		a, err := app(rest)
		if err != nil {
			continue
		}
		t := c.tags[o.tag]
		if t == nil {
			t = &tag{name: c.nameOf(o.tag), line: i + 1}
			c.tags[o.tag] = t
		}
		if !slices.Contains(t.apps, a) {
			t.apps = append(t.apps, a)
		}
	}
}

// nameOf is the name of a const for the apps with a tag.
func (c *converter) nameOf(tag string) string {
	name := strings.Trim(wordRe.ReplaceAllString(tag, "_"), "_")
	if name == "" { // no letter a-z in it, as in Japanese
		name = "tagged"
	}
	if name[0] >= '0' && name[0] <= '9' || taken(name) {
		name = strings.TrimSuffix("app_"+name, "_")
	}
	return c.free(name)
}

// free is a name that nothing has yet.
func (c *converter) free(name string) string {
	if c.last == nil {
		c.last = map[string]int{}
	}
	for base := name; c.names[name] || slices.Contains(c.Taken, name); {
		c.last[base]++
		name = fmt.Sprintf("%s_%d", base, c.last[base]+1)
	}
	if c.names == nil {
		c.names = map[string]bool{}
	}
	c.names[name] = true
	return name
}

// taken: Hiss does not let a const have this name.
func taken(name string) bool {
	_, errs := hiss.Compile("const "+name+" = a.example", hiss.Connections)
	return len(errs) > 0
}

// define puts the tags in front.
func (c *converter) define() {
	var out []*rule
	for _, t := range c.tags {
		out = append(out, &rule{line: t.line, old: "app[tag=" + t.name + "]", defines: true, new: []string{"const " + t.name + " = " + strings.Join(t.apps, " or ")}})
	}
	slices.SortFunc(out, func(a, b *rule) int { return a.line - b.line })
	c.rules = append(append(out, c.vars...), c.rules...)
}

type appOpts struct {
	tag     string
	limited bool
	site    bool // app:(...):SITE
	in      string
}

// appOptions cuts app[...]: or app: off.
func appOptions(s string) (o appOpts, rest string, err error) {
	s = strings.TrimSpace(s[3:])
	if s[0] == ':' {
		rest = strings.TrimSpace(s[1:])
		if !strings.HasPrefix(rest, "(") {
			return o, rest, nil
		}
		depth := 0
		for i := range len(rest) {
			switch rest[i] {
			case '(':
				depth++
			case ')':
				if depth--; depth == 0 {
					if i+1 == len(rest) || rest[i+1] != ':' {
						return o, "", errors.New("a : is missing after ), such as app:(name:curl):example.com")
					}
					o.site, o.in = true, strings.TrimSpace(rest[1:i])
					return o, strings.TrimSpace(rest[i+2:]), nil
				}
			}
		}
		return o, "", errors.New("a ) is missing, such as app:(name:curl):example.com")
	}
	in, rest, ok := strings.Cut(s[1:], "]")
	rest = strings.TrimSpace(rest)
	if !ok || !strings.HasPrefix(rest, ":") {
		return o, "", errors.New("options go in brackets with a : behind them, such as app[tag=web]:example.com")
	}
	for _, f := range strings.FieldsFunc(in, func(r rune) bool { return r == ';' || r == ',' }) {
		k, v, _ := strings.Cut(f, "=")
		switch k, v = strings.ToLower(strings.TrimSpace(k)), strings.ToLower(strings.TrimSpace(v)); k {
		case "tag":
			o.tag = v
		case "route":
			o.limited = v == "false" || v == "0"
			o.in = "route"
		default:
			return o, "", fmt.Errorf("unknown option %q", k)
		}
	}
	return o, strings.TrimSpace(rest[1:]), nil
}

var appWords = []string{"folder:", "exact:", "where:", "name:", "id:", "pid:", "path:", "device:", "group:", "children:", "children["}

var driveRe = regexp.MustCompile(`^(?:[A-Za-z]:[\\/]|/|\\\\)`)

// isApp: what is behind the options is an app, not a site.
func isApp(rest string, o appOpts) bool {
	lo := strings.ToLower(rest)
	return !o.site && (o.in == "route" || o.tag == "" || driveRe.MatchString(rest) && !regexRe.MatchString(rest) || slices.ContainsFunc(appWords, func(w string) bool { return strings.HasPrefix(lo, w) }))
}

var regexRe = regexp.MustCompile(`^/.*/$`)

func (c *converter) appLine(r *rule) error {
	s, out := strings.CutPrefix(r.old, "!")
	o, rest, err := appOptions(strings.TrimSpace(s))
	if err != nil {
		return err
	}
	if isApp(rest, o) {
		a, err := app(rest)
		switch {
		case err != nil:
			return err
		case out && o.tag == "":
			r.new = []string{"!" + a}
		case out:
			return errors.New("an app that is left out has no options")
		case o.limited && o.tag == "":
			return errors.New("route=false is for an app with a tag")
		case o.limited:
			r.comment = "# " + r.old + " is $" + c.tags[o.tag].name
		default:
			r.new, r.app = []string{a}, a
		}
		return nil
	}
	if out {
		return errors.New("put the ! before the site, such as app[tag=web]:!example.com")
	}
	var who string
	switch {
	case o.site:
		if who, err = app(o.in); err != nil {
			return err
		}
	case c.tags[o.tag] == nil:
		return fmt.Errorf("no app has the tag %q", o.tag)
	default:
		who = "$" + c.tags[o.tag].name
	}
	bare := match.StripComment(rest)
	r.comment = strings.TrimSpace(strings.TrimPrefix(rest, bare))
	if bare == "" {
		return errors.New("write a site or an address after the app")
	}
	if a, not, err := address(bare); err != nil {
		return err
	} else if a != "" {
		if not {
			r.new = []string{leave(who + " and " + a)}
		} else {
			r.is(who+" and "+a, "", fourth)
		}
		return nil
	}
	if match.IsRoute(bare) || match.IsExtension(bare) {
		return errors.New("if:, route: and extension: rules cannot be for one app")
	}
	return c.domain(r, bare, who, map[string]int{})
}

var childrenRe = regexp.MustCompile(`(?i)^children(?:\[\s*depth\s*=\s*(\d+)\s*\])?:`)

// fullPath: on a Mac or Linux, or with the drive or server of Windows.
func fullPath(s string) bool {
	return s[0] == '/' || strings.HasPrefix(s, `\\`) || len(s) > 2 && s[1] == ':' && (s[2] == '\\' || s[2] == '/')
}

// appName is what stood behind name: in a form that is a name without that word too:
// /x/ would be a path, and id:x an id.
func appName(s string) string {
	if n := len(s) - 1; n > 1 && s[0] == '/' && s[n] == '/' {
		return "re:" + s[1:n]
	}
	lo := strings.ToLower(s)
	if !childrenRe.MatchString(s) && !slices.ContainsFunc(appWords, func(w string) bool { return strings.HasPrefix(lo, w) }) {
		return s
	}
	if strings.ContainsAny(s, "*?[") {
		return "[" + s[:1] + "]" + s[1:]
	}
	return "=" + s
}

// app writes an app rule without options.
func app(s string) (string, error) {
	more := ""
	if m := childrenRe.FindStringSubmatch(s); m != nil {
		s = strings.TrimSpace(s[len(m[0]):])
		if more = ", children: true"; m[1] != "" {
			more = ", children: " + m[1]
		}
	}
	word, v, ok := strings.Cut(s, ":")
	word, v = strings.ToLower(word), strings.TrimSpace(v)
	if !ok || !slices.Contains(appWords, word+":") || word == "path" || word == "name" {
		if ok && word == "path" && v != "" && !fullPath(v) {
			return "", fmt.Errorf("%q is no full path", v)
		}
		if word == "path" || word == "name" && ok {
			s = v
		}
		if s == "" {
			return "", errors.New("write the app's name or path")
		}
		if word == "name" && ok {
			if s = appName(s); fullPath(s) {
				return "", fmt.Errorf("%q is a path, no name", s)
			}
		}
		return "app(" + text(s) + more + ")", nil
	}
	if v == "" {
		return "", fmt.Errorf("something is missing behind %s:", word)
	}
	switch word {
	case "device", "group":
		if more != "" {
			return "", errors.New("a device starts no programs")
		}
		return word + "(" + text(v) + ")", nil
	case "pid":
		if n, err := strconv.ParseUint(v, 10, 31); err != nil || n == 0 {
			return "", fmt.Errorf("%q is no number of a process", v)
		}
		return "app(pid: " + v + more + ")", nil
	}
	return "app(" + word + ": " + text(v) + more + ")", nil
}
