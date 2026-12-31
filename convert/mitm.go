package convert

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/content"
	_ "github.com/irisariuan/snake-hiss/interception" // what a MITM rule can be
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/sitelist"
)

// Interception converts the lines of a policy's MITM tab.
func Interception(lines []string, o Options) Result {
	lines = each(lines)
	c := &converter{Options: o, place: hiss.Interception, tags: map[string]*tag{}, told: map[string]bool{}}
	read := make([]sitelist.Line, len(lines))
	already := c.already(lines, func(i int) bool {
		l, err := sitelist.Read(lines[i])
		return err == nil && l.Action != nil
	})
	for i, s := range lines {
		r := &rule{line: i + 1, old: strings.TrimSpace(s)}
		c.rules = append(c.rules, r)
		if already[i] {
			c.lose(r, errNewer.Error())
			continue
		}
		l, err := sitelist.Read(s)
		if err != nil {
			c.lose(r, err.Error())
			if sitelist.Excludes(s) {
				c.once(r.line, "a line that says what to leave out cannot be read, so version 1 opened no site at all: put it right first")
			}
			continue
		}
		read[i] = l
	}
	c.opened(read)
	for i, l := range read {
		r := c.rules[i]
		if r.lost {
			continue
		}
		if err := c.inside(r, l); err != nil {
			c.lose(r, err.Error())
		}
	}
	if c.used {
		c.rules = append([]*rule{{line: 1, defines: true, new: []string{"const opened = " + strings.Join(c.open, " or ")}}}, c.rules...)
	}
	return c.finish()
}

// opened finds what "*" behind a command is: the sites that other lines open.
func (c *converter) opened(lines []sitelist.Line) {
	for _, l := range lines {
		if l.Blank || l.Pattern.Negate || l.Action != nil && l.Action.Global || l.Pattern.Raw == "" {
			continue
		}
		s, err := named(l)
		if err != nil || slices.Contains(c.open, s) {
			continue
		}
		c.open = append(c.open, s)
	}
	if slices.Contains(c.open, "**") {
		c.open = []string{"**"}
	}
}

// named is the site of a line, without its path.
func named(l sitelist.Line) (string, error) {
	switch {
	case l.Named:
		return "*", nil
	case l.Pattern.Kind == match.Glob && l.Pattern.Value == "**":
		return "**", nil
	case groupRe.MatchString(l.Pattern.Value):
		return l.Pattern.Value, nil
	case l.Pattern.Kind == match.Expression:
		x, err := tree(l.Pattern.Value)
		if err != nil {
			return "", err
		}
		return expr(x, true, site)
	}
	return site(l.Pattern)
}

// everywhere: the sites that other lines open, with a path.
func (c *converter) everywhere(r *rule, path string) (string, error) {
	switch {
	case len(c.open) == 0:
		return "", errors.New("* behind a command is every site that other lines open, and no line opens one: the rule never did anything")
	case len(c.open) == 1:
		return withPath(c.open[0], path)
	case path == "":
		c.used = true
		c.once(r.line, "* behind a command was every site that other lines open. In version 2 * is also what the policy takes, so these are $opened now: add new sites there too")
		return "$opened", nil
	}
	if len(c.open) > 100 {
		return "", errors.New("* with a path is written out in version 2, and more than 100 sites are opened here: use ** or write the sites")
	}
	var out []string
	for _, s := range c.open {
		s, err := withPath(s, path)
		if err != nil {
			return "", err
		}
		out = append(out, s)
	}
	c.once(r.line, "* behind a command was every site that other lines open. In version 2 * is also what the policy takes, so the sites stand in the rule now: add new ones there too")
	return "(" + strings.Join(out, " or ") + ")", nil
}

func withPath(site, path string) (string, error) {
	switch {
	case path == "":
		return site, nil
	case strings.HasPrefix(site, "/") || strings.HasPrefix(site, "site("):
		return "", errors.New("a path behind such a site has no form in version 2: write the site as a name")
	case strings.Contains(site, " "):
		return "", errors.New("a path behind such a group has no form in version 2: write a line for each site")
	}
	return site + path, nil
}

var plainPath = regexp.MustCompile(`^[A-Za-z0-9/_.~*-]$`)

// pathOf writes a path as it stands behind a site.
func pathOf(path string) string {
	var b strings.Builder
	for i := range len(path) {
		if plainPath.MatchString(path[i : i+1]) {
			b.WriteByte(path[i])
		} else {
			fmt.Fprintf(&b, "%%%02X", path[i])
		}
	}
	return b.String()
}

func (c *converter) inside(r *rule, l sitelist.Line) error {
	p, _, err := sitelist.Cut(r.old)
	if err != nil {
		return err
	}
	if l.Blank {
		r.comment = r.old
		return nil
	}
	if p.Verb == "" {
		bare := match.StripComment(r.old)
		r.comment = strings.TrimSpace(strings.TrimPrefix(r.old, bare))
	} else if p.Comment.To > p.Comment.From {
		r.comment = "# " + strings.TrimSpace(strings.TrimLeft(r.old[p.Comment.From:p.Comment.To], "# "))
	}
	if l.Action == nil {
		s, err := named(l)
		if err != nil {
			return err
		}
		if l.Pattern.Negate {
			s = leave(s)
		} else if l.Named {
			c.once(r.line, "* is every site that the policy takes, as before; if its rules have **, *.* or a not: alone, for every website or nearly, write ** here too")
		}
		r.new = []string{s}
		return nil
	}
	x := l.Action.Rules[0]
	path := pathOf(x.Path)
	var target string
	if l.Action.Global {
		target, err = c.everywhere(r, path)
	} else if target, err = named(l); err == nil {
		target, err = withPath(target, path)
	}
	if err != nil {
		return err
	}
	conds := []string{target}
	var apps []string
	for _, s := range l.Action.Apps {
		a, err := app(s)
		if err != nil {
			return err
		}
		apps = append(apps, a)
	}
	conds = append(conds, either(apps))
	if len(x.Methods) == 1 {
		conds = append(conds, "method == "+x.Methods[0])
	} else if len(x.Methods) > 1 {
		conds = append(conds, "method in ["+strings.Join(x.Methods, ", ")+"]")
	}
	var status []string
	for _, s := range x.Statuses {
		if s.From == s.To {
			status = append(status, "status == "+strconv.Itoa(s.From))
		} else {
			status = append(status, fmt.Sprintf("status in %d..%d", s.From, s.To))
		}
	}
	conds = append(conds, either(status))
	for _, k := range []struct {
		fact string
		list []content.Condition
	}{{"param", x.Params}, {"request_header", x.Asked}, {"response_header", x.Answered}} {
		for _, q := range k.list {
			conds = append(conds, k.fact+"("+text(q.Name)+")"+fits(q.Value))
		}
	}
	look, err := looks(x, l.Action.Rules)
	if err != nil {
		return err
	}
	do, err := does(x, l.Action.Rules)
	if err != nil {
		return err
	}
	conds = append(conds, look)
	conds = slices.DeleteFunc(conds, func(s string) bool { return s == "" })
	r.is(strings.Join(conds, " and "), " -> "+strings.Join(do, ", "), first)
	switch {
	case x.Action == content.Block:
	case x.Action == content.Fake:
		r.rank = second
	case x.Into != nil:
		r.rank = third
	default:
		r.key = "" // all of them are done
	}
	return nil
}

func either(list []string) string {
	if len(list) < 2 {
		return strings.Join(list, "")
	}
	return "(" + strings.Join(list, " or ") + ")"
}

func fits(v *string) string {
	switch {
	case v == nil:
		return "" // it is there
	case strings.Contains(*v, "*"):
		return " matches " + text(*v)
	}
	return " == " + text(*v)
}

// spots are the places of a message, as conditions and in: call them.
var spots = map[[2]string]string{
	{content.Upload, content.URL}:         "request_url",
	{content.Upload, content.Headers}:     "request_headers",
	{content.Upload, content.Body}:        "request_body",
	{content.Download, content.Headers}:   "response_headers",
	{content.Download, content.Body}:      "response_body",
	{content.Upload, content.InMessage}:   "messages_sent",
	{content.Download, content.InMessage}: "messages_received",
}

func places(rules []*content.Rule) (out []string) {
	for _, r := range rules {
		out = append(out, spots[[2]string{r.Direction, r.Where}])
	}
	if i, j := slices.Index(out, "messages_sent"), slices.Index(out, "messages_received"); i >= 0 && j >= 0 {
		out[i] = "messages"
		out = slices.Delete(out, j, j+1)
	}
	return out
}

func pattern(x *content.Rule) (string, error) {
	if x.Regex {
		return regex(x.Pattern)
	}
	return text(x.Pattern), nil
}

// looks is the condition for the text that a rule looks for.
func looks(x *content.Rule, rules []*content.Rule) (string, error) {
	switch {
	case x.Action != content.Block && x.Action != sitelist.Record && x.Action != content.Fake,
		x.Where == content.Whole, x.Fake != nil && x.Fake.Always,
		len(rules) == 1 && x.Where == content.URL && x.Regex && x.Pattern == "^https?://": // every request
		return "", nil
	}
	p, err := pattern(x)
	if err != nil {
		return "", err
	}
	word := " contains "
	if x.Regex {
		word = " matches "
	}
	where := places(rules)
	if len(where) == 6 { // both ways of messages are one
		where = []string{"anywhere"}
	}
	for i := range where {
		where[i] += word + p
	}
	return either(where), nil
}

// does are the actions of a rule.
func does(x *content.Rule, rules []*content.Rule) (out []string, err error) {
	in := func(usual string) string { // in: for a request or an answer
		s := map[string]string{content.Upload: "request", content.Download: "response"}[x.Direction]
		if x.Where == content.InMessage {
			s = places(rules)[0]
		}
		if s == usual {
			return ""
		}
		return "in: " + s
	}
	call := func(name string, a ...string) []string {
		return []string{name + args(slices.DeleteFunc(a, func(s string) bool { return s == "" }))}
	}
	switch x.Action {
	case content.Block:
		return []string{"drop"}, nil
	case sitelist.Record:
		return []string{"record"}, nil
	case content.Fake:
		return fake(x.Fake)
	case content.Header:
		h := x.Header
		if h.Do == content.DeleteHeader {
			return call("remove_header", text(h.Name), in("request")), nil
		}
		return call(h.Do+"_header", text(h.Name), text(h.Value), in("request")), nil
	case content.Slow:
		var delay, speed, one string
		if x.Slow.Delay > 0 {
			delay = "delay: " + long(x.Slow.Delay)
		}
		if n := x.Slow.Rate; n > 0 {
			if speed, err = rate(n); err != nil {
				return nil, err
			}
			speed = "speed: " + speed
		}
		if len(rules) == 1 && (speed != "" || x.Direction == content.Download) {
			one = in("")
		}
		return call("slow", delay, speed, one), nil
	case content.Extension:
		if x.Where == content.InMessage {
			return nil, errors.New("an extension for messages alone (part=message) has no form in version 2")
		}
		var fail, one string
		if x.Run.Block {
			fail = "on_fail: drop"
		}
		if x.Run.Only {
			one = in("")
		}
		return call("run", text(x.Run.Name), fail, one), nil
	case content.Append:
		if x.Field == nil {
			return call("append", text(x.Replace), only(rules)), nil
		}
		return field("append_field", x, in("response"))
	case content.Replace:
		switch {
		case x.Into != nil:
			to := pathOf(*x.Into)
			if x.Site != "" {
				host := x.Site
				if strings.Contains(host, ":") {
					host = "[" + host + "]"
				}
				return call("rewrite", text("https://"+host+to)), nil
			}
			if to == "" {
				to = "/"
			}
			return call("rewrite", text(to)), nil
		case x.Field != nil && x.Remove:
			return call("remove_field", text(x.Name), in("response")), nil
		case x.Field != nil:
			return field("set_field", x, in("response"))
		}
		p, err := pattern(x)
		if err != nil {
			return nil, err
		}
		where := places(rules)
		for _, w := range where {
			if w = "in: " + w; w == "in: response_body" && len(where) == 1 {
				w = ""
			}
			if x.Replace == "" {
				out = append(out, call("remove", p, w)...)
			} else {
				out = append(out, call("replace", p, text(x.Replace), w)...)
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("%s: has no form in version 2", x.Action)
}

// only is in: of an action that is for one place.
func only(rules []*content.Rule) string {
	if w := places(rules)[0]; w != "response_body" {
		return "in: " + w
	}
	return ""
}

func rate(n int64) (string, error) {
	switch {
	case n%1e6 == 0:
		return strconv.FormatInt(n/1e6, 10) + "MB", nil
	case n%1e3 == 0:
		return strconv.FormatInt(n/1e3, 10) + "KB", nil
	case n%125 == 0:
		return strconv.FormatInt(n/125, 10) + "Kbit", nil
	}
	return "", errors.New("a speed is a whole number of KB, MB, Kbit or Mbit a second")
}

var numberRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,14})$`)

func field(name string, x *content.Rule, in string) ([]string, error) {
	v, raw := x.Replace, ""
	switch {
	case v == "true" || v == "false" || numberRe.MatchString(v):
	case strings.HasPrefix(v, `"`):
		var s string
		if err := json.Unmarshal([]byte(v), &s); err != nil {
			return nil, err
		}
		v = text(s)
	default:
		v, raw = text(v), "json: true"
	}
	return []string{name + args(slices.DeleteFunc([]string{text(x.Name), v, in, raw}, func(s string) bool { return s == "" }))}, nil
}

// fakeWords are {url} and the like in an answer.
var fakeWords = regexp.MustCompile(`\{(url|host|path|query|method)\}`)

func fake(a *content.Answer) ([]string, error) {
	write := func(s string) string {
		if !a.Vars || !fakeWords.MatchString(s) {
			return text(s)
		}
		return `"` + fakeWords.ReplaceAllString(escape(s), "$${$1}") + `"`
	}
	var in []string
	kind, body := a.Header.Get("Content-Type"), string(a.Body)
	binary := !utf8.ValidString(body) || strings.ContainsFunc(body, func(r rune) bool { return r < ' ' && r != '\n' && r != '\t' && r != '\r' })
	switch {
	case binary:
		if a.Vars && fakeWords.MatchString(body) {
			return nil, errors.New("an answer in base64 with vars=true has no form in version 2")
		}
		in = append(in, text(base64.StdEncoding.EncodeToString(a.Body)))
	case body != "":
		in = append(in, write(body))
	}
	if a.Status != http.StatusOK {
		in = append(in, "status: "+strconv.Itoa(a.Status))
	}
	if kind != "" && (body == "" || kind != content.GuessType(a.Body, binary)) {
		in = append(in, "type: "+write(kind))
	}
	var heads []string
	for name, list := range a.Header {
		if name != "Content-Type" {
			for _, v := range list {
				heads = append(heads, write(name+": "+v))
			}
		}
	}
	slices.Sort(heads)
	if len(heads) == 1 {
		in = append(in, "header: "+heads[0])
	} else if len(heads) > 1 {
		in = append(in, "header: ["+strings.Join(heads, ", ")+"]")
	}
	if a.Delay > 0 {
		in = append(in, "delay: "+long(a.Delay))
	}
	if binary {
		in = append(in, "encoding: base64")
	}
	return []string{"fake" + args(in)}, nil
}
