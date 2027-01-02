package interception

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/content"
	"github.com/irisariuan/snake-hiss/sitelist"
)

const (
	maxActions = 256       // rules that do more than to open a site
	maxText    = 1024      // letters of a text to look for
	maxWrite   = 64 << 10  // and of one to put there
	maxLabel   = 100       // of a rule in Activity
	maxSpare   = 2 << 20   // of all the places where those stand
	maxFill    = 256 << 10 // of one once its names are filled in
)

func init() {
	hiss.Interception.Check = func() func(s *hiss.Set, r *hiss.Rule) error {
		n := 0
		return func(s *hiss.Set, r *hiss.Rule) error {
			x, err := make1(s, r, "")
			if err == nil && x != nil && len(x.parts) > 0 {
				if n++; n > maxActions {
					err = fmt.Errorf("there are more than %d rules that do something with the traffic", maxActions)
				}
			}
			return err
		}
	}
	hiss.Interception.Changes = clashes
	hiss.Interception.Orders = orders
	hiss.Interception.When = func(s *hiss.Set, r *hiss.Rule) (step int, ok bool) {
		x, err := make1(s, r, "")
		if err != nil || len(x.texts) > 0 {
			return 0, false
		}
		if x.late {
			step = 1 // behind all that only the request tells
		}
		return step, true
	}
}

// inside are the facts that only the contents tell, while they pass by. late
// are those of the answer. A rule can ask for all others whenever it is.
var (
	inside = []string{"anywhere", "request_body", "response_body", "messages", "messages_sent", "messages_received"}
	late   = []string{"status", "response_header", "response_headers"}
	ofReq  = []string{"method", "param", "request_header", "request_headers", "request_url"}
)

// asks says what a condition asks for.
type asks struct {
	texts               []*hiss.Node // compares of what is inside
	late, path, request bool
	calls               bool // extensions
	heads               bool // of the answer
}

func (a *asks) of(n *hiss.Node) error {
	switch n.Op {
	case hiss.OpAnd:
		var texts, sent, later int
		for _, k := range n.Kids {
			var x asks
			if err := x.of(k); err != nil {
				return err
			}
			if len(x.texts) > 0 {
				texts++
			}
			if slices.ContainsFunc(x.texts, func(t *hiss.Node) bool { return t.Kids[0].Text == "request_body" }) {
				sent++
			}
			if x.late {
				later++
			}
			a.add(x)
		}
		switch {
		case texts > 1:
			return errTwo
		case sent > 0 && later > 0:
			return errSent
		}
		return nil
	case hiss.OpOr:
		for _, k := range n.Kids {
			var x asks
			if err := x.of(k); err != nil {
				return err
			}
			a.add(x)
		}
		return nil
	case hiss.OpCalc:
		for _, k := range n.Kids {
			if err := a.of(k); err != nil {
				return err
			}
		}
		return nil
	case hiss.OpNot:
		var x asks
		if err := x.of(n.Kids[0]); err != nil {
			return err
		}
		if a.add(x); len(x.texts) > 0 {
			return errNot
		}
		return nil
	case hiss.OpSite:
		a.path = a.path || n.Path() != ""
	case hiss.OpFact:
		if slices.Contains(inside, n.Text) {
			return errText
		}
		a.late = a.late || slices.Contains(late, n.Text)
		a.heads = a.heads || strings.HasPrefix(n.Text, "response_header")
		a.request = a.request || slices.Contains(ofReq, n.Text)
	case hiss.OpCall:
		a.calls = true
	case hiss.OpCompare:
		if !slices.Contains(inside, n.Kids[0].Text) || n.Kids[0].Op != hiss.OpFact {
			return a.of(n.Kids[0])
		}
		v := n.Value()
		switch {
		case n.Text != "contains" && (n.Text != "matches" || v.Regexp() == nil || n.Kids[1].Op != hiss.OpRegex):
			return errText
		case v.Text == "":
			return errors.New("write the text to look for")
		case len(v.Text) > maxText:
			return fmt.Errorf("the text to look for is longer than %d characters", maxText)
		case v.Regexp() != nil && v.Regexp().MatchString(""):
			return errors.New("this regular expression also fits where there is nothing: it would find something everywhere")
		}
		a.texts = append(a.texts, n)
	}
	return nil
}

func (a *asks) add(x asks) {
	a.texts = append(a.texts, x.texts...)
	a.late, a.path, a.request, a.heads, a.calls = a.late || x.late, a.path || x.path, a.request || x.request, a.heads || x.heads, a.calls || x.calls
}

var (
	errTwo   = errors.New("only one text can be looked for in what passes by: write a rule for each, or one regular expression")
	errSent  = errors.New("what is sent is gone before the answer comes: request_body cannot be asked together with the answer")
	errNot   = errors.New("that a text is not in there is known only at the end, when all has passed: ask for one that is")
	errText  = errors.New("what passes by is looked through for a text: write contains \"text\" or matches /regular expression/")
	errOut   = errors.New("what is left out goes by the site and the request: the answer and the contents are not known yet")
	errLate  = errors.New("this waits for the answer, and the request is gone by then")
	errOnly  = errors.New("a text in what passes by can decide drop, record, set and, in the request, fake: to change a text use replace")
	errRun   = errors.New("say in: request or in: response: an extension is asked about both otherwise, and then goes on after one")
	errEarly = errors.New("this is from the answer, which is not there yet when what stands in front of then succeeds")
	errGone  = errors.New("this is passed on before what stands in front of then is done: first comes run, then the address, the headers, slow and the body")
	errMixed = errors.New("in one body a change of a text and one of a field do not wait for each other")
	errPath  = errors.New("write a line for each path: it is what rewrite puts another one in place of")
)

// atom is a text that a rule looks for in one or more places.
type atom struct {
	node   *hiss.Node
	in, at string // as in= and part= of version 1; "": all
}

func atomOf(n *hiss.Node, late bool) atom {
	a := atom{node: n}
	switch n.Kids[0].Text {
	case "request_body":
		a.in, a.at = content.Upload, content.Body
	case "response_body":
		a.in, a.at = content.Download, content.Body
	case "messages":
		a.at = content.InMessage
	case "messages_sent":
		a.in, a.at = content.Upload, content.InMessage
	case "messages_received":
		a.in, a.at = content.Download, content.InMessage
	default:
		if late {
			a.in = content.Download
		}
	}
	return a
}

// part is one thing that a rule does, as rules for contents.
type part struct {
	do     *hiss.Do
	rules  []*content.Rule // without Make; what depends on the request is made anew then
	target *hiss.Node      // when
	atom   *atom
	path   string
	// after: it is done with the answer, if it was not with the request.
	after bool
	in    string
	// key is the same for all parts of a line that do the same, and lead that of the one on which it
	// waits behind then; "": none. told: it changes nothing, so it is done as soon as that
	// one has succeeded.
	key, lead string
	told      bool
	// failed: it blocks because an extension with on_fail: drop gave no answer.
	failed bool
}

type rule struct {
	*hiss.Rule
	asks
	parts []part
	index int
	label string
	some  bool
	// plain is the rule without the variables that it sets behind then: these count once they
	// are set, as those of a rule that waits for a text.
	plain *hiss.Rule
	// rivals: another rule can be done in its place.
	rivals bool
}

// make1 checks a rule and makes what it does. nil: it only opens or leaves out.
func make1(s *hiss.Set, r *hiss.Rule, src string) (*rule, error) {
	x := &rule{Rule: r}
	if err := x.of(r.Target); err != nil {
		return nil, err
	}
	if src != "" {
		x.index = 1 + strings.Count(src[:r.Pos], "\n")
		x.label = strings.Join(strings.Fields(src[r.Pos:min(r.End, len(src))]), " ")
		if len(x.label) > maxLabel {
			x.label = strings.ToValidUTF8(x.label[:maxLabel], "") + "…"
		}
	}
	if r.Out {
		if x.late || len(x.texts) > 0 {
			return nil, errOut
		}
		return x, x.fails(s)
	}
	x.some = !plain(r.Target)
	for _, d := range r.Do {
		if d.Name == "inspect" {
			continue
		}
		parts, err := x.does(s, d)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", d.Name, err)
		}
		for i := range parts {
			line := fmt.Sprint(r.Part, " ", r.Pos, " ")
			parts[i].key = line + hiss.DoKey(d)
			if l := leadOf(d); l != nil {
				parts[i].lead = line + hiss.DoKey(l)
			}
		}
		x.parts = append(x.parts, parts...)
		if d.After != nil {
			if err := x.waits(d); err != nil {
				return nil, fmt.Errorf("%s: %w", d.Name, err)
			}
		}
	}
	if x.plain = r; slices.ContainsFunc(r.Do, toldSet) {
		p := *r
		p.Do = slices.DeleteFunc(slices.Clone(r.Do), toldSet)
		x.plain = &p
	}
	return x, x.fails(s)
}

func toldSet(d *hiss.Do) bool { return d.Name == "set" && d.After != nil }

// leadOf is the nearest one in front of then that can fail: on that one it waits.
func leadOf(d *hiss.Do) *hiss.Do {
	for o := d.After; o != nil; o = o.After {
		if slices.ContainsFunc(hiss.Interception.Actions, func(a hiss.Action) bool { return a.Name == o.Name && a.Fails }) {
			return o
		}
	}
	return nil
}

// stagesOf are the places where an action changes something, in their order.
func (x *rule) stagesOf(d *hiss.Do) (out []int) {
	for _, p := range x.parts {
		for _, w := range p.rules {
			if n := stage(w); p.do == d && n >= 0 {
				out = append(out, n)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// waits checks that what stands in front of then is done before this one.
func (x *rule) waits(d *hiss.Do) error {
	for o := d.After; o != nil; o = o.After {
		if o.Name == "run" && o.Arg("in") == nil && !x.late {
			return errRun
		}
	}
	now := x.stagesOf(d)
	if len(now) == 0 { // set or record
		if to := d.Arg("to"); to != nil {
			var keeps asks
			if err := keeps.of(to); err != nil || keeps.late && x.stagesOf(leadOf(d))[0] < firstOfAnswer {
				return cmp.Or(err, errEarly)
			}
		}
		return nil
	}
	if d.Name == "run" && len(now) > 1 {
		return errRun
	}
	var was []int
	for o := d.After; o != nil && was == nil; o = o.After {
		was = x.stagesOf(o)
	}
	// Messages go both ways at any time, each through the chain by itself.
	switch sent := slices.ContainsFunc(was, ofMessages); {
	case sent && !slices.ContainsFunc(now, ofMessages):
		return errGone
	case sent:
		if slices.ContainsFunc(now, func(n int) bool { return !slices.Contains(was, n) }) {
			return errGone
		}
	case slices.Contains(now, slowRequest) && was[len(was)-1] >= slowRequest-1:
		return errGone // it is slow while the body goes
	case was[len(was)-1] > now[0]:
		return errGone
	}
	for _, p := range x.parts {
		for o := d.After; o != nil; o = o.After {
			if p.do == o && slices.ContainsFunc(p.rules, func(w *content.Rule) bool {
				return slices.Contains(now, stage(w)) && (w.Where == content.Body || w.Where == content.InMessage) && w.Action != content.Extension && d.Name != "run" && (w.Field != nil) != (d.Arg("field") != nil)
			}) {
				return errMixed
			}
		}
	}
	return nil
}

// fails adds the parts that block when an extension with on_fail: drop gives no answer.
func (x *rule) fails(s *hiss.Set) error {
	if !x.calls || !onFail(x.Target) {
		return nil
	}
	parts, err := x.does(s, &hiss.Do{Name: "drop"})
	if err != nil {
		return err
	}
	// What is done with messages goes by an answer of its own: then any text in one
	// blocks. A line with ! is for those of all rules.
	if x.Out || slices.ContainsFunc(x.parts, func(p part) bool { return len(p.rules) > 0 && p.rules[0].Where == content.InMessage && p.atom == nil }) {
		p := part{do: parts[0].do, target: x.Target, atom: &atom{node: anyText, at: content.InMessage}}
		if p.rules, _, err = p.make(s, nil); err != nil {
			return err
		}
		parts = append(parts, p)
	}
	for i := range parts {
		parts[i].failed = true
	}
	x.parts = append(parts, x.parts...)
	return nil
}

var anyText = &hiss.Node{Op: hiss.OpCompare, Kids: []*hiss.Node{{Op: hiss.OpFact, Text: "messages"}, {Op: hiss.OpRegex, Text: "(?s)."}}}

// onFail: an extension with on_fail: drop is asked in n.
func onFail(n *hiss.Node) bool {
	q := n.Call()
	return q != nil && q.Drop || slices.ContainsFunc(n.Kids, onFail)
}

// plain: only the site decides.
func plain(n *hiss.Node) bool {
	switch n.Op {
	case hiss.OpAnd, hiss.OpOr, hiss.OpNot:
		return !slices.ContainsFunc(n.Kids, func(k *hiss.Node) bool { return !plain(k) })
	case hiss.OpSite:
		return n.Path() == ""
	}
	return false
}

func (x *rule) does(s *hiss.Set, d *hiss.Do) (out []part, err error) {
	add := func(p part) error {
		p.do = d
		if p.rules, _, err = p.make(s, nil); err != nil {
			return err
		}
		out = append(out, p)
		return nil
	}
	in := ""
	if a := d.Arg("in"); a != nil {
		in = a.Value().Text
	}
	if d.After != nil && (d.Name == "set" || d.Name == "record") {
		if len(x.texts) > 0 {
			return nil, errOnly
		}
		if to := d.Arg("to"); d.Name == "set" {
			var keeps asks
			if err := keeps.of(to); err != nil {
				return nil, err
			}
			x.heads = x.heads || keeps.heads
		}
		return out, cmp.Or(add(part{target: x.Target, told: true}), err)
	}
	switch d.Name {
	case "drop", "record", "set", "fake":
		if d.Name == "fake" && x.late {
			return nil, errLate
		}
		// A variable that keeps something of the answer waits for it.
		var keeps asks
		if d.Name == "set" {
			if err := keeps.of(d.Arg("to")); err != nil {
				return nil, err
			}
			x.heads = x.heads || keeps.heads
		}
		late := x.late || keeps.late
		if whole := without(x.Target, nil); !never(whole) {
			if !keeps.late {
				if err := add(part{target: whole}); err != nil {
					return nil, err
				}
			}
			if late {
				if err := add(part{target: whole, after: true, in: content.Download}); err != nil {
					return nil, err
				}
			}
		}
		for _, n := range x.texts {
			a := atomOf(n, late)
			if keeps.late && a.in == content.Upload && a.at == content.Body {
				return nil, errSent
			}
			if d.Name == "fake" {
				if a.in == content.Download || a.at == content.InMessage {
					return nil, errLate
				}
				a.in = "" // fake: is for requests anyhow
			}
			if err := add(part{target: without(x.Target, n), atom: &a}); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	if len(x.texts) > 0 {
		return nil, errOnly
	}
	p := part{target: x.Target}
	if in == "messages" { // a line of version 1 is for one way
		p.in = content.Upload
		if err := add(p); err != nil {
			return nil, err
		}
		p.in = content.Download
	}
	if x.late {
		switch {
		case d.Name == "rewrite", strings.HasPrefix(in, "request"):
			return nil, errLate
		case in == "":
			p.in = content.Download
		}
	}
	if d.Name == "rewrite" {
		paths := map[string]bool{}
		pathsOf(x.Target, paths)
		if len(paths) > 1 {
			return nil, errPath
		}
		for k := range paths {
			p.path = k
		}
	}
	if err := add(p); err != nil {
		return nil, err
	}
	return out, nil
}

// pathsOf are the paths of the sites that a rule is for.
func pathsOf(n *hiss.Node, out map[string]bool) {
	switch n.Op {
	case hiss.OpSite:
		out[n.Path()] = true
	case hiss.OpAnd:
		// a.example/x and not b.a.example: the path is that of the one that has it.
		all := map[string]bool{}
		for _, k := range n.Kids {
			pathsOf(k, all)
		}
		if len(all) > 1 {
			delete(all, "")
		}
		for p := range all {
			out[p] = true
		}
	case hiss.OpOr:
		for _, k := range n.Kids {
			pathsOf(k, out)
		}
	}
}

var (
	yes = &hiss.Node{Op: hiss.OpAnd}
	no  = &hiss.Node{Op: hiss.OpOr}
)

func never(n *hiss.Node) bool { return n.Op == hiss.OpOr && len(n.Kids) == 0 }

// without is a condition when found is there and no other text is.
func without(n, found *hiss.Node) *hiss.Node {
	switch n.Op {
	case hiss.OpCompare:
		if n == found {
			return yes
		}
		if n.Kids[0].Op == hiss.OpFact && slices.Contains(inside, n.Kids[0].Text) {
			return no
		}
	case hiss.OpAnd, hiss.OpOr:
		kids, same := make([]*hiss.Node, len(n.Kids)), true
		for i, k := range n.Kids {
			kids[i] = without(k, found)
			same = same && kids[i] == k
			if n.Op == hiss.OpAnd && never(kids[i]) {
				return no
			}
		}
		if same {
			return n
		}
		return &hiss.Node{Op: n.Op, Kids: kids}
	}
	return n // nothing like that is in what not leaves out
}

func fills(d *hiss.Do) bool {
	return d.Name != "set" && slices.ContainsFunc(d.Args, func(a hiss.Arg) bool { return later(a.Value) })
}

// spots are the places that in: names, as in= and part= of version 1.
var spots = map[string][2]string{
	"request_url": {"", content.URL}, "request_headers": {content.Upload, content.Headers}, "request_body": {content.Upload, content.Body},
	"response_headers": {content.Download, content.Headers}, "response_body": {content.Download, content.Body},
	"messages": {"", content.InMessage}, "messages_sent": {content.Upload, content.InMessage}, "messages_received": {content.Download, content.InMessage},
	"request": {content.Upload, ""}, "response": {content.Download, ""},
}

// make makes the rules for contents: those that a line of version 1 with the
// same meaning is read to, so that both do the same and have the same limits.
// text tells what a text with $name in it is; nil: as it is written.
func (p *part) make(s *hiss.Set, text func(n *hiss.Node) (string, bool)) (out []*content.Rule, warning string, err error) {
	d := p.do
	var opts []string
	opt := func(name, v string) { opts = append(opts, name+"="+sitelist.Quote(v)) }
	known := true
	get := func(name string) string {
		n := d.Arg(name)
		if n == nil {
			return ""
		}
		if later(n) && text != nil {
			t, ok := text(n)
			known = known && ok
			return t
		}
		return n.Text
	}
	value := func(name string) hiss.Value {
		if n := d.Arg(name); n != nil {
			return n.Value()
		}
		return hiss.Value{}
	}
	in := [2]string{p.in, ""}
	if n := d.Arg("in"); n != nil {
		in = spots[n.Value().Text]
		in[0] = cmp.Or(in[0], p.in)
	}
	verb, rest := d.Name, ""
	find, with := (*hiss.Node)(nil), ""
	var field string
	switch d.Name {
	case "set":
		verb = "record"
	case "drop", "record":
	case "fake":
		status := value("status").Num
		if status != float64(int(status)) {
			return nil, "", errors.New("status is a whole number")
		}
		if status != 0 {
			opt("status", strconv.Itoa(int(status)))
		}
		if d.Arg("type") != nil {
			opt("type", get("type"))
		}
		if h := d.Arg("header"); h != nil {
			each := h.Kids
			if h.Op != hiss.OpList {
				each = []*hiss.Node{h}
			}
			for _, k := range each {
				if k.Op != hiss.OpText && !later(k) {
					return nil, "", errors.New(`write a header as in header: "X-Test: 1"`)
				}
				t := k.Text
				if later(k) && text == nil {
					t = "X-Test: 1" // what it is then is looked at then
				} else if later(k) {
					var ok bool
					t, ok = text(k)
					known = known && ok
				}
				opt("header", t)
			}
		}
		if n := value("delay").Num; n != 0 {
			opt("delay", length(n))
		}
		if e := value("encoding").Text; e != "" {
			opt("as", e)
		}
		if b := get("body"); b != "" {
			rest = ";body:" + sitelist.Quote(b)
		}
	case "rewrite":
		to := get("to")
		if to == "" {
			return nil, "", errors.New("write the address or path to ask for")
		}
		if n := d.Arg("to"); later(n) && text == nil {
			// Snake has to know before which sites it needs.
			host := siteRe.FindString(to)
			if to = "/x"; !n.Fills || strings.Contains(host, "$") {
				return nil, "", errors.New(`only the path can have $names in it, as in "https://b.example/x$path"`)
			}
			to = host + to
		}
		rest = ";to:" + sitelist.Quote(to)
	case "replace", "remove":
		find, with = d.Arg("text"), get("to")
		if d.Name == "replace" && with == "" {
			return nil, "", errors.New("write what to put there, or use remove")
		}
		rest = ";text:x"
		if d.Name == "replace" {
			rest += ";to:x"
		}
	case "append":
		if with = get("text"); with == "" {
			return nil, "", errors.New("write the text to add")
		}
		rest = ";body:x"
	case "set_header", "add_header":
		verb, rest = "header", ";"+strings.TrimSuffix(d.Name, "_header")+":"+sitelist.Quote(get("name")+": "+get("value"))
		if strings.Contains(get("name"), ":") {
			return nil, "", errors.New("the name of a header has no :")
		}
	case "remove_header":
		verb, rest = "header", ";delete:"+sitelist.Quote(get("name"))
	case "set_field", "append_field", "remove_field":
		verb = map[string]string{"set_field": "replace", "append_field": "append", "remove_field": "remove"}[d.Name]
		field = get("field")
		rest = ";field:" + sitelist.Quote(field)
		if d.Name != "remove_field" {
			if with, err = asJSON(s, d.Arg("value"), get("value"), value("json").Num != 0, text == nil); err != nil {
				return nil, "", err
			}
			rest += map[string]string{"replace": ";to:1", "append": ";value:1"}[verb]
		}
	case "slow":
		if n := value("delay").Num; n != 0 {
			opt("delay", length(n))
		}
		if n := value("speed").Num; n != 0 {
			opt("speed", strconv.FormatFloat(n*8/1e3, 'f', -1, 64)+"kbit")
		}
	case "run":
		verb, rest = "extension", ";run:"+sitelist.Quote(get("extension"))
		if d.Arg("on_fail") != nil {
			opt("onfail", "block")
		}
	}
	if !known {
		return nil, "", errUnknown
	}
	if len(with) > maxWrite && text == nil {
		return nil, "", fmt.Errorf("a text to put there is longer than %d characters", maxWrite)
	} else if len(with) > maxFill {
		return nil, "", errUnknown
	}
	if p.atom != nil {
		in, find = [2]string{p.atom.in, p.atom.at}, p.atom.node.Kids[1]
		rest = ";text:x" + rest
	}
	if find != nil {
		if t := find.Text; t == "" && !find.Fills {
			return nil, "", errors.New("write the text to look for")
		} else if len(t) > maxText {
			return nil, "", fmt.Errorf("the text to look for is longer than %d characters", maxText)
		}
	}
	after := p.after && p.atom == nil
	if in[0] != "" && !after {
		opt("in", in[0])
	}
	if in[1] != "" {
		opt("part", in[1])
	}
	if after {
		opt("status", "100-599") // see rule.late: which one is asked elsewhere
	}
	line := verb
	if len(opts) > 0 {
		line += "[" + strings.Join(opts, ";") + "]"
	}
	l, err := sitelist.Read(line + ":**" + escaped(p.path) + rest)
	if err != nil {
		return nil, "", err
	}
	for _, r := range l.Action.Rules {
		c := *r
		c.Statuses, c.Host = nil, nil
		if find != nil && (d.Name == "replace" || d.Name == "remove" || p.atom != nil) {
			if c.Pattern = find.Text; find.Fills {
				if text != nil {
					c.Pattern, _ = text(find)
				}
				if c.Pattern == "" {
					return nil, "", errUnknown
				}
			}
			if c.Regex = find.Op == hiss.OpRegex; c.Regex && find.Fold {
				c.Pattern = "(?i)" + c.Pattern
			}
		}
		switch d.Name {
		case "replace":
			if c.Replace = with; c.Regex && text != nil && d.Arg("to").Fills {
				c.Replace = strings.ReplaceAll(with, "$", "$$") // of the request, and no group
			}
		case "append", "set_field", "append_field":
			c.Replace = with
		case "set":
			c.Action = "set"
		}
		now, err := c.Compile()
		if err != nil {
			return nil, "", err
		}
		out = append(out, now)
	}
	return out, l.Warning, nil
}

var errUnknown = errors.New("not known yet")

var siteRe = regexp.MustCompile(`^(?i:https?://)?[^/?#]*`)

// later: what an argument is, is only known for a request.
func later(n *hiss.Node) bool {
	return n.Fills || n.Op == hiss.OpRef || n.Op == hiss.OpNot || n.Op == hiss.OpFact && n.Value().Kind == ""
}

func length(seconds float64) string {
	return time.Duration(seconds * float64(time.Second)).String()
}

func escaped(path string) string {
	var b strings.Builder
	for i := range len(path) {
		if c := path[i]; c <= ' ' || c >= 0x7f || strings.IndexByte(`%?#:;"'[]\`, c) >= 0 {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// asJSON is the value of a field.
func asJSON(s *hiss.Set, n *hiss.Node, text string, raw, early bool) (string, error) {
	v := n.Value()
	if n.Op == hiss.OpRef {
		v = s.Vars[n.Text]
	}
	switch {
	case later(n) && early:
		return "null", nil
	case n.Op == hiss.OpNot:
		return text, nil
	case n.Op == hiss.OpRef && (v.Kind == hiss.Number || v.Kind == hiss.Bool):
		return text, nil
	case later(n) && !n.Fills:
		return content.JSONText(text), nil
	case raw && v.Kind == hiss.Text:
		if out := content.JSONValue(text, false); out != "" && (out[0] != '"' || strings.HasPrefix(strings.TrimSpace(text), `"`)) {
			return out, nil
		}
		if n.Fills {
			return "", errUnknown
		}
		return "", errors.New("this is no JSON, as in '[1, 2]'")
	case v.List != nil || v.Range:
		return "", errors.New("several values go in a text with json: true, as in '[1, 2]'")
	case v.Kind == hiss.Number, v.Kind == hiss.Bool, v.Kind == hiss.Word && n.Text == "null":
		return n.Text, nil
	case v.Kind == hiss.Text:
		return content.JSONText(text), nil
	}
	return "", fmt.Errorf("a field is a number, true, false, null or a text in quotation marks, not %s", cmp.Or(n.Text, "this"))
}
