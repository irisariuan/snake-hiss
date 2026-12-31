// Package convert writes rules of version 1 in Hiss, version 2.
//
// What a rule says stays the same. Where that is not possible, or not quite,
// a Note says so: a rule that has no other form stays in the text as a
// comment, and never gets lost silently. A Result with such a Note (Lost) is for
// a person to look at, not to be used by itself: what is missing may be a site
// that was left out.
package convert

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
)

// Options of a conversion.
type Options struct {
	// Session is how long a session lasts that does not say it, as the settings
	// have it. 0: the rule then does not say how long, and a Note says so.
	Session time.Duration
	// Taken are names that the text is not to use for its own const and var, as
	// those of the policy that a rule list is for (hiss.Join).
	Taken []string
}

// Note is something to know about a line.
type Note struct {
	Line int // from 1, in the old text
	Text string
	// Lost: the rule is only a comment now.
	Lost bool
}

// Result of a conversion.
type Result struct {
	Text  string
	Notes []Note
}

// rule is what became of one rule of version 1.
type rule struct {
	line    int
	old     string
	new     []string // lines; none: only a comment
	comment string
	defines bool
	lost    bool
	// For an action that excludes others: key is what the rule is for, and do
	// what is done. Of several with the same key the one with the lowest rank
	// counts, and of those the first; of steps, the last.
	key, do string
	rank    int
	step    bool
	dns     bool // drop: lookups are refused too
	// app is the app that a policy takes. plain: a rule for all apps that the
	// policy takes; routes: it takes something. own: a redirect for one app, which
	// comes before those for all.
	app                string
	plain, routes, own bool
	gone               bool // it is not needed
	extra              bool // a line that another rule needs
}

// is makes the rule a line.
func (r *rule) is(target, do string, rank int) {
	r.new, r.key, r.do, r.rank = append(r.new, target+do), target, do, rank
}

// Ranks in a policy and in a MITM tab.
const (
	first = 10 * (1 + iota)
	second
	third
	fourth
)

type converter struct {
	Options
	place *hiss.Place
	rules []*rule
	notes []Note
	tags  map[string]*tag
	vars  []*rule         // lines with var
	names map[string]bool // that stand for something
	last  map[string]int
	// open is what the lines of a MITM tab open, and used says that $opened stands
	// for it.
	open []string
	used bool
	told map[string]bool
	// who are the apps that the plain rules are for; "": all.
	who string
	// before are sites that come before what an if: blocks.
	before []match.Pattern
	first  early
}

func (c *converter) note(line int, format string, a ...any) {
	c.notes = append(c.notes, Note{Line: line, Text: fmt.Sprintf(format, a...)})
}

// once is a note that says the same for every line.
func (c *converter) once(line int, text string) {
	if !c.told[text] {
		c.told[text] = true
		c.note(line, "%s", text)
	}
}

func (c *converter) lose(r *rule, why string) {
	r.new, r.lost, r.key, r.defines, r.app = nil, true, "", false, ""
	c.notes = append(c.notes, Note{Line: r.line, Text: why, Lost: true})
}

// spot is a line of the new text: of a rule, and which of its lines; -1: a
// comment.
type spot struct {
	r *rule
	i int
}

// write writes all rules, and says where each line comes from.
func (c *converter) write() (string, []spot) {
	var b strings.Builder
	at := []spot{}
	put := func(s string, r *rule, i int) {
		b.WriteString(strings.ToValidUTF8(s, "?") + "\n")
		for range 1 + strings.Count(s, "\n") {
			at = append(at, spot{r, i})
		}
	}
	all := func(list []*rule) {
		for _, r := range list {
			switch {
			case r.lost:
				for i, l := range strings.Split(r.old, "\n") {
					put([]string{"# not converted: ", "#   "}[min(i, 1)]+l, r, -1)
				}
			case len(r.new) == 0:
				put(r.comment, r, -1)
			}
			for i, l := range r.new {
				if i == 0 && r.comment != "" {
					l += " " + r.comment
				}
				put(l, r, i)
			}
		}
	}
	put("@rules 2", nil, -1)
	var parts [4][]*rule // definitions, redirects for one app, others, plain rules
	block := false
	below := make([]bool, len(c.rules)) // a comment goes with what stands below it
	for i, r := range slices.Backward(c.rules) {
		switch {
		case r.plain:
			below[i] = true
		case len(r.new) == 0 && !r.lost && r.app == "":
			below[i] = i+1 < len(c.rules) && below[i+1]
		}
	}
	for i, r := range c.rules {
		if r.gone {
			continue
		}
		n := 2
		switch {
		case r.defines:
			n = 0
		case r.own:
			n = 1
		case c.who != "" && below[i]:
			n = 3
			block = block || len(r.new) > 0
		}
		parts[n] = append(parts[n], r)
	}
	for _, list := range parts[:3] {
		all(list)
	}
	if block {
		put("if "+c.who+" {", nil, -1)
	}
	all(parts[3])
	if block {
		put("}", nil, -1)
	}
	return b.String(), at
}

// finish reads the text once more: what Hiss refuses is lost rather than
// wrong.
func (c *converter) finish() Result {
	c.same()
	for {
		text, at := c.write()
		_, errs := hiss.Compile(text, c.place)
		again := false
		for _, err := range errs {
			e, ok := err.(*hiss.Error)
			if !ok {
				continue
			}
			i := strings.Count(text[:min(e.Pos, len(text))], "\n")
			if i >= len(at) || at[i].r == nil || at[i].i < 0 || at[i].r.lost || len(at[i].r.new) == 0 {
				continue
			}
			r, line := at[i].r, &at[i].r.new[at[i].i]
			switch again = true; {
			case !strings.HasPrefix(e.Text, "this can never be"):
				c.lose(r, fmt.Sprintf("this has no form in version 2: %s", e.Text))
			case len(r.new) == 1:
				c.never(r, "no site fits all of it")
			case !strings.HasPrefix(*line, "#"):
				c.note(r.line, "no site fits all of a part of it, so that part never counted: it is a comment now")
				*line = "# never counted: " + *line
			}
		}
		if !again {
			if len(errs) > 0 { // of the text as a whole: it is too long, say
				c.notes = append(c.notes, Note{Line: 1, Text: fmt.Sprintf("Hiss does not take the text: %v", errs[0]), Lost: true})
			}
			slices.SortStableFunc(c.notes, func(a, b Note) int { return a.Line - b.Line })
			return Result{Text: hiss.Format(text), Notes: c.notes}
		}
	}
}

// same leaves out a rule that never counted because of another one for the very
// same target: in Hiss that is a mistake.
func (c *converter) same() {
	sames := map[string][]*rule{}
	for _, r := range c.rules {
		if r.key != "" {
			sames[r.key] = append(sames[r.key], r)
		}
	}
	for _, r := range c.rules {
		list := sames[r.key]
		if r.key == "" || len(list) < 2 {
			continue
		}
		delete(sames, r.key)
		best := c.best(list)
		if strings.HasPrefix(best.do, " -> redirect(") {
			// It goes by the name asked for alone: for an alias the others count.
			var redirects, others []*rule
			for _, x := range list {
				if strings.HasPrefix(x.do, " -> redirect(") {
					redirects = append(redirects, x)
				} else {
					others = append(others, x)
				}
			}
			c.only(redirects)
			list = others
		}
		if len(list) > 0 {
			c.only(list)
		}
	}
}

// best is the rule of those for the same target that counts.
func (c *converter) best(list []*rule) *rule {
	var best, step *rule
	for _, x := range list {
		if x.step {
			step = x
		}
	}
	for _, x := range list {
		if (!x.step || x == step) && (best == nil || x.rank < best.rank) {
			best = x
		}
	}
	return best
}

// only leaves the one that counts.
func (c *converter) only(list []*rule) {
	best := c.best(list)
	list = slices.DeleteFunc(list, func(x *rule) bool {
		if x == best || !x.extra {
			return false
		}
		x.key, x.gone = "", true
		return true
	})
	if best.rank == first && !best.dns && slices.ContainsFunc(list, func(x *rule) bool { return x.dns }) {
		do := " -> drop(dns: true)"
		if s, ok := strings.CutSuffix(best.do, ")"); ok {
			do = s + ", dns: true)"
		}
		line := &best.new[len(best.new)-1]
		*line = strings.TrimSuffix(*line, best.do) + do
		best.do, best.dns = do, true
	}
	for _, x := range list {
		switch {
		case x.do == best.do:
		case x.dns:
			c.note(x.line, "line %d blocks the same, and refuses lookups too now", best.line)
			x.new, x.comment, x.key = nil, "# is above: "+x.old, ""
		default:
			c.never(x, fmt.Sprintf("line %d says something else about the same and counts before it", best.line))
		}
	}
}

// never makes a rule a comment that had no effect.
func (c *converter) never(r *rule, why string) {
	c.note(r.line, "%s, so this one never counted: it is a comment now", why)
	r.new, r.comment, r.key = nil, "# never counted: "+strings.ReplaceAll(r.old, "\n", "\n#   "), ""
}

// each cuts lines that have line ends in them.
func each(lines []string) []string {
	if !slices.ContainsFunc(lines, func(s string) bool { return strings.Contains(s, "\n") }) {
		return lines
	}
	return strings.Split(strings.Join(lines, "\n"), "\n")
}

// already finds the lines that are Hiss already, without @rules 2 above them.
// Version 1 leaves out what follows a path, so that example.com/ads -> drop would
// open the site. A rule may stand on several lines: it is Hiss if one of them has
// an arrow, "and" or "or", or if it has a block that ends. If there is one, and
// the text is Hiss as a whole, all lines are. command: a line is one of version 1
// that may well have these in a value.
func (c *converter) already(lines []string, command func(i int) bool) []bool {
	is := make([]bool, len(lines))
	some := false
	// read reads the lines as rules. blocks: a "(" or "{" at the end of
	// a line opens one. false: one of these never ends.
	read := func(blocks bool) bool {
		var rule []int
		sure, goesOn := false, false // goesOn: the line before says that there is more
		depth := 0
		end := func() {
			for _, i := range rule {
				is[i] = is[i] || sure
			}
			some = some || sure
			rule, sure, goesOn = rule[:0], false, false
		}
		for i := 0; i < len(lines); i++ {
			s := strings.TrimSpace(lines[i])
			if s == "" || s[0] == '#' {
				continue
			}
			if depth == 0 && command(i) {
				end()
				continue
			}
			if at := commentRe.FindStringIndex(s); at != nil {
				s = s[:at[0]]
			}
			app := appRe.MatchString(s)   // its name may have an "and" in it
			alone := app || s[0] == '!'   // it goes on nowhere, and nothing with it
			more := moreRe.MatchString(s) // the line before goes on here
			if depth == 0 && !more && (alone || !goesOn) {
				end()
			}
			rule = append(rule, i)
			sure = sure || !app && newerRe.MatchString(s) || app && strings.Contains(s, " -> ")
			if goesOn = false; alone {
				continue
			}
			if blocks && depth > 0 && (s[0] == ')' || s[0] == '}') {
				depth--
				sure = true
			}
			if last := s[len(s)-1]; blocks && (last == '(' || last == '{') {
				depth++
			}
			goesOn = goesOnRe.MatchString(s)
		}
		if depth > 0 {
			return false
		}
		end()
		return true
	}
	if !read(true) {
		read(false)
	}
	if !some {
		return is
	}
	// In a policy a site with a path is a mistake, but no less Hiss.
	for _, place := range []*hiss.Place{c.place, hiss.Interception} {
		if _, errs := hiss.Compile("@rules 2\n"+strings.Join(lines, "\n"), place); len(errs) == 0 {
			for i, s := range lines {
				s = strings.TrimSpace(s)
				is[i] = s != "" && s[0] != '#'
			}
			break
		}
	}
	return is
}

var (
	commentRe = regexp.MustCompile(`\s+#`)
	newerRe   = regexp.MustCompile(`->|(^|\s)(and|or)([\s(]|$)`)
	moreRe    = regexp.MustCompile(`^(->|(and|or)([\s(]|$)|[)}])`)
	goesOnRe  = regexp.MustCompile(`(,|->|\s(and|or))$`)
	errNewer  = errors.New("this is a rule of version 2 (Hiss) already, but the first line does not say @rules 2")
)

// text writes a text in quotation marks.
func text(s string) string {
	if !strings.ContainsAny(s, "'\n\r") {
		return "'" + s + "'"
	}
	return `"` + escape(s) + `"`
}

func escape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "\n", `\n`, "\r", `\r`, "\t", `\t`).Replace(s)
}

// regex writes a regular expression between slashes.
func regex(s string) (string, error) {
	if strings.ContainsAny(s, "\n\r") {
		return "", fmt.Errorf("a regular expression is on one line")
	}
	if s == "" {
		return "", fmt.Errorf("a regular expression is empty")
	}
	var b strings.Builder
	b.WriteByte('/')
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			b.WriteByte(s[i])
			i++
		case s[i] == '/':
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('/')
	return b.String(), nil
}

// long writes a length of time.
func long(d time.Duration) string {
	for _, u := range []struct {
		name string
		d    time.Duration
	}{{"d", 24 * time.Hour}, {"h", time.Hour}, {"m", time.Minute}, {"s", time.Second}} {
		if d >= u.d && d%u.d == 0 {
			return strconv.FormatInt(int64(d/u.d), 10) + u.name
		}
	}
	return strconv.FormatInt(d.Milliseconds(), 10) + "ms"
}

// site writes one pattern for names.
func site(p match.Pattern) (string, error) {
	s := p.Value
	_, err := netip.ParseAddrPort(s)
	if _, err2 := netip.ParseAddr(s); err == nil || err2 == nil {
		return "", fmt.Errorf("%s was taken for a name, which no site has: write the address alone", s)
	}
	switch p.Kind {
	case match.Suffix:
	case match.Subdomains:
		s = "." + s
	case match.Exact:
		s = "=" + s
	case match.Keyword:
		s = "~" + s
	case match.Glob:
		if s == "*" { // that is something else in Hiss
			return "/^[^.]*$/", nil
		}
	case match.Regex:
		return regex(s)
	default:
		return "", fmt.Errorf("%s is no site", p.Raw)
	}
	if strings.Trim(strings.ToLower(s), "abcdefghijklmnopqrstuvwxyz0123456789.-_*?~=") != "" {
		return "site(" + text(s) + ")", nil
	}
	return s, nil
}

// expr writes an expression, with its parts by f. in: it stands inside of
// another one and gets parentheses.
func expr(x *match.Expr, in bool, f func(p match.Pattern) (string, error)) (string, error) {
	switch x.Op {
	case "atom":
		return f(*x.Atom)
	case "not":
		s, err := expr(x.Kids[0], true, f)
		return "not " + s, err
	}
	var out []string
	for _, k := range x.Kids {
		s, err := expr(k, true, f)
		if err != nil {
			return "", err
		}
		out = append(out, s)
	}
	if len(out) == 1 {
		return out[0], nil
	}
	s := strings.Join(out, " "+x.Op+" ")
	if x.Op == "or" && plainNames(out) {
		return "(" + strings.Join(out, "|") + ")", nil
	}
	if in {
		s = "(" + s + ")"
	}
	return s, nil
}

// names writes an expression for the names of a connection. Version 1 asks it
// only of a connection that has one, also if it is not:a.example.
func names(x *match.Expr) (string, error) {
	s, err := expr(x, false, site)
	if err != nil || !nameless(x) {
		return s, err
	}
	if x.Op == "or" {
		s = "(" + s + ")"
	}
	return "** and " + s, nil
}

// nameless: it holds if none of its sites fits.
func nameless(x *match.Expr) bool {
	switch x.Op {
	case "atom":
		return false
	case "not":
		return !nameless(x.Kids[0])
	case "and":
		return !slices.ContainsFunc(x.Kids, func(k *match.Expr) bool { return !nameless(k) })
	}
	return slices.ContainsFunc(x.Kids, nameless)
}

func plainNames(list []string) bool {
	for _, s := range list {
		if strings.ContainsAny(s, " (/'\"") {
			return false
		}
	}
	return true
}

// tree is what a rule's sites are as an expression; s is what stands in the
// rule: a site, a group or or:( ) and the like.
func tree(s string) (*match.Expr, error) {
	r, err := match.ParseRoute("route:" + s)
	if err != nil {
		return nil, err
	}
	return r.Then.Expr, nil
}
