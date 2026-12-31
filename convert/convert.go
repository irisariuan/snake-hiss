// Package convert writes rules of version 1 in Hiss, version 2.
//
// What a rule says stays the same. Where that is not possible, or not quite,
// a Note says so: a rule that has no other form stays in the text as a
// comment, and never gets lost silently. A Result with such a Note (Lost) is for
// a person to look at, not to be used by itself: what is missing may be a site
// that was left out.
package convert

import (
	"fmt"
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
	// key and rank, of a rule for a plain target: of two for the same only the
	// one with the lower rank ever counted.
	key  string
	rank int
	do   string
}

type converter struct {
	Options
	place *hiss.Place
	rules []*rule
	notes []Note
	tags  map[string]*tag
	vars  int
	// open is what the lines of a MITM tab open, and used says that $opened stands
	// for it.
	open []string
	used bool
	told map[string]bool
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
	r.new, r.lost, r.key, r.defines = nil, true, "", false
	c.notes = append(c.notes, Note{Line: r.line, Text: why, Lost: true})
}

// finish writes the text, and reads it once more: what Hiss refuses is lost
// rather than wrong.
func (c *converter) finish() Result {
	c.same()
	for {
		var b strings.Builder
		at := []*rule{}
		put := func(s string, r *rule) {
			b.WriteString(strings.ToValidUTF8(s, "?") + "\n")
			for range 1 + strings.Count(s, "\n") {
				at = append(at, r)
			}
		}
		put("@rules 2", nil)
		for _, defines := range []bool{true, false} {
			for _, r := range c.rules {
				if r.defines != defines {
					continue
				}
				switch {
				case r.lost:
					for i, l := range strings.Split(r.old, "\n") {
						put([]string{"# not converted: ", "#   "}[min(i, 1)]+l, r)
					}
				case len(r.new) == 0:
					put(r.comment, r)
				}
				for i, l := range r.new {
					if i == 0 && r.comment != "" {
						l += " " + r.comment
					}
					put(l, r)
				}
			}
		}
		text := b.String()
		_, errs := hiss.Compile(text, c.place)
		again := false
		for _, err := range errs {
			e, ok := err.(*hiss.Error)
			if !ok {
				continue
			}
			i := strings.Count(text[:min(e.Pos, len(text))], "\n")
			if i < len(at) && at[i] != nil && !at[i].lost {
				if again = true; strings.HasPrefix(e.Text, "an earlier line says") {
					c.never(at[i], "an earlier line says something else about the same")
					continue
				}
				if strings.HasPrefix(e.Text, "this can never be") {
					c.never(at[i], "no site fits all of it")
					continue
				}
				c.lose(at[i], "this has no form in version 2: "+e.Text)
			}
		}
		if !again {
			if len(errs) > 0 { // of the text as a whole: it is too long, say
				c.notes = append(c.notes, Note{Line: 1, Text: "Hiss does not take the text: " + errs[0].Error(), Lost: true})
			}
			slices.SortStableFunc(c.notes, func(a, b Note) int { return a.Line - b.Line })
			return Result{Text: hiss.Format(text), Notes: c.notes}
		}
	}
}

// same leaves out a rule that never counted because of another one for the very
// same target: in Hiss that is a mistake.
func (c *converter) same() {
	best := map[string]*rule{}
	for _, r := range c.rules {
		if r.key == "" {
			continue
		}
		o := best[r.key]
		if o == nil {
			best[r.key] = r
			continue
		}
		if o.do == r.do {
			continue
		}
		if r.rank < o.rank {
			best[r.key], o, r = r, r, o
		}
		c.never(r, fmt.Sprintf("line %d says something else about the same and comes first", o.line))
	}
}

// never makes a rule a comment that had no effect.
func (c *converter) never(r *rule, why string) {
	c.note(r.line, "%s, so this one never counted: it is a comment now", why)
	r.new, r.comment, r.key = nil, "# never counted: "+strings.ReplaceAll(r.old, "\n", "\n#   "), ""
}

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
