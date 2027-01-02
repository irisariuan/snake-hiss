package hiss

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Upgrade22 writes a text in version 2.1 in version 2.2, so that it means the same: what a
// function does stands behind =>, and a function with a name that the language has now
// gets another one. Where it could not do that a note is Lost, and the text is not to be
// used.
func Upgrade22(src string) (out Upgraded) {
	head := headRe.FindString(src)
	if v := versionRe.FindString(head); v != "2.1" {
		if out.Text = src; v != "2.2" {
			out.Notes = append(out.Notes, UpgradeNote{Rule: strings.TrimSpace(head), Text: "only rules in version 2.1 are changed to 2.2", Lost: true})
		}
		return out
	}
	toks, _ := lex(src)
	had, other := map[string]bool{}, map[string]string{}
	for _, t := range toks {
		had[t.text] = true
	}
	for _, d := range definitions(src) {
		if f := functionOf(d.Name); d.Kind != "fn" || (f == nil || f.Sign) && d.Name != exclude || other[d.Name] != "" {
			continue
		}
		name := "my_" + d.Name
		for had[name] {
			name += "_2"
		}
		other[d.Name] = name
		out.Notes = append(out.Notes, UpgradeNote{Rule: d.Line, Text: fmt.Sprintf("%s is a word of the language now: this one is called %s", d.Name, name)})
	}
	var b strings.Builder
	at := 0
	write := func(t token, text string) {
		b.WriteString(src[at:t.pos] + text)
		at = t.end
	}
	above := exclusions(src)
	remembers := false // in the line of a var, where a word is no function
	makes := false     // behind the fn of a definition, before its =
	for i, t := range toks {
		for len(above) > 0 && t.pos >= above[0].End {
			b.WriteString(src[at:above[0].End] + " -> " + exclude + ", " + prioritize + "(" + strconv.Itoa(above[0].priority) + ")")
			at, above = above[0].End, above[1:]
		}
		switch {
		case len(above) > 0 && t.pos == above[0].Pos:
			write(t, "")
		case t.kind == tHead:
			write(t, strings.Replace(src[t.pos:t.end], "2.1", "2.2", 1))
		case t.kind == tNewline:
			makes, remembers = false, false
		case t.kind == tWord && t.text == "var" && !remembers && toks[i+1].kind == tWord && (i == 0 || toks[i-1].kind != tPunct || toks[i-1].text == "{"):
			remembers = true
		case t.kind == tWord && t.text == "fn" && (i == 0 || toks[i-1].kind != tPunct || toks[i-1].text == "{"):
			makes = true
		case t.kind == tWord && other[t.text] != "" && !remembers:
			write(t, other[t.text])
		case makes && t.kind == tPunct && t.text == "=" && toks[i+1].kind == tPunct && toks[i+1].text == "->":
			makes = false
			write(t, "=>")
			b.WriteString(src[at:toks[i+1].pos])
			at = toks[i+1].end
		}
	}
	b.WriteString(src[at:])
	out.Text = Format(b.String())
	keys := func(src string) (out []string, errs []error) {
		a, b, errs := CompileBoth(src)
		for _, s := range []*Set{a, b} {
			for _, r := range s.Rules {
				if r.Out { // its number is told by exclusions
					r.priority = aboveAll
				}
				out = append(out, r.Key())
			}
			vars := []string{""}
			for name, v := range s.Vars {
				vars = append(vars, name[:len(Shown(name))]+" "+string(v.Kind)+" "+v.String())
			}
			slices.Sort(vars)
			out = append(out, vars...)
		}
		return out, errs
	}
	was, wrong := keys(src)
	is, errs := keys(out.Text)
	for _, err := range errs {
		e := err.(*Error)
		out.Notes = append(out.Notes, UpgradeNote{Rule: lineAt(out.Text, e.Pos), Text: e.Text, Lost: true})
	}
	if len(errs) == 0 && len(wrong) == 0 && !slices.Equal(was, is) {
		out.Notes = append(out.Notes, UpgradeNote{Text: "these rules would mean something else in version 2.2", Lost: true})
	}
	return out
}

// exclusions are the lines with ! of a text in 2.1 that stood above lines with a
// prioritize, with the number that they need for that now.
func exclusions(src string) (out []*Rule) {
	s, _ := Compile(src, Connections)
	most := 0
	for _, r := range s.Rules {
		if r.Excludes() {
			most = max(most, r.priority)
		}
	}
	if most == 0 {
		return nil
	}
	for _, r := range s.leaving {
		out = append(out, &Rule{Pos: r.Pos, End: r.End, priority: most})
	}
	slices.SortFunc(out, (*Rule).order)
	return out
}
