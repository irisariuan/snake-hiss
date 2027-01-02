package hiss

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/sitelist"
)

var placeOf = map[string]*Place{"connections": Connections, "interception": Interception}

func TestLanguageDoc(t *testing.T) {
	b, err := os.ReadFile("LANGUAGE.md")
	if err != nil {
		t.Fatal(err)
	}
	doc, n := string(b), 0
	for _, m := range regexp.MustCompile("(?s)<!-- check: (\\w+) -->\n\n```\n(.*?)```").FindAllStringSubmatch(doc, -1) {
		if m[1] == "both" {
			if _, _, errs := CompileBoth(m[2]); len(errs) > 0 {
				t.Errorf("%s%v", m[2], errs)
			}
		} else {
			must(t, m[2], placeOf[m[1]])
		}
		n++
	}
	for _, m := range regexp.MustCompile(`(?s)<!-- pairs: (\w+) -->\n\n(.*?)\n\n`).FindAllStringSubmatch(doc, -1) {
		for _, l := range strings.Split(m[2], "\n")[2:] {
			c := strings.Split(strings.ReplaceAll(l, `\|`, "\x00"), "|")
			old := strings.ReplaceAll(strings.Trim(c[1], " `"), "\x00", "|")
			must(t, strings.ReplaceAll(strings.Trim(c[2], " `"), "\x00", "|"), placeOf[m[1]])
			if err := version1(old, m[1]); err != nil {
				t.Errorf("version 1 %q: %v", old, err)
			}
			n++
		}
	}
	if n < 35 {
		t.Errorf("only %d examples found", n)
	}
}

var tableRe = regexp.MustCompile(`(?s)<!-- (check|same): ([\w ]+) -->\n\n(\|.*?)\n(?:\n|$)`)

// cells are those of one line of a table, and codes what a cell has in `...`,
// a line for each.
func cells(line string) []string {
	c := strings.Split(strings.ReplaceAll(line, `\|`, "\x00"), "|")
	for i := range c {
		c[i] = strings.TrimSpace(strings.ReplaceAll(c[i], "\x00", "|"))
	}
	return c[1 : len(c)-1]
}

func codes(cell string) string {
	var out []string
	for _, m := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(cell, -1) {
		out = append(out, m[1])
	}
	return strings.Join(out, "\n")
}

// The examples of GLOSSARY.md can be read, what it calls the same decides the
// same, and nothing that the language has is missing there.
func TestGlossary(t *testing.T) {
	b, err := os.ReadFile("GLOSSARY.md")
	if err != nil {
		t.Fatal(err)
	}
	doc, n, same, tables := string(b), 0, 0, 0
	rows := map[string]map[string]string{"connections": {}, "interception": {}} // by the name in front
	for _, m := range tableRe.FindAllStringSubmatch(doc, -1) {
		tables++
		for _, l := range strings.Split(m[3], "\n")[2:] {
			c := cells(l)
			rule := codes(c[len(c)-1])
			if rule == "" {
				t.Errorf("no example: %s", l)
				continue
			}
			for _, place := range strings.Fields(m[2]) {
				p := placeOf[place]
				if strings.Contains(rule, "{") && strings.HasPrefix(rule, "@place") {
					rule = "@rules 2.1\n" + rule
				}
				if said := Placed(rule); said != nil {
					p = said
				}
				set := must(t, rule, p)
				if m[1] == "same" {
					same++
					sameRules(t, codes(c[1]), must(t, codes(c[1]), p), set)
					continue
				}
				n++
				rows[place][codes(c[0])] += l
				if names := strings.Split(codes(c[0]), "\n"); !slices.ContainsFunc(names, func(name string) bool { return strings.Contains(rule, name) }) {
					t.Errorf("the example of %s does not have it: %s", names, rule)
				}
			}
		}
	}
	if tables != strings.Count(doc, "<!-- ") {
		t.Errorf("only %d of the tables are read: an empty line goes behind <!-- -->", tables)
	}
	if n < 80 || same < 10 {
		t.Errorf("only %d examples and %d pairs found", n, same)
	}
	for place, p := range placeOf {
		has := func(name string, params []Param) {
			row := rows[place][name]
			if row == "" {
				t.Errorf("%s: %s is missing", place, name)
			}
			for _, x := range params {
				for _, w := range append([]string{x.Name}, x.Words...) {
					// in: has its words above the table.
					if !strings.Contains(row, "`"+w+"`") && !(x.Name == "in" && strings.Contains(row, "`in`")) {
						t.Errorf("%s: %s lacks %s", place, name, w)
					}
				}
			}
		}
		for _, x := range p.Triggers {
			if has(x.Name, nil); !strings.Contains(rows[place][x.Name], "`on "+x.Name+"(") {
				t.Errorf("%s: the trigger %s is missing", place, x.Name)
			}
		}
		for _, x := range p.Facts {
			has(x.Name, append([]Param{{Name: x.Name, Words: x.Words}}, x.Params...))
		}
		for _, x := range p.Actions {
			has(x.Name, x.Params)
		}
	}
	for _, k := range []Kind{Bool, Number, Text, Time, Long, Speed, Word, Site, Target, Var, Any} {
		if !strings.Contains(doc, "| **"+string(k)+"** |") {
			t.Errorf("the type %s is missing", k)
		}
	}
	for _, k := range strings.Split(typeNames, ", ") {
		m := regexp.MustCompile("(?m)^\\| .* \\| (.*) \\| `" + k + "` \\|$").FindStringSubmatch(doc)
		if m == nil {
			t.Errorf("the type %s of a fn is missing", k)
			continue
		}
		for _, x := range strings.Split(codes(m[1]), "\n") {
			must(t, "const who = 'x'\nfn f(x: "+k+") = a.example\nf("+x+") -> drop", Connections)
		}
	}
}

func sameRules(t *testing.T, text string, a, b *Set) {
	t.Helper()
	did := map[string]bool{}
	for _, site := range []string{"a.example", "b.example", "c.example", "www.a.example", "api.a.example", "x.b.example"} {
		for _, path := range []string{"/", "/news", "/newspaper"} {
			for _, port := range []float64{0, 80, 443, 8443} { // 0: not known yet
				c := &Case{Names: []string{site}, Path: path, Ask: func(string, map[string]*Node) (Value, bool) {
					return Value{Kind: Number, Num: port}, port != 0
				}}
				x, y := a.Decide(c), b.Decide(c)
				if says(x) != says(y) || x.Sure() != y.Sure() {
					t.Errorf("%s: for %s%s, port %v: %s and %s", text, site, path, port, says(x), says(y))
				}
				did[says(x)] = true
			}
		}
	}
	if len(did) < 2 {
		t.Errorf("%s: always the same: %v", text, did)
	}
}

func version1(s, place string) error {
	if place == "interception" {
		_, err := sitelist.Read(s)
		return err
	}
	switch {
	case strings.HasPrefix(s, "app:"): // read by snake-core, shared/config
		return nil
	case strings.HasPrefix(s, "cidr:"):
		return nil
	}
	if _, errs := match.Compile([]string{s}); len(errs) > 0 {
		return &Error{Text: errs[0].Error}
	}
	return nil
}

// What the glossary says of each function is so, and none is missing there.
func TestGlossaryFunctions(t *testing.T) {
	b, err := os.ReadFile("GLOSSARY.md")
	if err != nil {
		t.Fatal(err)
	}
	_, doc, _ := strings.Cut(string(b), "### Functions\n")
	doc, _, _ = strings.Cut(doc, "\n### ")
	rows := map[string]string{}
	for _, l := range strings.Split(doc, "\n") {
		if !strings.HasPrefix(l, "| `") {
			continue
		}
		c := cells(l)
		rows[codes(c[0])] = l
		s := must(t, "@rules 2.2\na.example and protocol == tcp -> route\nconst x = "+codes(c[2])+"\nb.example and network(\"$x\") -> drop", Connections)
		if got, want := s.Rules[1].Target.Kids[1].String(), `network("`+codes(c[3])+`")`; got != want {
			t.Errorf("%s: %s, not %s", codes(c[2]), got, want)
		}
	}
	for _, f := range functions {
		if rows[f.Name] == "" {
			t.Errorf("%s is missing", f.Name)
		}
		for _, q := range f.Params {
			for _, w := range append([]string{q.Name}, q.Words...) {
				if (q.Named || w != q.Name) && !strings.Contains(rows[f.Name], "`"+w+"`") {
					t.Errorf("%s lacks %s", f.Name, w)
				}
			}
		}
	}
}
