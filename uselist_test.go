package hiss

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/irisariuan/snake-hiss/suggest"
)

func listed2(t *testing.T, names [][]string, texts ...string) (*Set, error) {
	t.Helper()
	var sets []*Set
	for _, src := range texts {
		s, errs := Compile(src, Connections)
		if len(errs) > 0 {
			t.Fatalf("%s: %v", src, errs)
		}
		sets = append(sets, s)
	}
	return JoinLists(names, sets...)
}

// A list in an if counts as its rules would if they stood there.
func TestUseList(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	conds := []string{`app("Slack")`, `not app("Slack")`, `app("Slack"|"Mail") and port == 443`, "port == 22", `device("tv")`, "not (port == 80)"}
	lines := []string{"a.example -> drop", "**.a.example", "b.example -> route(de)", "b.example -> redirect(c.example)", "!c.example", "port == 443 -> route(us)", "10.0.0.0/8 -> drop", "!(x.a.example)", "$k"}
	pick := func(list []string) string { return list[r.IntN(len(list))] }
	text := func() string {
		out := ""
		for range r.IntN(4) {
			out += pick(lines[:8]) + "\n"
		}
		return out
	}
	tried, said := 0, 0
	for range 12000 {
		own, a, b := text(), text()+"$k\n", text()
		c1, c2 := pick(conds), pick(conds)
		one := "@rules 2.2\n" + own + "if " + c1 + " {\n use list \"A\"\n use list \"B\"\n}\nif " + c2 + " { use list \"B\" }\n"
		two := "@rules 2.2\nconst k = (k.example|a.example)\n" + own + "if " + c1 + " {\n" + a + "}\nif " + c1 + " or " + c2 + " {\n" + b + "}\n"
		want, errs := Compile(two, Connections)
		if len(errs) > 0 {
			continue
		}
		var sets []*Set
		for _, src := range []string{one, "@rules 2.2\nconst k = (k.example|a.example)\n" + a, "@rules 2.2\n" + b} {
			s, e := Compile(src, Connections)
			sets, errs = append(sets, s), append(errs, e...)
		}
		if len(errs) > 0 {
			continue
		}
		got, err := JoinLists([][]string{nil, {"A"}, {"B"}}, sets...)
		if err != nil {
			t.Fatal(err)
		}
		tried++
		for range 20 {
			facts := map[string]Value{"port": {Kind: Number, Num: float64([]int{80, 443, 22}[r.IntN(3)])}}
			app, dev := pick([]string{"Slack", "Mail", "Other"}), pick([]string{"tv", "pc"})
			ask := Case{Trigger: "connect", Names: []string{pick([]string{"a.example", "x.a.example", "b.example", "c.example", "k.example", "d.example"})}, Ask: func(name string, in map[string]*Node) (Value, bool) {
				switch name {
				case "app", "device":
					is := app
					if name == "device" {
						is = dev
					}
					for _, n := range in {
						if n.Text == is {
							return Value{Kind: Bool, Num: 1}, true
						}
					}
					return Value{Kind: Bool}, true
				}
				v, ok := facts[name]
				return v, ok
			}}
			say := func(s *Set) string {
				c := ask
				if left, open, _ := s.LeavesOut(&c); left != nil || len(open) > 0 {
					return "left out"
				}
				d := s.Decide(&c)
				out := ""
				for _, x := range s.Steps(&d) {
					out += " " + x.Do.Name
					for _, a := range x.Do.Args {
						out += " " + a.Value.String()
					}
				}
				if out != "" {
					said++
				}
				return fmt.Sprint(d.Against != nil, out)
			}
			if g, w := say(got), say(want); g != w {
				t.Fatalf("%s\n-- A\n%s-- B\n%s%s %s %v: %q, not %q", one, a, b, app, dev, ask.Names, g, w)
			}
		}
	}
	if tried < 500 || said < 1000 {
		t.Error("only", tried, said)
	}
}

func TestUseListMistakes(t *testing.T) {
	for src, want := range map[string]string{
		"@rules 2.1\nuse list \"A\"":                                     "2.2",
		"@rules 2.2\nuse list \"\"":                                      "the name of the rule list goes here",
		"@rules 2.2\nuse list \"$a\"":                                    "the rule list itself",
		"@rules 2.2\n@place mitm {\nuse list \"A\"\n}":                   "the rules of the policy",
		"@rules 2.2\n@place app {\nif app(\"x\") { use list \"A\" }\n}":  "more than apps",
		"@rules 2.2\nsequence {\na.example -> drop\nuse list \"A\"\n}":   "outside of sequence",
		"@rules 2.2\nuse list \"A\"\na.example\nuse list \"A\"":          "in the same { } already",
		"@rules 2.2\nif a.example {\nif b.example { use list \"A\" }\n}": "can never count",
		"@rules 2.2\nuse list \"A\" from extension \"x\"":                "unexpected",
		"@rules 2.2\nif app(\"x\") { use list \"A\" }\nif app(\"y\") { use list \"A\" }\n@place policy { use list \"B\" }": "",
	} {
		errs := Check(src, Connections)
		if want == "" && len(errs) > 0 || want != "" && (len(errs) != 1 || !strings.Contains(errs[0].Error(), want)) {
			t.Errorf("%q: %v", src, errs)
		}
		if f := Format(src); want == "" && Format(f) != f {
			t.Error(f)
		}
	}
	if _, errs := Compile("@rules 2.2\nif app(\"x\") and not a.example { use list \"A\" }", Connections); len(errs) != 1 || !strings.Contains(errs[0].Error(), "its own sites") {
		t.Error(errs)
	}
	own := "@rules 2.2\nif app(\"x\") { use list \"A\" }\nuse list \"B\""
	if _, err := listed2(t, [][]string{nil, {"A"}}, own, "a.example"); err == nil || !strings.Contains(err.Error(), `no rule list called "B"`) {
		t.Error(err)
	}
	if _, err := listed2(t, [][]string{nil, {"A", "B"}}, own, "a.example"); err == nil || !strings.Contains(err.Error(), "not for the same") {
		t.Error(err)
	}
	if _, err := listed2(t, [][]string{nil, {"A"}, {"B"}}, own, "a.example", "@rules 2.2\nuse list \"C\""); err == nil || !strings.Contains(err.Error(), "cannot use another") {
		t.Error(err)
	}
	s, _ := Compile(own, Connections)
	if _, err := Join(s); err == nil {
		t.Error("a list that is not there")
	}
	if got := RenameList(own, "A", "My \"new\" one"); got != "@rules 2.2\nif app(\"x\") { use list 'My \"new\" one' }\nuse list \"B\"" {
		t.Error(got)
	}
	uses := ListUses("@rules 2.2\n@place policy {\nuse list \"A\"\nif port == 1 { use list \"B\" } else { use list \"A\" }\n}")
	if len(uses) != 3 || uses[0].Block != 0 || uses[1].Block == uses[2].Block || uses[2].Name != "A" {
		t.Error(uses)
	}
	if uses := ListUses("@rules 2.2\nif app(\"x\") and { use list \"A\" }"); len(uses) != 1 || uses[0].Name != "A" || uses[0].Block != -1 {
		t.Error(uses)
	}
	set, err := listed2(t, [][]string{nil, {"A"}}, "@rules 2.2\nif app(\"x\") { use list \"A\" }", "@rules 2.2\non lookup(a.example) -> drop(for: renewed 10m)")
	if err != nil || !strings.Contains(set.Rules[0].Target.String(), "app") {
		t.Error(err, set.Rules[0].Target)
	}
	if _, err = listed2(t, [][]string{nil, {"A"}}, "@rules 2.2\nif port == 1 { use list \"A\" }", "@rules 2.2\non lookup(a.example) -> drop(for: renewed 10m)"); err == nil || !strings.Contains(err.Error(), "has a rule on lookup") {
		t.Error(err)
	}
	// A rule without a connection asks for no app.
	set, err = listed2(t, [][]string{nil, {"A"}}, "@rules 2.2\nif app(\"x\") { use list \"A\" }", "@rules 2.2\nvar n = 0\non join(\"Home\") -> set($n, 1)\na.example")
	if err != nil || strings.Contains(set.Rules[0].Target.String(), "app") || !strings.Contains(set.Rules[1].Target.String(), "app") {
		t.Error(err, set.Rules[0].Target, set.Rules[1].Target)
	}
}

// The smaller site decides in a list also if it is for many apps.
func TestUseListManyApps(t *testing.T) {
	var apps, sites []string
	for i := range 100 {
		apps, sites = append(apps, fmt.Sprintf(`"A%d"`, i)), append(sites, fmt.Sprintf("s%d.example", i))
	}
	s, err := listed2(t, [][]string{nil, {"A"}}, "@rules 2.2\nif app("+strings.Join(apps, "|")+") { use list \"A\" }", "@rules 2.2\n("+strings.Join(sites, "|")+") -> redirect(c.example)\nport == 443 -> redirect(d.example)")
	if err != nil {
		t.Fatal(err)
	}
	d := s.Decide(&Case{Trigger: "connect", Names: []string{"s1.example"}, Ask: func(name string, in map[string]*Node) (Value, bool) {
		if name == "port" {
			return Value{Kind: Number, Num: 443}, true
		}
		return Value{Kind: Bool, Num: 1}, true
	}})
	if d.Against != nil || d.One == nil || d.Arg("to").Text != "c.example" {
		t.Error(d.One, d.Against)
	}
}

func TestUseListTools(t *testing.T) {
	src := "@rules 2.2\nif app(\"x\") {\n  use list \"A\"\n}\n"
	var kinds []string
	for _, s := range Spans(src, Connections) {
		if at := strings.Index(src, "use"); s.Start >= at && s.Start < at+12 {
			kinds = append(kinds, src[s.Start:s.End]+" "+string(s.Kind))
		}
	}
	if got := strings.Join(kinds, ", "); got != `use keyword, list keyword, "A" text` {
		t.Error(got)
	}
	k := Known{Lists: []string{"Work", "Home"}}
	for _, x := range [][2]string{{"@rules 2.2\n", "use list"}, {"@rules 2.2\nuse ", `list "Work"`}, {"@rules 2.2\nuse list \"", `"Home"`}} {
		has := func(src string) bool {
			for _, it := range append([]suggest.Item{}, Complete(src, len(src), Connections, k).Items...) {
				if it.Text == x[1] {
					return true
				}
			}
			return false
		}
		if !has(x[0]) || has(strings.Replace(x[0], "2.2", "2.1", 1)) {
			t.Error(x)
		}
	}
}
