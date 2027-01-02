package convert

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// The policy with its box and the text after it take the same connections in the same way.
func TestAppsTakeTheSame(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	pick := func(l []string) string { return l[r.IntN(len(l))] }
	some := func(l []string, n int) (out []string) {
		for range r.IntN(n + 1) {
			if x := pick(l); !slices.Contains(out, x) {
				out = append(out, x)
			}
		}
		return out
	}
	who := []string{"name:Slack", "name:Mail", "children:name:Code", "folder:/opt/tools", "pid:12", "id:com.a.b", "device:tv", "group:Kids"}
	conds := map[string]string{}
	for _, w := range who {
		c, err := app(w)
		if err != nil {
			t.Fatal(err)
		}
		conds[c] = w
	}
	rules := []string{"a.example", "b.example -> drop", "!x.a.example", "b.example -> drop, prioritize(2)", "port == 443 -> drop", "a.example -> redirect(c.example)", "if port == 443 { b.example }", "$n -> drop", "on time(08:00) -> set($n, true)", "**.a.example, 10.0.0.1", "sequence {\n b.example -> set($n, true)\n c.example -> route\n}", "@place mitm {\n a.example -> fake(\"\")\n}", "@place policy {\n local const s = c.example\n $s\n}"}
	lists := map[string]string{"A": "@rules 2.2\nc.example\n!b.example", "B": "@rules 2.1\na.example -> drop"}
	n, took := 0, 0
	for range 4000 {
		src := "@rules 2.2\nvar n = false\n" + strings.Join(some(rules, 4), "\n")
		b := Box{Apps: some(who, 3), ExcludeApps: some(who, 2), Lists: some([]string{"A", "B"}, 2)}
		texts, names := []string{src}, [][]string{nil}
		for _, l := range b.Lists {
			texts, names = append(texts, lists[l]), append(names, []string{l})
			b.ListsRoute = b.ListsRoute || l == "A"
		}
		was, errs := ruleset.CompileHissLists(texts, names, nil, nil)
		if len(errs) > 0 {
			continue
		}
		up := Apps(src, b)
		if slices.ContainsFunc(up.Notes, func(n Note) bool { return n.Lost }) {
			t.Fatalf("%s %v: %v", src, b, up.Notes)
		}
		for _, l := range b.Lists { // from then on they come from the text
			if !slices.ContainsFunc(hiss.ListUses(up.Text), func(u hiss.ListUse) bool { return u.Name == l }) {
				t.Fatalf("%s is gone: %s", l, up.Text)
			}
		}
		texts[0] = up.Text
		is, errs := ruleset.CompileHissLists(texts, names, nil, nil)
		if len(errs) > 0 {
			t.Fatal(up.Text, errs)
		}
		if got := hiss.Format(up.Text); got != up.Text && len(b.Apps)+len(b.ExcludeApps) > 0 {
			t.Fatal(got, up.Text)
		}
		n++
		for range 12 {
			me := some(who, 3)
			f := ruleset.Flow{Names: []string{pick([]string{"a.example", "x.a.example", "b.example", "c.example", "d.example"})}, Dst: netip.MustParseAddr("10.0.0.1")}
			port := []int{80, 443}[r.IntN(2)]
			f.Facts = func(fact string, in map[string]*hiss.Node) (hiss.Value, bool) {
				switch fact {
				case "port":
					return hiss.Value{Kind: hiss.Number, Num: float64(port)}, true
				case "app", "device", "group":
					is := slices.ContainsFunc(me, func(w string) bool {
						c := ""
						for k, v := range conds {
							if v == w {
								c = k
							}
						}
						word, rest, _ := strings.Cut(strings.TrimSuffix(c, ")"), "(")
						if word != fact {
							return false
						}
						got := ""
						for _, k := range []string{"name", "folder", "pid", "id"} {
							if in[k] != nil {
								got = in[k].Text
							}
						}
						return strings.Contains(rest, got) && (in["children"] != nil) == strings.Contains(rest, "children")
					})
					return hiss.Yes(is), true
				}
				return hiss.Value{}, false
			}
			any := func(l []string) bool {
				return slices.ContainsFunc(l, func(x string) bool { return slices.Contains(me, x) })
			}
			say := func(a ruleset.Answer) string {
				if a.What == ruleset.None || a.What == ruleset.Leave {
					return "no"
				}
				return string(rune('0'+int(a.What))) + a.To + a.DropType
			}
			want := "no"
			if !any(b.ExcludeApps) && (len(b.Apps) == 0 || any(b.Apps)) {
				a := ruleset.Match(1, []*ruleset.Rules{was}, f)
				if a.What == ruleset.None && len(b.Apps) > 0 && !was.Routes() {
					a.What = ruleset.Route
				}
				want = say(a)
			}
			if want != "no" {
				took++
			}
			if got := say(ruleset.Match(1, []*ruleset.Rules{is}, f)); got != want {
				t.Fatalf("%s\n%+v\n%s\n%v %v %d: %s, not %s", src, b, up.Text, me, f.Names, port, got, want)
			}
		}
	}
	if n < 1000 || took < 1000 {
		t.Error(n, took)
	}
}

func TestAppsBox(t *testing.T) {
	want := `const web = app('/Applications/Safari.app') or app('curl*')`
	r := Apps("@rules 2.1\na.example", Box{Apps: []string{"[tag=web]:/Applications/Safari.app", "[tag=web;route=0]:name:curl*", "children[depth=2]:name:/^py/"}})
	if !strings.Contains(r.Text, want) || !strings.Contains(r.Text, `if app('/Applications/Safari.app') or app('re:^py', children: 2) {`) {
		t.Error(r.Text, r.Notes)
	}
	for _, b := range []Box{{Apps: []string{"path:x"}}, {Apps: []string{"[tag=a;route=false]:curl"}}, {ExcludeApps: []string{"pid:x"}}} {
		if r := Apps("@rules 2.1\na.example", b); len(r.Notes) != 1 || !r.Notes[0].Lost || r.Text != "@rules 2.1\na.example" {
			t.Error(b, r)
		}
	}
}
