package hiss

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-hiss/suggest"
)

// kids are extensions for the tests.
func kids(t testing.TB) Extensions {
	t.Helper()
	var all []*Declared
	for _, l := range []string{"f over_limit(minutes: number = 60): boolean", "f risk(level: number[], site: site? = none): number", "f kind_of(a: text[], b: text? = \"x\"): text", "f lucky(): boolean",
		"f late(at: time, wait: duration = 10m, fast: speed = 1MB, big: boolean = true): boolean", "f port(): number", "f pairs(a: number[], b: number[]): boolean", "t lesson_done(subject: text)", "t bell"} {
		d, err := Declare(l[2:], l[0] == 't')
		if err != nil {
			t.Fatal(l, err)
		}
		all = append(all, d)
	}
	return func(name string) ([]*Declared, bool) { return all, strings.EqualFold(name, "Kids time") }
}

func texts(errs []error) string {
	var out []string
	for _, err := range errs {
		out = append(out, err.Error())
	}
	return strings.Join(out, "\n")
}

const usesAll = "@rules 2.1\nuse over_limit, risk, pairs, kind_of, lucky, late, lesson_done, bell from extension \"kids TIME\"\nvar bonus = false\nconst far = 90\n"

func TestUse(t *testing.T) {
	have := kids(t)
	for _, x := range []struct{ rules, asks string }{
		{`a.example and over_limit() -> drop`, "over_limit 60"},
		{`a.example and over_limit(5, on_fail: drop) -> drop`, "over_limit 5 !"},
		{`a.example and over_limit($far) -> drop`, "over_limit 90"},
		{`a.example and lucky() -> drop`, "lucky"},
		{`a.example and lucky -> drop`, "lucky"},
		{`a.example and not lucky() -> drop`, "lucky"},
		{`a.example and risk(1) > 7 -> drop`, "risk 1 -"},
		{`a.example and risk(1|2, b.example) in [7, 8] -> drop`, "risk 1 b.example, risk 2 b.example"},
		{`a.example and risk(level: 3) != 7 -> drop`, "risk 3 -"},
		{`a.example and kind_of("A"|"B", none) == "x" -> drop`, "kind_of A -, kind_of B -"},
		{`a.example and kind_of("A") contains "x" -> drop`, "kind_of A x"},
		{`a.example and late(22:30) -> drop`, "late 22:30 600 1000000 true"},
		{`a.example and late(22:30, wait: 1h, fast: 50KB, big: false) -> drop`, "late 22:30 3600 50000 false"},
		{"fn busy(n: number[]) = over_limit($n)\na.example and busy(1|2) -> drop", "over_limit 1, over_limit 2"},
		{"fn level(n: number[]) = risk($n)\na.example and level(1|2) > 3 -> drop", "risk 1 -, risk 2 -"},
		{"const n = 5\na.example and pairs($n, $n) -> drop", "pairs 5 5"},
		{"a.example and risk(1, =B.example) > 3 -> drop", "risk 1 =b.example"},
		{"fn busy(n: number[]) = risk($n) > 3\na.example and busy(1|2) -> drop", "risk 1 -, risk 2 -"},
		{"if over_limit(5) {\n  a.example -> drop\n}", "over_limit 5"},
		{`a.example and port == 443 and lucky() -> drop`, ""}, // not for that port
	} {
		s, errs := CompileWith(usesAll+x.rules, Connections, have)
		if len(errs)+len(s.OnSave) > 0 || len(s.Rules) != 1 {
			t.Errorf("%s: %s %s", x.rules, texts(errs), texts(s.OnSave))
			continue
		}
		c := &Case{Names: []string{"a.example"}, Ask: func(fact string, _ map[string]*Node) (Value, bool) {
			return Value{Kind: Number, Num: 80}, fact == "port"
		}}
		var asks []string
		for _, q := range s.Waits(s.Rules[0], c) {
			one := q.Function
			for _, v := range q.Given {
				if v == nil {
					one += " -"
				} else if v.Kind == Long {
					one += fmt.Sprint(" ", v.Num)
				} else {
					one += " " + v.String()
				}
			}
			if q.Drop {
				one += " !"
			}
			if q.Extension != "kids TIME" || q.Gone {
				t.Errorf("%s: %+v", x.rules, q)
			}
			asks = append(asks, one)
		}
		if got := strings.Join(asks, ", "); got != x.asks {
			t.Errorf("%s asks %q, not %q", x.rules, got, x.asks)
		}
		if d := s.Decide(c); d.One != nil || len(d.Open) != min(len(asks), 1) {
			t.Errorf("%s: decided without an answer: %+v", x.rules, d)
		}
	}
}

// What an extension answers counts, and what is none, or of another type, is not
// known.
func TestUseAnswers(t *testing.T) {
	have := kids(t)
	num := func(n float64) Value { return Value{Kind: Number, Num: n} }
	for _, x := range []struct {
		cond string
		v    Value
		ok   bool
		want Sure
	}{
		{"over_limit(5)", Yes(true), true, YesSure},
		{"over_limit(5)", Yes(false), true, No},
		{"not over_limit(5)", Yes(false), true, YesSure},
		{"over_limit(5)", Yes(true), false, Maybe},
		{"not over_limit(5)", Yes(true), false, Maybe},
		{"over_limit(5)", num(1), true, Maybe},
		{"over_limit(5)", Value{}, true, Maybe},
		{"risk(5) > 7", num(8), true, YesSure},
		{"risk(5) > 7", num(7), true, No},
		{"risk(5) in 1..7", num(7), true, YesSure},
		{"risk(5) != 7", Value{}, false, Maybe},
		{"kind_of(\"a\") matches /^g/", Value{Kind: Text, Text: "game"}, true, YesSure},
		{"risk(5) != 7", num(math.NaN()), true, Maybe},
		{"kind_of(\"a\") == \"Game\"", Value{Kind: Text, Text: "game"}, true, No},
	} {
		s, errs := CompileWith(usesAll+"a.example and "+x.cond+" -> drop", Connections, have)
		if len(errs)+len(s.OnSave) > 0 {
			t.Fatal(x.cond, errs, s.OnSave)
		}
		c := &Case{Names: []string{"a.example"}, Call: func(*Call) (Value, bool) { return x.v, x.ok }}
		if got := s.Fits(s.Rules[0], c); got != x.want {
			t.Errorf("%s with %+v %v: %v", x.cond, x.v, x.ok, got)
		}
		if _, why := s.Explain(c); !strings.Contains(fmt.Sprint(why), strings.TrimPrefix(x.cond, "not ")) {
			t.Errorf("%s is explained as %v", x.cond, why)
		}
	}
}

func TestUseStarts(t *testing.T) {
	for _, have := range []Extensions{kids(t), nil} { // a device that does not know it yet
		s, errs := CompileWith(usesAll+`
on lesson_done("maths"|"art") -> set($bonus, true, for: 1h), prioritize(1)
on lesson_done -> set($bonus, false)
on lesson_done("bio") -> set($bonus, false), prioritize(1)
on bell and network("Home") -> set($bonus, true)
`, Connections, have)
		if len(errs)+len(s.OnSave) > 0 {
			t.Fatal(errs, s.OnSave)
		}
		for _, x := range []struct {
			trigger, with string
			want          int
		}{{"lesson_done", "maths", 2}, {"lesson_done", "art", 2}, {"lesson_done", "Maths", 1}, {"lesson_done", "", 1}, {"bell", "", 1}, {"over_limit", "", 0}} {
			c := &Case{Trigger: Started("Kids Time", x.trigger), With: x.with, Ask: func(string, map[string]*Node) (Value, bool) { return Yes(true), true }}
			if d := s.Decide(c); len(d.All) != x.want {
				t.Errorf("%s(%q): %d rules", x.trigger, x.with, len(d.All))
			}
		}
		if d := s.Decide(&Case{Names: []string{"a.example"}}); len(d.All)+len(d.Open) > 0 {
			t.Error("a connection starts them")
		}
	}
}

// What is no Hiss is refused always.
func TestUseMistakes(t *testing.T) {
	for _, x := range [][2]string{
		{"@rules 2\nuse lucky from extension \"Kids time\"\na.example", "@rules 2.1"},
		{"@rules 2.1\na.example\nuse lucky from extension \"Kids time\"", "above the first rule"},
		{"@rules 2.1\nif port == 443 {\nuse lucky from extension \"Kids time\"\na.example\n}", "outside of { }"},
		{"@rules 2.1\nuse lucky from \"Kids time\"", "from which extension"},
		{"@rules 2.1\nuse lucky", "from which extension"},
		{"@rules 2.1\nuse lucky as from extension \"Kids time\"", "from which extension"},
		{"@rules 2.1\nuse lucky, from extension \"Kids time\"", "from which extension"},
		{"@rules 2.1\nuse Lucky from extension \"Kids time\"", "name of a function"},
		{"@rules 2.1\nuse lucky from extension kids", "quotation marks"},
		{"@rules 2.1\nuse lucky from extension \"\"", "quotation marks"},
		{"@rules 2.1\nconst who = \"Kids time\"\nuse lucky from extension \"$who\"", "a name with $"},
		{"@rules 2.1\nuse lucky from extension \"Kids time\", \"Other\"", "unexpected"},
		{"@rules 2.1\nconst lucky = a.example\nuse lucky from extension \"Kids time\"", "as my_lucky"},
		{"@rules 2.1\nuse lucky from extension \"Kids time\"\nvar lucky = 1", "already something called lucky"},
		{"@rules 2.1\nuse lucky from extension \"Kids time\"\nuse bell as lucky from extension \"Kids time\"", "as my_bell"},
		{usesAll + "fn f(lucky: number) = a.example\nf(1)", "already something called lucky"},
		{usesAll + "a.example and over_limit($none) -> drop", "$none"},
		{usesAll + "a.example and kind_of(\"a\") matches /(/ -> drop", "missing"},
		{usesAll + "var n = 1\na.example and risk(5) > $n -> drop", "a value goes here"},
		{usesAll + "var n = 1\na.example and over_limit($n) -> drop", "a value goes here"},
		{usesAll + "a.example and kind_of(\"$bonus\") == \"x\" -> drop", "known when saving"},
		{usesAll + "const x = lucky()\na.example -> redirect($x.example)", "only one name"},
		{usesAll + "a.example and over_limit(5, on_fail: route) -> drop", "on_fail: drop goes here"},
		{usesAll + "on lookup(a.example) and lucky() -> drop(for: 1m)", "on lookup nothing is known of lucky"},
		{usesAll + "on lesson_done and lucky() -> set($bonus, true)", "on lesson_done nothing is known of lucky"},
		{usesAll + "on lesson_done and port == 443 -> set($bonus, true)", "on lesson_done nothing is known of port"},
		{usesAll + "on lesson_done and a.example -> set($bonus, true)", "on lesson_done there is no connection"},
		{usesAll + "on lesson_done -> drop", "nothing to drop"},
		{usesAll + "on lesson_done", "with what to do"},
		{usesAll + "on lesson_done(none) -> set($bonus, true)", "none is nothing"},
		{usesAll + "on lesson_done(/a/) -> set($bonus, true)", "a text goes here"},
		{usesAll + "on lesson_done(\"$bonus\") -> set($bonus, true)", "known when saving"},
		{usesAll + "a.example -> set($bonus, lucky())", "goes in a condition"},
		{usesAll + "a.example -> set($bonus, not lucky())", "goes in a condition"},
		{usesAll + "var n = 1\na.example -> set($n, risk(5))", "goes in a condition"},
		{usesAll + "a.example -> redirect(kind_of(\"a\"))", ""},
		{usesAll + "a.example and port == risk(5) -> drop", ""},
		{usesAll + "a.example and pairs(" + strings.Repeat("1|", 60) + "1, " + strings.Repeat("2|", 60) + "2) -> drop", "more than 100"},
		{usesAll + "a.example and kind_of(/(/) == \"x\" -> drop", "missing"},
		{usesAll + "var n = 1\na.example and kind_of([\"$n\"]) == \"x\" -> drop", "known when saving"},
		{usesAll + "const x = kind_of(" + strings.Repeat("\"a\"|", 99) + "\"a\") == \"b\"" + strings.Repeat("\na.example and ($x"+strings.Repeat(" or $x", 90)+") -> drop", 150), "ask too much"},
		{"@rules 2.1\nfn f(n: number[]) = protocol\na.example and f(1|2) == htp -> drop", "can be compared"},
		{usesAll + "a.example and over_limit(" + strings.Repeat("1|", 100) + "1) -> drop", "more than 100"},
	} {
		for _, have := range []Extensions{nil, kids(t)} {
			if _, errs := CompileWith(x[0], Connections, have); len(errs) == 0 || !strings.Contains(texts(errs), x[1]) {
				t.Errorf("%s\n%q is not said: %q", x[0], x[1], texts(errs))
			}
		}
	}
	if _, errs := CompileWith(strings.Replace(usesAll, "\n", "\n@place mitm\n", 1)+"on lesson_done -> set($bonus, true)", Interception, kids(t)); !strings.Contains(texts(errs), "rules of a policy") {
		t.Error("a trigger in the MITM tab:", errs)
	}
	for _, s := range []string{"fn use(x: site) = $x\nuse(a.example) -> drop", "const use = a.example\n$use -> drop", "fn use() = a.example\nuse and port == 443 -> drop", "fn use(x: site) = $x\n(\nuse(a.example)\nor b.example) -> drop", "fn use() = a.example\n(\nuse or b.example) -> drop"} {
		must(t, s, Connections)
		must(t, "@rules 2.1\n"+s, Connections)
	}
}

// What an extension no longer is keeps a text from being saved. One that is saved
// works on, but for the rules that ask for it: they have no answer.
func TestUseGone(t *testing.T) {
	for _, x := range [][2]string{
		{"@rules 2.1\nuse lucky from extension \"Other\"\na.example and lucky(1, 2) == \"x\" -> drop", `no extension "Other"`},
		{"@rules 2.1\nuse other from extension \"Kids time\"\na.example and not other(\"a\"|\"b\") -> drop", "declares no other"},
		{usesAll + "a.example and over_limit(\"a\") -> drop", "minutes: a number goes here"},
		{usesAll + "a.example and over_limit(1, 2) -> drop", "takes no more than that"},
		{usesAll + "a.example and over_limit(hours: 2) -> drop", "takes no hours"},
		{usesAll + "a.example and over_limit(1|2) -> drop", "one number goes here"},
		{usesAll + "a.example and over_limit(none) -> drop", "none goes here only"},
		{usesAll + "a.example and risk() > 5 -> drop", "risk lacks its level"},
		{usesAll + "a.example and risk(5) -> drop", "compare it"},
		{usesAll + "a.example and risk(5) == \"x\" -> drop", "this is a text"},
		{usesAll + "a.example and over_limit(5) > 3 -> drop", "only numbers and times"},
		{usesAll + "const level = risk(5)\na.example and (b.example or not $level) -> drop", "compare it"},
		{usesAll + "a.example and late(22:30, forever) -> drop", "not forever"},
		{usesAll + "a.example and late(22:30, big: port) -> drop", "big: a boolean goes here"},
		{usesAll + "a.example and risk(9007199254741) > 3 -> drop", "too high"},
		{usesAll + "a.example and kind_of(\"a\"|\"b\") == 5 -> drop", "this is a number"},
		{usesAll + "a.example and lesson_done(\"a\") -> drop", "write on lesson_done"},
		{"@rules 2.1\nuse port from extension \"Kids time\"\na.example and port() == 5 -> drop", "as my_port"},
	} {
		text := x[0] + "\nc.example -> drop"
		s, errs := CompileWith(text, Connections, kids(t))
		if len(errs) > 0 || !strings.Contains(texts(s.OnSave), x[1]) || len(s.OnSave) != 1 {
			t.Errorf("%s\n%q is not said once: %q, mistakes %q", x[0], x[1], texts(s.OnSave), texts(errs))
			continue
		}
		c := &Case{Names: []string{"a.example"}, Call: func(q *Call) (Value, bool) { return Yes(true), !q.Gone }, Ask: func(string, map[string]*Node) (Value, bool) { return Yes(true), true }}
		if d := s.Decide(c); len(d.Open) != 1 || d.One != nil {
			t.Errorf("%s: %+v", x[0], d)
		}
		if c.Names = []string{"c.example"}; s.Decide(c).One == nil {
			t.Errorf("%s: the other rule does not work", x[0])
		}
		if s, errs = Compile(text, Connections); len(errs) > 0 || len(s.Rules) != 2 {
			t.Errorf("%s: without extensions: %s", x[0], texts(errs))
		}
	}
}

// FUNC("A"|"B") is FUNC("A") or FUNC("B"), with each answer there is.
func TestUseLaw(t *testing.T) {
	have := kids(t)
	for _, x := range [][2]string{
		{"risk(1|2) > 5", "(risk(1) > 5 or risk(2) > 5)"},
		{"not risk(1|2) > 5", "(not risk(1) > 5 and not risk(2) > 5)"},
		{"kind_of(\"a\"|\"b\", \"c\") != \"1\"", "(kind_of(\"a\", \"c\") != \"1\" or kind_of(\"b\", \"c\") != \"1\")"},
	} {
		var sets []*Set
		for _, cond := range x {
			s, errs := CompileWith(usesAll+"a.example and "+cond+" -> drop", Connections, have)
			if len(errs)+len(s.OnSave) > 0 {
				t.Fatal(cond, errs, s.OnSave)
			}
			sets = append(sets, s)
		}
		for i := range 9 {
			c := &Case{Names: []string{"a.example"}, Call: func(q *Call) (Value, bool) {
				k := i / 3
				if s := q.Given[0].String(); s == "1" || s == "a" {
					k = i % 3
				}
				return Value{Kind: map[string]Kind{"risk": Number, "kind_of": Text}[q.Function], Num: float64(k * 6), Text: fmt.Sprint(k)}, k < 2
			}}
			if a, b := sets[0].Fits(sets[0].Rules[0], c), sets[1].Fits(sets[1].Rules[0], c); a != b {
				t.Errorf("%s is %v, %s is %v (%d)", x[0], a, x[1], b, i)
			}
		}
	}
}

// A const for what an extension answers can be compared, whatever else is done with it.
func TestUseConst(t *testing.T) {
	s, errs := CompileWith(usesAll+"const level = risk(5)\na.example and $level > 3 -> drop\nb.example and $level -> drop", Connections, kids(t))
	if len(errs) > 0 || len(s.OnSave) != 1 {
		t.Fatal(errs, s.OnSave)
	}
	for site, want := range map[string]Sure{"a.example": YesSure, "b.example": Maybe} {
		c := &Case{Names: []string{site}, Call: func(q *Call) (Value, bool) { return Value{Kind: Number, Num: 4}, true }}
		if got := max(s.Fits(s.Rules[0], c), s.Fits(s.Rules[1], c)); got != want {
			t.Error(site, got)
		}
	}
}

func TestUseKey(t *testing.T) {
	keys := map[string]string{}
	for _, text := range []string{
		"use lucky from extension \"Kids time\"\na.example and lucky() -> drop",
		"use lucky from extension \"Other\"\na.example and lucky() -> drop",
		"use bell as lucky from extension \"Other\"\na.example and lucky() -> drop",
		"use over_limit as lucky from extension \"Kids time\"\na.example and lucky() -> drop",
		"use over_limit as lucky from extension \"Kids time\"\na.example and lucky(5) -> drop",
		"use over_limit as lucky from extension \"Kids time\"\na.example and lucky(5, on_fail: drop) -> drop",
	} {
		for _, have := range []Extensions{kids(t)} {
			s, _ := CompileWith("@rules 2.1\n"+text, Connections, have)
			if k := s.Rules[0].Key(); keys[k] != "" {
				t.Errorf("%s\nis the same as\n%s", text, keys[k])
			} else {
				keys[k] = text
			}
		}
	}
	s, _ := Compile("@rules 2.1\nuse lucky as a, bell from extension \"Other\"", Connections)
	if !slices.Equal(s.Uses, []Use{{"a", "Other", "lucky"}, {"bell", "Other", "bell"}}) {
		t.Error(s.Uses)
	}
}

func TestUseTools(t *testing.T) {
	have := kids(t)
	line := "use lucky as luck, lesson_done from extension \"Kids time\"\n"
	src := line + "on lesson_done(\"a\") -> set($a, 1)\na.example and luck() and use(a.example) -> drop"
	got := ""
	for _, s := range Spans("@rules 2.1\n"+src, Connections) {
		if s.Kind != SpanSign {
			got += s.Kind + ":" + ("@rules 2.1\n" + src)[s.Start:s.End] + "|"
		}
	}
	if want := `keyword:@rules 2.1|keyword:use|function:lucky|keyword:as|function:luck|function:lesson_done|keyword:from|keyword:extension|text:"Kids time"|` +
		`keyword:on|trigger:lesson_done|text:"a"|action:set|name:$a|value:1|site:a.example|keyword:and|function:luck|keyword:and|function:use|site:a.example|action:drop|`; got != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
	if got := Format("@rules 2.1\nuse  lucky   as luck,bell   from extension 'x'"); got != "@rules 2.1\nuse lucky as luck, bell from extension 'x'\n" {
		t.Errorf("%q", got)
	}

	k := Known{Extensions: []string{"Kids time", "Other"}, Declares: have}
	for _, x := range []struct {
		src       string
		has, not_ string // with / between them
	}{
		{"|", "use", ""},
		{"us|", "use", ""},
		{"use |", `lucky from extension "Kids time"/lesson_done from extension "Kids time"`, "drop/port"},
		{"use lucky, |", `bell from extension "Kids time"`, "drop"},
		{"use | from extension \"kids time\"", "lucky/bell", "drop"},
		{"use lu| from extension \"kids time\"", "lucky", "drop"},
		{"use | from extension \"Other\"", "", "lucky"},
		{"use lucky |", "from/as", "drop/->"},
		{"use lucky from |", "extension", "from"},
		{"use lucky from extension \"|", `"Kids time"/"Other"`, ""},
		{line + "a.example and |", "luck/port", "$luck/lucky/lesson_done"},
		{line + "on |", "lesson_done/lookup", "luck"},
		{"use over_limit, late from extension \"Kids time\"\nover_limit(|", "on_fail:", "drop"},
		{"use over_limit, late from extension \"Kids time\"\nlate(22:30, fast: |", "50KB", "drop"},
		{"use over_limit, late from extension \"Kids time\"\nlate(22:30, on_fail: |", "drop", "50KB"},
	} {
		at := strings.IndexByte(x.src, '|') + len("@rules 2.1\n")
		src := "@rules 2.1\n" + strings.Replace(x.src, "|", "", 1)
		var got []string
		for _, it := range Complete(src, at, Connections, k).Items {
			got = append(got, it.Text)
		}
		for _, w := range strings.Split(x.has, "/") {
			if w != "" && !slices.Contains(got, w) {
				t.Errorf("%q: %s is missing: %v", x.src, w, got)
			}
		}
		for _, w := range strings.Split(x.not_, "/") {
			if slices.Contains(got, w) {
				t.Errorf("%q: %s should not be there", x.src, w)
			}
		}
	}
	for _, x := range []struct {
		src string
		k   Known
	}{{"@rules 2.1\n", Known{}}, {"@rules 2\n", k}} {
		if slices.ContainsFunc(Complete(x.src, len(x.src), Connections, x.k).Items, func(it suggest.Item) bool { return it.Text == useWord }) {
			t.Errorf("%q has use", x.src)
		}
	}

	for _, x := range [][3]string{
		{"luck()", "luck(): boolean", "from the extension Kids time"},
		{"lucky as", "luck(): boolean", "from the extension Kids time"},
		{"lesson_done(", "on lesson_done(subject: text)", "from the extension Kids time"},
	} {
		at := strings.Index(src, x[0])
		i := AtWith(src, at, Connections, have)
		if i == nil || i.Text != x[1] || i.Doc != x[2] || i.Defined == nil || src[i.Defined.Start:i.Defined.End] != i.Defined.Name {
			t.Errorf("%s: %+v", x[0], i)
		}
		if i := At(src, at, Connections); i == nil || !strings.HasPrefix(i.Text, "use ") {
			t.Errorf("%s: %+v", x[0], i)
		}
	}
}

func TestUseRename(t *testing.T) {
	to := func(name string) string { return map[string]string{"pick": "pick-2", "": "none"}[name] }
	in := "@rules 2.1\nuse lucky, bell as b from extension 'pick' # pick\na.example and lucky() and extension(\"pick\") == 'x'"
	if got, want := RenameExtensions(in, to), strings.NewReplacer("'pick'", `"pick-2"`, `"pick"`, `"pick-2"`).Replace(in); got != want {
		t.Error(got)
	}
}

// Names that stand for more and more of them are refused quickly.
func TestUseDeep(t *testing.T) {
	ones := "1" + strings.Repeat("|1", 99)
	calls, consts := "", "const s0 = lucky() or over_limit("+ones+")\n"
	for i := 1; i < 5; i++ {
		calls += fmt.Sprintf("fn c%d(a: number[]) = c%d(%s)\n", i, i-1, ones)
		consts += fmt.Sprintf("const s%d = $s%d%s\n", i, i-1, strings.Repeat(fmt.Sprintf(" or $s%d", i-1), 99))
	}
	for _, src := range []string{
		"fn c0(a: number[]) = over_limit($a)\n" + calls + "c4(" + ones + ") -> drop",
		"fn c0(a: number[]) = risk($a)\n" + calls + "if c4(" + ones + ") {\na.example\n}",
		consts + "$s4 -> drop",
		"const s0 = risk(5)\nconst s1 = $s0" + strings.Repeat(" or $s0", 110) + "\nconst s2 = $s1" + strings.Repeat(" or $s1", 110) + "\nconst s3 = $s2" + strings.Repeat(" or $s2", 110) + strings.Repeat("\na.example and $s3 -> drop", 50),
		consts + "a.example -> set($bonus, not $s4)",
	} {
		at := time.Now()
		_, errs := CompileWith(usesAll+src, Connections, kids(t))
		if len(errs) == 0 || time.Since(at) > 5*time.Second {
			t.Errorf("%d letters take %v: %v", len(src), time.Since(at), errs)
		}
	}
}

// The same lines are lost with an extension as without it, and a long list is gone
// through once for each comparison.
func TestUseSame(t *testing.T) {
	list := "const l = [" + strings.Repeat("1, ", 20000) + "1]\nconst q = risk(" + strings.Repeat("1|", 99) + "1)"
	for _, text := range []string{
		usesAll + list + strings.Repeat("\na.example and $q in $l -> drop", 300),
		usesAll + strings.Repeat("\na.example and kind_of("+strings.Repeat("\"a\"|", 99)+"\"a\", \"x\") == \"b\" -> drop", 900) + "\nb.example -> drop",
		usesAll + strings.Repeat("\na.example and kind_of("+strings.Repeat("\"a\"|", 99)+"\"a\") matches \"*"+strings.Repeat("a", 300)+"*\" -> drop", 27) + "\nb.example and extension(\"q\") matches /" + strings.Repeat("a", 60000) + "/ -> drop",
		usesAll + "a.example and over_limit(5) and not over_limit(minutes: 5) -> drop",
		usesAll + "a.example and over_limit(5) -> drop\na.example and over_limit(minutes: 5) -> route",
		usesAll + "if over_limit(5) {\nif not over_limit(minutes: 5) {\na.example -> drop\n}\n}",
	} {
		start := time.Now()
		known, errs := CompileWith(text, Connections, kids(t))
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%.60s takes %v", text[len(usesAll):], d)
		}
		without, errs2 := Compile(text, Connections)
		if texts(errs) != texts(errs2) || len(known.Rules) != len(without.Rules) {
			t.Errorf("%.60s: %d rules and %d without the extension: %.300s ... %.300s", text[len(usesAll):], len(known.Rules), len(without.Rules), texts(errs), texts(errs2))
		}
	}
}

// In a text with the rules of both places a use line stands above the first rule of
// the text, or of its block, and its names count in all of it.
func TestUseBlocks(t *testing.T) {
	p, m, errs := CompileBothWith("@rules 2.1\nuse lucky from extension \"Kids time\"\na.example and lucky() and risk(5) > 3 -> drop\n@place mitm {\nuse risk, nope from extension \"Kids time\"\nb.example and lucky() and risk(5) > 3 -> drop\n}", kids(t))
	if len(errs) > 0 || len(p.Rules) != 1 || len(m.Rules) != 1 || len(p.Uses) != 3 || len(m.Uses) != 3 {
		t.Error(errs, p.Uses, m.Uses)
	}
	if len(p.OnSave) != 1 || len(m.OnSave) != 0 {
		t.Error("what is wrong is not told once:", p.OnSave, m.OnSave)
	}
	for _, s := range []*Set{p, m} {
		c := &Case{Names: []string{"a.example"}}
		if s == m {
			c.Names[0] = "b.example"
		}
		if q := s.Waits(s.Rules[0], c); len(q) != 2 {
			t.Error(q)
		}
	}
	for src, want := range map[string]string{
		"@place mitm {\na.example/x -> drop\nuse lucky from extension \"Kids time\"\n}":                                        "above the first rule",
		"@place mitm {\na.example/x -> drop\n}\nuse lucky from extension \"Kids time\"":                                        "above the first rule",
		"use lucky from extension \"Kids time\"\n@place mitm {\nlocal const lucky = a.example\n$lucky/x -> drop\n}":            "already something called lucky",
		"@place mitm {\nuse lucky from extension \"Kids time\"\n}\n@place policy {\nuse lucky from extension \"Kids time\"\n}": "already something called lucky",
		"@place mitm {\nuse bell from extension \"Kids time\"\non bell -> log\n}":                                              "rules of a policy",
	} {
		if errs := Check("@rules 2.1\n"+src, Connections); len(errs) != 1 || !strings.Contains(errs[0].Error(), want) {
			t.Errorf("%s: %v", src, errs)
		}
	}
	names := asksExtensions("@rules 2.1\n@place mitm {\nuse lucky from extension \"Kids time\"\na.example/x and lucky() -> drop\n}")
	if !slices.Contains(names, "Kids time") {
		t.Error(names)
	}
}

// A const that an answer is compared with is a site elsewhere.
func TestUseShared(t *testing.T) {
	for _, have := range []Extensions{kids(t), nil} {
		s, errs := CompileWith(usesAll+"const q = /ads/\na.example and kind_of(\"a\") matches $q -> drop\n$q -> drop", Connections, have)
		if len(errs)+len(s.OnSave) > 0 || s.Decide(&Case{Names: []string{"ads.example"}}).One == nil {
			t.Error(errs, s.OnSave)
		}
		if _, errs = CompileWith(usesAll+"const q = \"ads.example\"\na.example and kind_of(\"a\") == $q -> drop\n$q -> drop", Connections, have); len(errs) != 1 {
			t.Error("a text is a site:", errs)
		}
	}
	if errs := Check("@rules 2.1\n@place mitm {\nconst x = b.example\n}\nuse lucky from extension \"Kids time\"\n$x and lucky() -> drop", Connections); len(errs) > 0 {
		t.Error(errs)
	}
}

// A local use line brings names in for its place block only.
func TestUseLocal(t *testing.T) {
	const kid = ` from extension "Kids time"`
	src := "@rules 2.1\n@place mitm {\nlocal use lucky as f, risk as level" + kid + "\na.example/x and f and level(3) > 1 -> drop\n}\n" +
		"@place policy {\nlocal use over_limit as f, lesson_done as bell" + kid + "\nglobal use risk" + kid + "\nvar on_ = false\na.example and f(60) -> drop\non bell -> set($on_, true)\n}\nb.example and risk(1) > 5 -> drop"
	p, m, errs := CompileBothWith(src, kids(t))
	if len(errs) > 0 || len(p.OnSave)+len(m.OnSave) > 0 {
		t.Fatal(errs, p.OnSave, m.OnSave)
	}
	for _, s := range []*Set{p, m} {
		for _, r := range s.Rules {
			if strings.Contains(r.Target.String()+r.Trigger, ofBlock) {
				t.Errorf("%q", r.Target.String())
			}
		}
		for _, u := range s.Uses {
			if strings.Contains(u.Name, ofBlock) {
				t.Errorf("%q", u.Name)
			}
		}
	}
	ask := func(s *Set, i int) string {
		for _, q := range s.Waits(s.Rules[i], &Case{Names: []string{"a.example", "b.example"}}) {
			return q.Function
		}
		return ""
	}
	if got := ask(p, 0); got != "over_limit" {
		t.Error(got)
	}
	if f := Format(src); Format(f) != f || !strings.Contains(f, "  local use lucky as f, risk as level from extension") {
		t.Error(f)
	}
	for src, want := range map[string]string{
		"@rules 2\nlocal use lucky" + kid + "\na.example":                                                             "came with version 2.1",
		"local use lucky" + kid + "\na.example and lucky -> drop":                                                     "local goes with a name in a place block",
		"@place policy {\nlocal use lucky" + kid + "\n}\na.example and lucky -> drop":                                 "lucky",
		"@place policy {\nlocal use lesson_done as bell" + kid + "\n}\nvar x = false\non bell -> set($x, true)":       "bell",
		"use lucky" + kid + "\n@place policy {\nlocal use lucky" + kid + "\na.example and lucky -> drop\n}":           "already something called lucky",
		"@place policy {\nlocal use lucky, lucky" + kid + "\na.example and lucky -> drop\n}":                          "already something called lucky",
		"@place policy {\nlocal use lucky" + kid + "\nlocal fn lucky() = port == 1\na.example and lucky() -> drop\n}": "already something called lucky",
		"@place policy {\na.example -> drop\nlocal use lucky" + kid + "\n}":                                           "above the first rule",
		"@place policy {\nlocal use risk as app" + kid + "\na.example and app(1) > 1 -> drop\n}":                      "app means something already",
		"@place policy {\nlocal use nothing_here as f" + kid + "\na.example and f -> drop\n}":                         "declares no nothing_here",
		"@place policy {\nlocal use lesson_done as f" + kid + "\na.example and f -> drop\n}":                          "f starts a rule",
	} {
		if !strings.HasPrefix(src, "@rules") {
			src = "@rules 2.1\n" + src
		}
		p, _, errs := CompileBothWith(src, kids(t))
		if got := texts(errs) + texts(p.OnSave); !strings.Contains(got, want) || strings.Contains(got, ofBlock) {
			t.Errorf("%s\n%q\nwant %s", src, got, want)
		}
	}
	// The name of an action stays one behind ->.
	if p, _, errs := CompileBothWith("@rules 2.1\n@place policy {\nlocal use lucky as drop"+kid+"\na.example -> drop\n}", kids(t)); len(errs) > 0 || len(p.Rules) != 1 || !strings.Contains(texts(p.OnSave), "drop means something already") {
		t.Error(errs, p.OnSave)
	}
	// The editor knows them in their block only.
	known := Known{Declares: kids(t)}
	has := func(at int, name string) bool {
		return slices.ContainsFunc(Complete(src, at, Connections, known).Items, func(x suggest.Item) bool { return x.Text == name })
	}
	first, second, last := strings.Index(src, "a.example/x"), strings.Index(src, "a.example and f(60)"), strings.Index(src, "b.example")
	if !has(first, "level") || has(second, "level") || has(last, "level") || has(last, "f") || !has(last, "risk") || !has(second, "f") {
		t.Error("completion")
	}
	if !has(strings.Index(src, "use lucky"), useWord) {
		t.Error("no use behind local")
	}
	for at, want := range map[int]string{strings.Index(src, "level(3)"): "risk", strings.Index(src, "f(60)"): "over_limit"} {
		i := AtWith(src, at, Connections, kids(t))
		if i == nil || i.Defined == nil || !strings.Contains(i.Defined.Line, want) {
			t.Errorf("%s: %+v", want, i)
		}
	}
}
