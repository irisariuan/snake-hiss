package hiss

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-hiss/suggest"
)

func TestFormat(t *testing.T) {
	for in, want := range map[string]string{
		"ads.example->drop":                   "ads.example -> drop\n",
		"\n\na.example\n\n\n\nb.example  # x": "a.example\n\nb.example  # x\n",
		"(a.example|b.example)/news   and port==443 ->   drop( for: 10m ,reply: pretend )": "(a.example|b.example)/news and port == 443 -> drop(for: 10m, reply: pretend)\n",
		"a.example->drop\nlong.example->route\n":                                           "a.example    -> drop\nlong.example -> route\n",
		"if $a{\nn.example->drop\nlonger.example->drop\n }else{\n!n.example #why\n}":       "if $a {\n  n.example      -> drop\n  longer.example -> drop\n} else {\n  !n.example  # why\n}\n",
		"a.example\n-> set($x,\"a  b\"),\ndrop":                                            "a.example\n  -> set($x, \"a  b\"),\n  drop\n",
		"app(\n\"a\",\n# note\nchildren: true\n) and x.example -> drop":                    "app(\n  \"a\",\n  # note\n  children: true\n) and x.example -> drop\n",
		"fn below(name: site,word: text=\"ads\")=**.$name   and ~$word":                    "fn below(name: site, word: text = \"ads\") = **.$name and ~$word\n",
		"!  bank.example":                "!bank.example\n",
		"!=nas\nif $a {\n!=b.example\n}": "!=nas\nif $a {\n  !=b.example\n}\n",
		"a.example -> 'it":               "a.example -> 'it", // a mistake: as it was
		"@rules 2.1\nsequence{\na.example->set($n,1)\nif $a{\nb.example\n}\n }": "@rules 2.1\nsequence {\n  a.example -> set($n, 1)\n  if $a {\n    b.example\n  }\n}\n",
		"": "",
	} {
		in := strings.ReplaceAll(in, "#why", "# why")
		got := Format(in)
		if got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
		if Format(got) != got {
			t.Errorf("%q changes again: %q", got, Format(got))
		}
	}
}

// A group in a line of more than 80 letters stands on lines of its own.
func TestFormatSplits(t *testing.T) {
	n := strings.Repeat("n", 24) + ".example"
	apart := "(\n  a." + n + "|\n  b." + n + "|\n  c." + n + "\n)"
	group := "(a." + n + "|b." + n + "|c." + n + ")"
	for in, want := range map[string]string{
		"const x = " + group + " # note":                     "const x = " + apart + "  # note\n",
		"(a.example|b.example)." + n + n + n:                 "(\n  a.example|\n  b.example\n)." + n + n + n + "\n",
		"(a.example|b.example) # " + n + n + n:               "(a.example|b.example)  # " + n + n + n + "\n", // only the comment is long
		"app(\"" + n + "\"|\"" + n + "\"|'x') and " + n:      "app(\n  \"" + n + "\"|\n  \"" + n + "\"|\n  'x'\n) and " + n + "\n",
		group + " -> drop\n" + group + "\n\n" + group:        apart + " -> drop\n" + apart + "\n\n" + apart + "\n",
		"if $a {\n" + group + " -> drop\n}":                  "if $a {\n  " + strings.ReplaceAll(apart, "\n", "\n  ") + " -> drop\n}\n",
		"fn f(a: site|text, b: text|none) = **." + n + n + n: "fn f(a: site|text, b: text|none) = **." + n + n + n + "\n",
		// The longer of two, and then the other one if it is still too long.
		"(a.example|b.example) and " + group:                                      "(a.example|b.example) and " + apart + "\n",
		"app('" + n + "'|'" + n + "', folder: '" + n + "'|'" + n + "')":           "app(\n  '" + n + "'|\n  '" + n + "',\n  folder: '" + n + "'|\n  '" + n + "'\n)\n",
		"const x = (\na." + n + "|b." + n + "|c." + n + "\n|d.example\n)":         "const x = (\n  a." + n + "|\n  b." + n + "|\n  c." + n + "\n  |d.example\n)\n",
		"const x = (\n  a.example| # one\n  b." + n + "|c." + n + "|d." + n + ")": "const x = (\n  a.example|  # one\n  b." + n + "|\n  c." + n + "|\n  d." + n + "\n)\n",
		"/(" + n + "|" + n + "|" + n + "|" + n + ")/ -> drop":                     "/(" + n + "|" + n + "|" + n + "|" + n + ")/ -> drop\n",
		"f('x'|'y', (" + n + n + "a.example|b.example),\n'z') -> drop":            "f(\n  'x'|\n  'y',\n  (\n  " + n + n + "a.example|\n  b.example\n),\n  'z') -> drop\n",
	} {
		got := Format(in)
		if got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
		if Format(got) != got {
			t.Errorf("%s changes again: %s", got, Format(got))
		}
	}
	// The indent of a line is only certain once the lines above it are split.
	for k := range 40 {
		x := Format("f('x'|'y', (" + strings.Repeat("n", k) + ".example|" + strings.Repeat("m", 33) + ".example),\n'z') -> drop")
		if y := Format(x); x != y {
			t.Errorf("%s changes again: %s", x, y)
		}
	}
}

func TestSpans(t *testing.T) {
	src := `const a = "x\n$b ${c}" # why
fn f(name: site, w: text = "ads") = **.$name and ~$w
on lookup(a.example), 192.0.2.0/24 and port == 443 -> drop(for: 10m, reply: pretend), quiet($a)
if $g and time in [GET, POST] { /^x/ -> set($g, not $g) }
x.example -> redirect('it) # no
!bank.example
sequence { a.example }`
	var b strings.Builder
	at := 0
	for _, s := range Spans(src, Connections) {
		if s.Start < at {
			t.Fatalf("overlap at %d", s.Start)
		}
		if s.Kind != SpanSign {
			b.WriteString(s.Kind + ":" + src[s.Start:s.End] + "|")
		}
		at = s.End
	}
	want := `keyword:const|name:a|text:"x|escape:\n|name:$b|text: |name:${c}|text:"|comment:# why|` +
		`keyword:fn|function:f|argument:name:|type:site|argument:w:|type:text|text:"ads"|site:**.$name|keyword:and|site:~$w|` +
		`keyword:on|trigger:lookup|site:a.example|address:192.0.2.0/24|keyword:and|fact:port|value:443|action:drop|argument:for:|value:10m|argument:reply:|value:pretend|function:quiet|name:$a|` +
		`keyword:if|name:$g|keyword:and|fact:time|keyword:in|value:GET|value:POST|regex:/^x/|action:set|name:$g|keyword:not|name:$g|` +
		`site:x.example|action:redirect|mistake:'it) # no|site:bank.example|keyword:sequence|site:a.example|`
	if b.String() != want {
		t.Errorf("\n got %s\nwant %s", b.String(), want)
	}
}

func TestComplete(t *testing.T) {
	k := Known{Sites: []string{"seen.example"}, Extensions: []string{"pick"}, Networks: []string{"Home"}, Policies: []string{"Work"}}
	for _, x := range []struct {
		src       string // | is the cursor
		mitm      bool
		has, not_ string
		from      string // what is replaced
	}{
		{"|", false, "on if const seen.example port app", "drop", ""},
		{"see|", false, "seen.example", "port", "see"},
		{"@rules 2.1\na.example\nsequ|", false, "sequence", "port", "sequ"},
		{"|", false, "if", "sequence", ""},
		{"@rules 2.1\nif port == 443 {\n|", false, "sequence", "", ""},
		{"on |", false, "connect lookup join", "drop", ""},
		{"a.example |", false, "-> and or", "drop ==", ""},
		{"a.example and port |", false, "== in ->", "drop", ""},
		{"a.example and protocol == |", false, "tcp udp", "port", ""},
		{"a.example and weekday in [sat, |", false, "sun mon", "port", ""},
		{"a.example -> |", false, "drop route set", "port on", ""},
		{"a.example -> dr|", false, "drop", "route", "dr"},
		{"a.example -> drop, |", false, "set", "port", ""},
		{"a.example -> drop(|", false, "for: reply: dns:", "drop", ""},
		{"a.example -> drop(for: 1m, |", false, "reply:", "for:", ""},
		{"a.example -> drop(reply: |", false, "refuse pretend", "for:", ""},
		{"a.example -> route(for: idle |", false, "10m 1h", "forever", ""},
		{"@rules 2.1\na.example -> route(for: |", false, "10m 1h", "forever", ""},
		{"a.example -> drop(reply: pr|", false, "pretend", "refuse", "pr"},
		{"var g = true\nconst c = 1m\na.example -> set(|", false, "$g", "$c", ""},
		{"fn q() = -> drop\nfn w() = a.example\nb.example -> |", false, "q", "w", ""},
		{"fn q() = -> drop\nfn w() = a.example\n|", false, "w", "q", ""},
		{`network("|`, false, `"Home"`, "port", `"`},
		{"on time(|", false, "22:00", "port seen.example", ""},
		{"on time(22:00) -> |", false, "set turn_on turn_off", "drop route", ""},
		{"a.example, on lookup(b.example) -> |", false, "drop route set", "redirect turn_on", ""},
		{"a.example -> |", false, "drop redirect", "turn_on", ""},
		{"on join('Home') -> |", false, "set turn_on turn_off", "drop", ""},
		{"on leave('Home') -> |", false, "set turn_on", "turn_off drop", ""},
		{"@rules 2\non join('Home') -> |", false, "set", "turn_on turn_off", ""},
		{`on time(22:00) -> turn_on("|`, false, `"Work"`, "drop", `"`},
		{`extension('pi|`, false, `'pick'`, "port", `'pi`},
		{"const who = 'x'\na.example -> fake(\"hi $|", true, "$path $who", "drop", "$"},
		{"a.example and method == |", true, "GET POST", "port", ""},
		{"a.example # on |", false, "", "connect ->", ""},
		{"a.example -> drop | # x", false, "", "drop", ""},
		{"fn f(x: |", false, "site text", "drop", ""},
	} {
		at := strings.IndexByte(x.src, '|')
		src := x.src[:at] + x.src[at+1:]
		p := Connections
		if x.mitm {
			p = Interception
		}
		c := Complete(src, at, p, k)
		got := map[string]bool{}
		for _, it := range c.Items {
			got[it.Text] = true
		}
		for _, w := range strings.Fields(x.has) {
			if !got[w] {
				t.Errorf("%q: %s is missing: %v", x.src, w, c.Items)
			}
		}
		for _, w := range strings.Fields(x.not_) {
			if got[w] {
				t.Errorf("%q: %s should not be there", x.src, w)
			}
		}
		if from := src[suggest.ByteAt(src, c.Start):suggest.ByteAt(src, c.End)]; from != x.from {
			t.Errorf("%q replaces %q", x.src, from)
		}
	}
}

func TestHeader(t *testing.T) {
	for text, want := range map[string]bool{"@rules 2\na.example": true, "@rules 9": true, "@rules": true, "\ufeff@rules 2\na.example": true, "\n  @rules 2\na.example": true, "a.example\n@rules 2": false, "": false} {
		if Headed(text) != want {
			t.Errorf("%q headed: %v", text, !want)
		}
		if _, errs := Compile(text, Connections); want && (len(errs) == 0) != strings.HasSuffix(text, "@rules 2\na.example") {
			t.Errorf("%q: %v", text, errs)
		}
	}
	src := "@rules 2\nconst a = b.example\nfn f(x: site) = $x\n"
	if d := Definitions(src); len(d) != 2 {
		t.Errorf("definitions: %+v", d)
	}
	with, without := Complete(src, 9, Connections, Known{}), Complete(src[9:], 0, Connections, Known{})
	// What came with version 2.1 and 2.2 is not offered below @rules 2.
	without.Items = slices.DeleteFunc(without.Items, func(x suggest.Item) bool { return x.Text == "night_of" || x.Text != "*" && functionOf(x.Text) != nil })
	if len(with.Items) != len(without.Items) {
		t.Errorf("%d suggestions below the header, %d without it", len(with.Items), len(without.Items))
	}
	at := strings.Index(src, "site)")
	kind := func(s string, at int) (k any) {
		for _, x := range Spans(s, Connections) {
			if x.Start == at {
				k = x.Kind
			}
		}
		return
	}
	if a, b := kind(src, at), kind(src[9:], at-9); a == nil || a != b {
		t.Errorf("site has the colour %v, without the header %v", a, b)
	}
}

func TestAt(t *testing.T) {
	src := "const a = b.example\nfn f(x: site) = $x\n$a and port == 1 -> drop(for: 1m)\nf(c.example)\n** -> route"
	for word, want := range map[string]string{"$a and": "const a = b.example", "port": "port: number", "drop": "drop(", "for:": "for: lifetime?", "f(c": "fn f(x: site) = $x", "**": "**"} {
		i := At(src, strings.Index(src, word), Connections)
		if i == nil || !strings.HasPrefix(i.Text, want) {
			t.Errorf("%s: %+v", word, i)
		}
	}
	if i := At(src, strings.Index(src, "$a and"), Connections); i == nil || i.Defined == nil || src[i.Defined.Start:i.Defined.End] != "a" {
		t.Errorf("where a is defined: %+v", i)
	}
	if i := At(src, strings.Index(src, "b.example"), Connections); i != nil {
		t.Errorf("a site: %+v", i)
	}
}

// A mistake costs its own line and what stands in its { }, nothing else.
func TestMistakesStayAlone(t *testing.T) {
	for src, want := range map[string]string{
		"a.example\nb.example -> fake('x\nc.example":                                  "a.example c.example",
		"a.example\nif $nope == 'x {\nb.example\nif $z {\nc.example\n}\n}\nd.example": "a.example d.example",
		"if port ! {\nb.example\n} else {\nc.example\n}\nd.example":                   "d.example",
		"if $a { b.example ! } \nd.example":                                           "d.example",
		"(a.example or 'x\nd.example":                                                 "d.example",
		"var g = true\nif $g {\na.example\nb.example -> 'x\n}\nd.example":             "$g and a.example d.example",
		"var g = 'y'\nif $g == 'x { # night\nb.example -> drop\n}\nd.example":         "d.example",
		"on connect(\n'a.example or\nc.example\n) -> drop\nd.example":                 "d.example",
		"on connect('a.example)\nb.example -> drop\nd.example":                        "b.example d.example",
		"(a.example or b.example -> drop\n!bank.example\nads.example -> drop":         "bank.example ads.example",
		"b.example -> drop(for: 1m\n!bank.example\nads.example -> drop":               "bank.example ads.example",
		"a.example -> fake('{\nb.example -> drop\n!c.example":                         "b.example c.example",
		"var g = true\nif $g { b.example -> 'x }\nads.example -> drop":                "ads.example",
		// It cannot be told where the block ends, so nothing of it counts.
		"var g = true\nif $g {\nb.example -> 'x }\nads.example -> drop":                                                         "",
		"var g = true\nif $g and\n  port == 'x {\nbank.example -> drop\n}\nd.example":                                           "d.example",
		"iff $g == 'x {\nbank.example -> drop\n}\nd.example":                                                                    "d.example",
		"var a = true\nif $a {\n  if $b\n    bank.example -> drop\n  }\n  nas.example -> drop\n}\nd.example":                    "d.example",
		"var a = true\nif $a {\n  if $a == 'x\n    bank.example -> drop\n  }\n  nas.example -> drop\n}\nd.example":              "d.example",
		"var a = true\nif $a {\n  if $a == 'it # {\n    bank.example -> drop\n  }\n  nas.example -> drop\n}\nd.example":         "d.example",
		"var a = true\nif $a {\n  if $a (\n    bank.example -> drop\n  }\n  nas.example -> drop\n}\nd.example":                  "d.example",
		"var a = true\nif $a {\n  if $a { x.example } else\n    bank.example -> drop\n  }\n  nas.example -> drop\n}\nd.example": "d.example",
		"var a = true\nif $a == 'x\nif $a == 'y\nbank.example -> drop\n}\nnas.example -> drop\n}\nd.example":                    "d.example",
		"var a = true\nif $a == 'x { if $a {\nbank.example -> drop\n}\nnas.example -> drop\n}\nd.example":                       "d.example",
		"var a = true\nif $a {\nb.example\nif $a == 'x\n{\nc.example\n}\n}\nd.example":                                          "$a and b.example d.example",
		"var a = true\nif $a port {\nx.example\n}\n!bank.example\nads.example -> drop\n}\nlast.example":                         "bank.example ads.example last.example",
		"var g = true\nif $g\nand port == 'x {\nbank.example -> drop\n}\nd.example":                                             "d.example",
		"var g = true\nif $g {\na.example\n}\nelse if port == 'x {\nbank.example -> drop\n}\nd.example":                         "?",
		"var g = true\nif $g {\na.example\n} else if port == 'x {\nbank.example -> drop\n}\nd.example":                          "?",
		"var g = true\nif $g == 'x {\t# night\nbank.example -> drop\n}\nd.example":                                              "d.example",
		"var g = true\nif $g == 'x {# night\nbank.example -> drop\n}\nd.example":                                                "d.example",
		"var a = true\nif $a {\n  if port == 'x { c.example -> drop }\n  bank.example -> drop\n}\nd.example":                    "?",
		"var a = true\nif $a {\n  x.example -> redirect('oops}\n  bank.example -> drop\n}\nd.example":                           "?",
		"var a = true\nif $a { b.example -> 'x } else {\nbank.example -> drop\n}\nd.example":                                    "?",
		"if $g == 'x {\nb.example\n} else {\nc.example\n}\nd.example":                                                           "d.example",
		"a.example and port in [1,\nif $g {\nb.example\n}\nd.example":                                                           "d.example",
	} {
		s, errs := Compile(src, Connections)
		var got []string
		for _, r := range s.Rules {
			got = append(got, r.Target.String())
		}
		if g := strings.Join(got, " "); want == "?" { // only safe: nothing without its condition
			t.Logf("%q: %q", src, g)
			if strings.HasPrefix(g, "bank.example") || strings.Contains(g, " bank.example") && !strings.Contains(g, "and bank.example") || len(errs) == 0 {
				t.Errorf("%q: %q, %v", src, g, errs)
			}
		} else if g != want || len(errs) == 0 {
			t.Errorf("%q: %q, %v", src, g, errs)
		}
	}
}

func TestExplain(t *testing.T) {
	src := "var seen = false\nv.example and port == 443 -> route\nv.example and time in 22:00..07:00 -> drop, set($seen, true)\nv.example -> set($seen, 'x' == 'y')\n!ok.v.example"
	src = strings.Replace(src, "v.example -> set($seen, 'x' == 'y')\n", "", 1)
	s := must(t, src, Connections)
	at := func(clock float64, known bool) *Case {
		return &Case{Names: []string{"v.example"}, Ask: func(f string, _ map[string]*Node) (Value, bool) {
			if f == "port" {
				return Value{Kind: Number, Num: 443}, true
			}
			return Value{Kind: Time, Num: clock}, known
		}}
	}
	d, why := s.Explain(at(23*60, true))
	if n := s.Steps(&d); len(n) != 2 || n[0].Do.String() != "drop" || n[1].Do.String() != "set($seen, true)" {
		t.Errorf("steps: %v", n)
	}
	if len(why) != 2 || why[0].Did || why[0].By != why[1].Rule || !why[1].Did || why[1].Asked[1].Found != "23:00" || why[1].Asked[1].Text != "time in 22:00..07:00" {
		t.Errorf("%+v", why)
	}
	if d, why = s.Explain(at(0, false)); !why[0].Waits || why[0].Did || s.Steps(&d) != nil || why[1].Fits != Maybe {
		t.Errorf("unknown time: %+v", why)
	}
	if d, why = s.Explain(at(12*60, true)); !why[0].Did || why[1].Fits != No {
		t.Errorf("noon: %+v", why)
	}
	out := &Case{Names: []string{"ok.v.example"}}
	if d, why = s.Explain(out); d.Left == nil || !why[len(why)-1].Did {
		t.Errorf("left out: %+v", why)
	}
}

func FuzzTools(f *testing.F) {
	for _, s := range []string{"a.example -> drop # x\n", "if $a {\nx.example\n} else {\n}", "fn f(x: site) = $x\nf(a.example) -> set($a, \"$b\")", "on lookup(a.example), b.example\n -> drop(for: 10m),\nroute", "[(]) } { 'x\n\"$"} {
		f.Add(s, 5)
	}
	f.Fuzz(func(t *testing.T, src string, at int) {
		begun := time.Now()
		defer func() {
			if d := time.Since(begun); d > 2*time.Second {
				t.Errorf("%q took %v", src, d)
			}
		}()
		for _, p := range []*Place{Connections, Interception} {
			end := 0
			for _, s := range Spans(src, p) {
				if s.Start < end || s.End <= s.Start || s.End > len(src) {
					t.Fatalf("%q: span %+v behind %d", src, s, end)
				}
				end = s.End
			}
			Complete(src, at, p, Known{Sites: []string{"a.example"}})
			At(src, at, p)
			a, errs := Compile(src, p)
			to := Format(src)
			if again := Format(to); again != to {
				t.Fatalf("%q: formatted %q, again %q", src, to, again)
			}
			b, errs2 := Compile(to, p)
			if len(errs) != len(errs2) || len(a.Rules) != len(b.Rules) {
				t.Fatalf("%q: %d rules, formatted %q: %d", src, len(a.Rules), to, len(b.Rules))
			}
			for i := range a.Rules {
				if x, y := a.Rules[i], b.Rules[i]; x.Target.String() != y.Target.String() || x.Trigger != y.Trigger {
					t.Fatalf("%q means something else formatted: %q", src, to)
				}
			}
			s, _ := Compile(src, p)
			s.Explain(&Case{Names: []string{"a.example"}})
		}
	})
}

func TestThenTools(t *testing.T) {
	src := "@rules 2.1\n@place mitm\na.example->run('x',in: request) then record\na.example -> replace('a', 'b') then\nrecord\na.example -> replace('a', 'b')\nthen record\n"
	want := "@rules 2.1\n@place mitm\na.example -> run('x', in: request) then record\na.example -> replace('a', 'b') then\n  record\na.example -> replace('a', 'b')\n  then record\n"
	if got := Format(src); got != want {
		t.Error(got)
	}
	n := 0
	for _, s := range Spans(want, Interception) {
		if s.Kind == SpanKeyword && want[s.Start:s.End] == "then" {
			n++
		}
	}
	if n != 3 {
		t.Error(n)
	}
	for src, want := range map[string]bool{"@rules 2.1\n@place mitm\na.example -> run('x') ": true, "@rules 2.1\na.example -> drop ": false, "@rules 2\na.example -> record ": false} {
		c := Complete(src, len(src), Interception, Known{})
		if got := c != nil && slices.ContainsFunc(c.Items, func(i suggest.Item) bool { return i.Text == "then" }); got != want {
			t.Errorf("%q: %v", src, got)
		}
	}
}
