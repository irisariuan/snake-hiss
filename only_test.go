package hiss

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestOnly(t *testing.T) {
	for _, x := range []struct{ name, src, want string }{
		{"version 2", "@rules 2\na.example -> drop", "@rules 2\na.example -> drop"},
		{"nothing for it", "@rules 2.1\n# mine\na.example # why\n", "@rules 2.1\n# mine\na.example # why\n"},
		{"a block", "@rules 2.1\na.example # why\n@place mitm { # s3cret\n  # s3cret\n  a.example -> drop # s3cret\n} # after\nb.example", "@rules 2.1\na.example # why\n@place mitm {\n\n\n} # after\nb.example"},
		{"braces inside", "@rules 2.1\n@place mitm {\n  sequence {\n    a.example -> drop\n  }\n}\nsequence {\n  b.example\n}", "@rules 2.1\n@place mitm {\n\n\n\n}\nsequence {\n  b.example\n}"},
		{"the whole text", "@rules 2.1\n@place mitm\na.example -> drop\n", "@rules 2.1\n@place mitm\n\n"},
		{"policy blocks", "@rules 2.1\n@place policy {\n  a.example\n}\n@place mitm {\n  b.example\n}", "@rules 2.1\n@place policy {\n  a.example\n}\n@place mitm {\n\n}"},
		{"names", "@rules 2.1\n$mine\n@place mitm {\n  const mine = $list\n  const list = (a.example| # s3cret\n  b.example)\n  const key = \"s3cret\"\n  local const more = \"s3cret\"\n}", "@rules 2.1\n$mine\n@place mitm {\n  const mine = $list\n  const list = (a.example|\n  b.example)\n\n\n}"},
		{"a word that is a name too", "@rules 2.1\napi.example # $api\n/$api/ -> drop\na.example and app('$api') -> drop\n@place mitm { # s3cret\n  const api = \"s3cret\"\n  a.example -> replace(\"a\", \"$api\")\n}", "@rules 2.1\napi.example # $api\n/$api/ -> drop\na.example and app('$api') -> drop\n@place mitm {\n\n\n}"},
		{"a comment beside the place", "@rules 2.1\n@place mitm # s3cret\na.example", "@rules 2.1\n@place mitm\n"},
	} {
		got, ok := Only(x.src, Connections)
		if !ok {
			_, errs := Compile(x.src, Connections)
			t.Errorf("%s: %q %v", x.name, got, errs)
			continue
		}
		if strings.Count(got, "\n") != strings.Count(x.src, "\n") {
			t.Errorf("%s: other lines: %q", x.name, got)
		}
		lines := strings.Split(got, "\n")
		for i := range lines {
			lines[i] = strings.TrimRight(lines[i], " ")
		}
		if got = strings.Join(lines, "\n"); got != x.want {
			t.Errorf("%s:\n%q\n%q", x.name, got, x.want)
		}
	}
}

// What is left means the same for its place and nothing for the other one.
func TestOnlyMeansTheSame(t *testing.T) {
	n := 0
	for _, src := range []string{
		"@rules 2.1\na.example -> drop\n@place mitm {\nb.example -> record\n}\nc.example -> route",
		"@rules 2.1\n@place mitm {\na.example/x -> drop\n}\n@place policy {\nb.example\n}\n@place mitm {\nc.example/x -> drop }",
		"@rules 2.1\n$shops\n@place mitm {\nconst shops = (a.example|b.example)\nlocal const ads = \"/ads/\"\n$shops and request_url contains $ads -> drop\n}",
		"@rules 2.1\nfn posts(s: site) = $s and method == POST\nglobal fn web() = port == 443\na.example and web() -> drop\n@place mitm {\nposts(a.example) -> drop\n}",
		"@rules 2.1\n@place mitm {\nlocal const x = a.example\nlocal fn f(y: site) = $y and connected(${x})\nlocal fn g() = -> drop\nf(b.example) -> g()\n}\n@place policy {\nlocal const x = c.example\non connect($x) and app(\"$x\") -> drop\nwww.$x\n}",
		"@rules 2.1\n$seen and a.example -> drop\n@place mitm {\nvar seen = false\nlocal var n = \"1\"\na.example -> set($seen, true), set($n, \"2\"), replace(\"a\", \"$n\")\n}",
		"@rules 2.1\n@place mitm {\n!a.example\n}\nb.example",
		"@rules 2.1\na.example and web -> drop\n/re{1}/ -> f ()\n@place mitm {\nfn web() = not b.a.example\nfn f() = -> drop\nc.example/y and web() -> drop\n}",
	} {
		want, errs := Compile(src, Connections)
		if len(errs) > 0 {
			continue
		}
		if _, errs := Compile(src, Interception); len(errs) > 0 {
			continue
		}
		text, ok := Only(src, Connections)
		got, errs := Compile(text, Connections)
		if !ok || len(errs) > 0 || len(got.Rules) != len(want.Rules) {
			t.Errorf("%q: %v", src, errs)
			continue
		}
		for i, r := range got.Rules {
			if w := want.Rules[i]; r.Key() != w.Key() || r.Pos != w.Pos {
				t.Errorf("%q: %s is now %s", src, w.Key(), r.Key())
			}
		}
		if s, _ := Compile(text, Interception); len(s.Rules) > 0 {
			t.Errorf("%q: %d rules left", src, len(s.Rules))
		}
		n++
	}
	if n < 8 {
		t.Error("only", n, "texts")
	}
}

// Where a mistake hides what is for which place, nothing is told.
func TestOnlyBroken(t *testing.T) {
	for _, src := range []string{
		"a.example\n@place mitm {\n b.example -> append('s3cret')",
		"a.example\n@place mitm {\n 's3cret",
		"@place mitm {\nif \"bad {\na.example\n}\nb.example -> append('s3cret')\n}",
		"@place mitm {\n@place policy\nb.example -> append('s3cret')\n}",
		"@place mitm\n@place policy\nb.example -> append('s3cret')",
		"a.example or\n@place mitm {\nb.example -> append('s3cret')\n}",
		"a.example ->\n@place mitm {\nb.example -> append('s3cret')\n}",
		"a.example, @place mitm {\nb.example -> append('s3cret')\n}",
		"@place \"mitm\" {\nb.example -> append('s3cret')\n}",
		"a.example \xff\n@place mitm {\nb.example -> append('s3cret')\n}",
	} {
		if got, ok := Only("@rules 2.1\n"+src, Connections); ok || got != "@rules 2.1" {
			t.Errorf("%q: %q", src, got)
		}
	}
}

func TestOnlyLong(t *testing.T) {
	var b strings.Builder
	b.WriteString("@rules 2.1\n$c14\n@place mitm {\n")
	for i := 14; i > 0; i-- {
		fmt.Fprintf(&b, "const c%d = $c%d\n", i, i-1)
	}
	b.WriteString("const c0 = a.example\n")
	for i := range 20_000 {
		fmt.Fprintf(&b, "const x%d = b.example\n", i)
	}
	b.WriteString("}")
	start := time.Now()
	got, ok := Only(b.String(), Connections)
	if !ok || strings.Count(got, "const") != 15 {
		t.Error(ok, strings.Count(got, "const"))
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Error("took", d)
	}
}
