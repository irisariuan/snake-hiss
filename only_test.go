package hiss

import (
	"strings"
	"testing"
)

func TestOnly(t *testing.T) {
	for _, x := range []struct{ name, src, want string }{
		{"version 2", "@rules 2\na.example -> set(header:\"X\", \"s3cret\")", "@rules 2\na.example -> set(header:\"X\", \"s3cret\")"},
		{"nothing for it", "@rules 2.1\n# mine\na.example # why\n", "@rules 2.1\n# mine\na.example # why\n"},
		{"a block", "@rules 2.1\na.example # why\n@place mitm { # s3cret\n  # s3cret\n  a.example -> drop # s3cret\n} # after\nb.example", "@rules 2.1\na.example # why\n@place mitm {\n\n\n} # after\nb.example"},
		{"braces inside", "@rules 2.1\n@place mitm {\n  sequence {\n    a.example -> drop\n  }\n}\nsequence {\n  b.example\n}", "@rules 2.1\n@place mitm {\n\n\n\n}\nsequence {\n  b.example\n}"},
		{"the whole text", "@rules 2.1\n@place mitm\na.example -> drop\n", "@rules 2.1\n@place mitm\n\n"},
		{"policy blocks", "@rules 2.1\n@place policy {\n  a.example\n}\n@place mitm {\n  b.example\n}", "@rules 2.1\n@place policy {\n  a.example\n}\n@place mitm {\n\n}"},
		{"names", "@rules 2.1\nmine\n@place mitm {\n  const host = \"a\"\n  const mine = ($host.example|b.example)\n  const key = \"s3cret\"\n  local const more = \"s3cret\"\n}", "@rules 2.1\nmine\n@place mitm {\n  const host = \"a\"\n  const mine = ($host.example|b.example)\n\n\n}"},
		{"never closed", "@rules 2.1\na.example\n@place mitm {\n b.example -> drop", "@rules 2.1\na.example\n@place mitm {\n"},
		{"quotes never closed", "@rules 2.1\na.example\n@place mitm {\n \"s3cret", "@rules 2.1\na.example\n@place mitm {\n"},
	} {
		got := Only(x.src, Connections)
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
	} {
		want, errs := Compile(src, Connections)
		if len(errs) > 0 {
			continue
		}
		if _, errs := Compile(src, Interception); len(errs) > 0 {
			continue
		}
		got, errs := Compile(Only(src, Connections), Connections)
		if len(errs) > 0 || len(got.Rules) != len(want.Rules) {
			t.Errorf("%q: %v", src, errs)
			continue
		}
		for i, r := range got.Rules {
			if w := want.Rules[i]; r.Key() != w.Key() || r.Pos != w.Pos {
				t.Errorf("%q: %s is now %s", src, w.Key(), r.Key())
			}
		}
		if s, _ := Compile(Only(src, Connections), Interception); len(s.Rules) > 0 {
			t.Errorf("%q: %d rules left", src, len(s.Rules))
		}
		n++
	}
	if n < 7 {
		t.Error("only", n, "texts")
	}
}
