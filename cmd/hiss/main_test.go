package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	notes = io.Discard
	f := filepath.Join(t.TempDir(), "a.hiss")
	src := "a.example and port==443->drop\n"
	if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		args, in, want string
		wrong          bool
	}{
		{"check -", "a.example -> dorp", "-:1:14: \"dorp\"", true},
		{"check " + f, "", "", false},
		{"check -", "a.example\nads.a.example -> drop", "-:1:1: note: line 2 can block a part of this: ads.a.example\n", false},
		{"format -", "a.example->drop", "a.example -> drop\n", false},
		{"format -mitm -", "a.example->record", "a.example -> record\n", false},
		{"try " + f + " a.example port=443", "", "line 1: drop\n", false},
		{"try " + f + " a.example port=80", "", "no rule fits", false},
		{"try " + f + " a.example", "", "not decided yet", false},
		{"try " + f + " a.example port=x", "", "", true},
		{"format -w " + f, "", "", false},
		{"convert -", "drop:a.example", "@rules 2\na.example -> drop\n", false},
		{"convert -session 5m -", "route:a.example", "a.example -> route(for: 5m)\n", false},
		{"convert -mitm -", "drop:a.example/x\nnonsense:x", "a.example/x -> drop\n# not converted: nonsense:x\n", true},
		{"upgrade -", "@rules 2\na.example", "@rules 2.1\na.example\n", false},
		{"upgrade -mitm -", "@rules 2\na.example", "@place mitm {\n  a.example\n}\n", false},
		{"upgrade -", "a.example", "", true},
		{"nonsense", "", "", true},
	} {
		var out strings.Builder
		err := run(strings.Fields(x.args), strings.NewReader(x.in), &out)
		if (err != nil) != x.wrong || !strings.Contains(out.String(), x.want) {
			t.Errorf("%s: %v\n%s", x.args, err, out.String())
		}
	}
	if b, _ := os.ReadFile(f); string(b) != "a.example and port == 443 -> drop\n" {
		t.Errorf("written: %q", b)
	}
}
