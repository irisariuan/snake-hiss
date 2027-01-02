package hiss

import (
	"strings"
	"testing"
)

func TestAppBlock(t *testing.T) {
	const head = "@rules 2.2\n@place app {\n"
	for _, in := range []string{
		`app("Slack")`, `!app("Safari")`, `app("Steam") and games.example -> drop`, `app("A") or (app("B") and a.example)`,
		"if app(\"A\") {\na.example\n!b.example\n}", "if app(\"A\") {\na.example\n} else if app(\"B\") {\nb.example\n}",
		"const a = app(\"A\")\n$a and x.example", "fn of(s: site) = app(\"A\") and $s\nof(x.example)", "not (not app(\"A\") or port == 1) -> drop",
		"on connect(a.example) and app(\"A\") -> drop", "var n = 0\napp(\"A\") and a.example -> set($n, 1)", "sequence {\napp(\"A\") and a.example -> drop\n}",
	} {
		s := must(t, head+in+"\n}", Connections)
		for _, r := range s.Rules {
			if !r.Apps {
				t.Errorf("%s: not marked", in)
			}
			for _, a := range []string{"a.example", "x.example", "games.example"} { // where no app is known
				if s.CouldFit(r, &Case{Names: []string{a}, Ask: func(f string, _ map[string]*Node) (Value, bool) { return Value{Kind: Bool}, f == "app" }}) {
					t.Errorf("%s fits without an app", in)
				}
			}
		}
		if s, errs := Compile("@rules 2.2\n@place app\n"+in, Connections); len(errs) > 0 || !s.Rules[0].Apps {
			t.Errorf("%s: %v", in, errs)
		}
		if _, errs := Compile("@rules 2.1\n@place app {\n"+in+"\n}", Connections); len(errs) == 0 || !strings.Contains(errs[0].Error(), "came with version 2.2") {
			t.Errorf("%s in 2.1: %v", in, errs)
		}
	}
	for in, want := range map[string]string{
		"work.example": "not only for an app", "not app(\"curl\") and a.example": "not only for an app", "app(\"A\") or a.example": "not only for an app",
		"if app(\"A\") {\na.example\n} else {\nb.example\n}": "not only for an app", "!a.example": "not only for an app", "device(\"tv\")": "not only for an app",
		"var n = 0\non join(\"Home\") -> set($n, 1)": "not only for an app", "Slack": `as in app("Slack")`, "slack": `as in app("slack")`,
	} {
		_, errs := Compile(head+in+"\n}", Connections)
		if len(errs) != 1 || !strings.Contains(errs[0].Error(), want) {
			t.Errorf("%s: %v", in, errs)
		}
	}
	s := must(t, "@rules 2.2\na.example\n@place app {\napp(\"A\")\n}\n@place mitm {\na.example/x -> drop\n}", Connections)
	if len(s.Rules) != 2 || s.Rules[0].Apps || !s.Rules[1].Apps {
		t.Error("only the rules of the block are for apps")
	}
	b := Blocks("@rules 2.2\n@place app {\napp(\"A\")\n}\n@place mitm {\na.example/x -> drop\n}")
	if len(b) != 2 || b[0].Word != "app" || b[1].Word != "mitm" {
		t.Error(b)
	}
}
