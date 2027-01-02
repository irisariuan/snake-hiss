package hiss

import (
	"strings"
	"testing"
)

func TestIntoText(t *testing.T) {
	slack := Beside{Apps: []string{`app("Slack")`}}
	for _, x := range []struct {
		src  string
		b    Beside
		want string
	}{
		{"", slack, "@place app {\n  app(\"Slack\")\n}\n"},
		{"@rules 2.1\n# mine\na.example # one\n\nb.example -> drop\n", slack, "@place app {\n  if app(\"Slack\") {\n    # mine\n    a.example  # one\n    b.example -> drop\n  }\n}\n"},
		{"@rules 2.2\na.example -> drop", Beside{Apps: []string{`app("Slack")`, `app("Mail", children: true)`, `app("Zed")`}}, "@place app {\n  app(\"Slack\"|\"Zed\") or app(\"Mail\", children: true)\n  if app(\"Slack\"|\"Zed\") or app(\"Mail\", children: true) {\n    a.example -> drop\n  }\n}\n"},
		{"@rules 2.2\na.example", Beside{Left: []string{`app("Safari")`, `device("tv")`}}, "a.example\n@place app {\n  !app(\"Safari\")\n}\n!device(\"tv\")\n"},
		{"@rules 2.2\na.example", Beside{Apps: []string{`app("Slack")`}, Devices: []string{`device("tv")`}}, "if app(\"Slack\") or device(\"tv\") {\n  a.example\n}\n"},
		{"@rules 2.2\na.example", Beside{Apps: []string{`app("Slack")`}, All: true}, "@place app {\n  app(\"Slack\")\n  if app(\"Slack\") {\n    a.example\n  }\n}\n"},
		{"@rules 2.2\nuse list \"B\"", Beside{Apps: []string{`app("Slack")`}, Lists: []string{"A", "B"}, ListsRoute: true}, "if app(\"Slack\") {\n  use list \"B\"\n  use list \"A\"\n}\n"},
		{"@rules 2.2\na.example -> drop, prioritize(3)", Beside{Left: []string{`app("Safari")`}}, "a.example -> drop, prioritize(3)\n@place app {\n  app(\"Safari\") -> exclude, prioritize(3)\n}\n"},
		{"@rules 2.1\na.example", Beside{Lists: []string{"A"}}, "a.example\nuse list \"A\"\n"},
		{"", Beside{Lists: []string{"A", "A"}, All: true}, "use list \"A\"\n"},
		{"@rules 2.2\n@place mitm\na.example -> fake(\"\")", Beside{Lists: []string{"A"}}, "@place mitm {\n  a.example -> fake(\"\")\n}\nuse list \"A\"\n"},
		{"@rules 2.2\na.example", Beside{Left: []string{`app("Safari")`}, Lists: []string{"A"}}, "a.example\n@place app {\n  !app(\"Safari\")\n}\nuse list \"A\"\n"},
		{"@rules 2.2\nvar n = false\nuse x from extension \"e\"\non time(08:00) -> set($n, true)\nif $n { a.example }\n@place mitm {\n  a.example -> fake(\"\")\n}", slack,
			"var n = false\nuse x from extension \"e\"\non time(08:00) -> set($n, true)\n@place app {\n  if app(\"Slack\") {\n    if $n { a.example }\n  }\n}\n@place mitm {\n  a.example -> fake(\"\")\n}\n"},
		{"@rules 2.2\n@place policy {\n  local const s = a.example\n  $s\n  on join(\"h\") -> turn_on(\"x\")\n}\n@place policy {\n  b.example\n}", slack,
			"@place policy {\n  local const s = a.example\n  on join(\"h\") -> turn_on(\"x\")\n  if app(\"Slack\") {\n    $s\n  }\n}\n@place app {\n  if app(\"Slack\") {\n    b.example\n  }\n}\n"},
		{"@rules 2.2\n@place mitm\na.example -> fake(\"\")", slack, "@place mitm {\n  a.example -> fake(\"\")\n}\n@place app {\n  app(\"Slack\")\n}\n"},
		{"@rules 2.2\n@place policy\na.example", slack, "@place app {\n  if app(\"Slack\") {\n    a.example\n  }\n}\n"},
		{"@rules 2.2\na.example", Beside{Named: []NamedApp{{"web", `app("Safari")`}}}, "a.example\nconst web = app(\"Safari\")\n"},
	} {
		got := IntoText(x.src, x.b)
		if got.Text != "@rules 2.2\n"+x.want || got.lost() {
			t.Errorf("%s:\n%s%v\nnot\n%s", x.src, got.Text, got.Notes, x.want)
		}
	}
	for _, src := range []string{"@rules 2\na.example", "@rules 2.2\na.example, on time(08:00) -> turn_on(\"x\")", "@rules 2.2\nif network(\"h\") {\na.example\non time(08:00) -> turn_on(\"x\")\n}"} {
		if got := IntoText(src, slack); !got.lost() {
			t.Errorf("%s: %s", src, got.Text)
		}
	}
	for src, b := range map[string]Beside{
		"@rules 2.2\non lookup(a.example) -> route(for: 10m)":              slack,
		"@rules 2.2\non lookup(b.example) -> set($n, true)\nvar n = false": {Left: slack.Apps},
		"@rules 2.2\na.example":                                      {Apps: slack.Apps, Lists: []string{"A"}, ListsLookup: true},
		"@rules 2.2\na.example -> drop, prioritize(-3)":              slack,
		"@rules 2.2\napp(\"Mail\") and a.example":                    {All: true},
		"@rules 2.2\napp(\"Mail\")":                                  {All: true, Left: slack.Apps},
		"@rules 2.2\n@place policy {\nlocal const s = b.example\n$s": slack,
		"@rules 2.2\n@place app {":                                   slack,
	} {
		if got := IntoText(src, b); !got.lost() || len(got.Notes) != 1 {
			t.Errorf("%s: %v", src, got)
		}
	}
	got := IntoText("@rules 2.2\nconst web = a.example\n# 1\n@place policy { # 2\n$web # 3\n\n# 4\n} # 5\nb.example", Beside{Apps: slack.Apps, Named: []NamedApp{{"web", `app("A")`}, {"web_2", `app("B")`}}})
	if !strings.Contains(got.Text, "# 1\n    # 2\n    $web  # 3\n    # 4\n    # 5\n    b.example") || !strings.Contains(got.Text, `const web_2_2 = app("B")`) || got.lost() {
		t.Error(got)
	}
	if got := IntoText("@rules 2.1\na.example", Beside{}); got.Text != "@rules 2.2\na.example\n" || !strings.Contains(got.Text, "2.2") {
		t.Error(got)
	}
}
