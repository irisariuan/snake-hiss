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
	if got := IntoText("@rules 2.1\na.example", Beside{}); got.Text != "@rules 2.2\na.example\n" || !strings.Contains(got.Text, "2.2") {
		t.Error(got)
	}
}
