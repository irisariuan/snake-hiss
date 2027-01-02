package convert

import (
	"slices"
	"strings"

	hiss "github.com/irisariuan/snake-hiss"
)

// Box is what a policy in Hiss had beside its text up to version 2.1.
type Box struct {
	// Apps are those that it is for and ExcludeApps those that it leaves out, as the settings
	// have them: Slack.exe, folder:/opt/tools, [tag=web]:/Applications/Safari.app,
	// device:tv, each with the word of its kind in front where the settings leave it out
	// (name:, path:).
	Apps, ExcludeApps []string
	Lists             []string // its rule lists
	ListsRoute        bool     // one of them has a rule that takes a site
	ListsLookup       bool     // one of them has a rule on lookup(...)
	All               bool     // it takes all traffic
}

// Apps writes the apps of a policy into its text, which is in version 2.1 or 2.2, so that
// it takes the same (hiss.IntoText). With a note that is Lost the policy is to stay as it
// is.
func Apps(text string, b Box) Result {
	var out Result
	lose := func(rule, why string) {
		out.Notes = append(out.Notes, Note{Text: rule + ": " + why, Lost: true})
	}
	to := hiss.Beside{Lists: b.Lists, ListsRoute: b.ListsRoute, ListsLookup: b.ListsLookup, All: b.All}
	tags := map[string][]string{}
	var order []string
	limited := false
	for _, a := range b.Apps {
		o, cond, err := boxed(a)
		if err != nil {
			lose(a, err.Error())
			continue
		}
		if o.tag != "" {
			if tags[o.tag] == nil {
				order = append(order, o.tag)
			}
			tags[o.tag] = append(tags[o.tag], cond)
		}
		switch {
		case o.limited:
			limited = true
		case strings.HasPrefix(cond, "app("):
			to.Apps = append(to.Apps, cond)
		default:
			to.Devices = append(to.Devices, cond)
		}
	}
	for _, a := range b.ExcludeApps {
		if _, cond, err := boxed(a); err != nil {
			lose(a, err.Error())
		} else {
			to.Left = append(to.Left, cond)
		}
	}
	if limited && len(to.Apps)+len(to.Devices) == 0 {
		lose("route=false", "all apps of this policy only have a name, so its rules are for none of them")
	}
	c := &converter{}
	for _, t := range order {
		to.Named = append(to.Named, hiss.NamedApp{Name: c.nameOf(t), Cond: strings.Join(tags[t], " or ")})
	}
	if len(out.Notes) > 0 {
		out.Text = text
		return out
	}
	up := hiss.IntoText(text, to)
	out.Text = up.Text
	for _, n := range up.Notes {
		say := n.Text
		if n.Rule != "" {
			say = n.Rule + ": " + say
		}
		out.Notes = append(out.Notes, Note{Text: say, Lost: n.Lost})
	}
	if len(b.Apps)+len(b.ExcludeApps) > 0 && !slices.ContainsFunc(out.Notes, func(n Note) bool { return n.Lost }) {
		out.Notes = append(out.Notes, Note{Text: "while it is not known which app connects, a rule that blocks for an app and leak protection hold too"})
	}
	return out
}

// boxed reads an entry of the box.
func boxed(a string) (o appOpts, cond string, err error) {
	if a = strings.TrimSpace(a); !strings.HasPrefix(a, "[") {
		cond, err = app(a)
		return o, cond, err
	}
	o, rest, err := appOptions("app" + a)
	if err == nil {
		cond, err = app(rest)
	}
	return o, cond, err
}
