package hiss

import (
	"slices"
	"strings"
)

// What is left out. !SITE and SITE -> exclude are the same: a rule that is compared with
// those that take or block the connection, and comes before them unless one of them has a
// higher prioritize(N).
//
//	exclude 40 ─▶ drop 30 ─▶ redirect 20 ─▶ route 10
//
// exclude(route) is no rival of the others: it takes away each route that it comes before,
// and the rest is decided without it.
//
// Before version 2.2, and in every version for what is inside of a site's traffic, such a
// line stands above all others: no prioritize comes before it.

const (
	aboveAll  = MaxPriority + 1
	exclusion = 1000 // above the number of every action, for a text in which lines have an order
)

// leaving are the numbers of a line with !.
func (c *checker) leaving() (priority, number int) {
	if a := c.action(exclude); a != nil && !c.place.Paths {
		return 0, a.Number
	}
	return aboveAll, exclusion
}

// exclusion makes a line with exclude one that leaves out.
func (c *checker) exclusion(r *Rule, d *Do, all []*Do) error {
	if d.then || d.After != nil || slices.ContainsFunc(all, func(o *Do) bool { return o.After == d }) {
		return errAt(d.tok, "exclude waits for nothing, and nothing waits for it: write a line for it alone")
	}
	for _, o := range all {
		switch {
		case o == d:
		case o.Name == exclude:
			return errAt(o.tok, "exclude stands once in a line")
		case o.Name != prioritize:
			return errAt(d.tok, "exclude leaves this to others, so nothing else is done in its line: only prioritize goes with it")
		case c.place.Paths:
			return errAt(o.tok, "what is left out here stays closed, whatever the other lines say: take prioritize out")
		}
	}
	if r.Trigger != "" && r.Trigger != c.place.Triggers[0].Name { // "": a fn by itself
		return errAt(d.tok, "exclude counts for everything that starts a rule: write the site alone in front, as in a.example -> exclude")
	}
	args, err := c.args(d.Name, c.params(c.action(exclude)), d.Args, d.tok, false)
	if err != nil {
		return err
	}
	at, number := c.leaving()
	if r.Out, r.number = true, number; at != 0 {
		r.priority = at
	}
	if len(args) > 0 {
		r.only = args[0].Value.Value().Text
		r.number = find(c.place.Actions, r.only, func(a Action) string { return a.Name }).Number + 1
	}
	return nil
}

// Stops: the exclusion o comes before r, where both fit.
func (s *Set) Stops(o, r *Rule) bool {
	return (o.only == "" || r.does == o.only) && s.over(o, r) > 0
}

// withoutStopped takes out what an exclusion of one action stops, and these exclusions. by
// is one of them; nil: there is none.
func (s *Set) withoutStopped(list []*Rule) (rest []*Rule, by *Rule) {
	for _, o := range list {
		if o.only != "" {
			by = o
			break
		}
	}
	if by == nil {
		return list, nil
	}
	for _, r := range list {
		if r.only == "" && !slices.ContainsFunc(list, func(o *Rule) bool { return o.only != "" && !r.Out && s.Stops(o, r) }) {
			rest = append(rest, r)
		}
	}
	return rest, by
}

// Past is what is done for a connection that is left out: an exclusion stops all but what
// other exclusions are for, as in a.example -> exclude(sites: ^|b.example, for: fixed 1h).
func (s *Set) Past(c *Case) (out []Step) {
	if !s.past {
		return nil
	}
	ask := &asking{Case: c}
	for _, i := range s.index.near(c.Names) {
		if r := s.Rules[i]; r.past && s.starts(r, c) && s.fits(r, ask) == YesSure {
			for _, d := range r.Do {
				out = append(out, Step{r, d})
			}
		}
	}
	return out
}

// Stops is the one action that an exclusion stops; "": all of them.
func (r *Rule) Stops() string { return r.only }

// Contested: a rule can come before one that leaves something out.
func (s *Set) Contested() bool { return s.contest }

// contested: a rule could come before one that leaves something out, so they are to be
// compared.
func (s *Set) contested() bool {
	if len(s.leaving) == 0 {
		return false
	}
	least := aboveAll
	for _, r := range s.leaving {
		if r.only != "" {
			return true
		}
		n, _ := s.Weight(r)
		least = min(least, n, r.priority)
	}
	return least < aboveAll && slices.ContainsFunc(s.Rules, func(r *Rule) bool {
		n, _ := s.Weight(r)
		return !r.Out && r.number > 0 && max(n, r.priority) > least
	})
}

// excludesIn: the text has the word exclude.
func excludesIn(src string) bool {
	if !strings.Contains(src, exclude) {
		return false
	}
	toks, _ := lex(src)
	return slices.ContainsFunc(toks, func(t token) bool { return t.kind == tWord && t.text == exclude })
}
