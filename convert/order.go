package convert

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
)

// Rules of version 1 count in this order: drop, redirect, route, and of two redirects the
// first. Lines in version 2.1 have none, but prioritize and the smaller site. So what a line
// with a lower number would take from one with a higher one is left out of it, and redirects
// are sorted:
//
//	~ads -> drop                            ==>  drop:and:(~ads, not:ads.shop.example)
//	ads.shop.example -> route, prioritize(1)     ads.shop.example

// maxOrdered is how many pairs of lines are compared for that.
const maxOrdered = 1 << 26

var errLift = struct{ many, address, lasts, redirect, name string }{
	many:     "on a router these are too many lines to compare with one that has prioritize",
	address:  "on a router an address is taken or blocked whatever name leads to it: so prioritize only decides between lines for names, and these two can meet",
	lasts:    "on a router prioritize does not decide about a line with for:, reverse_dns:, connected(...) or extension(...), and these two can meet",
	redirect: "on a router a redirect comes before all that takes a site: leave the site out of it instead of writing prioritize",
	name:     "on a router a redirect of a name comes before one of an address, whatever prioritize says, and these two can meet",
}

// class is the place of an action in version 1. 0: it has none.
func class(r *hiss.Rule) int {
	switch {
	case r.Out:
	case r.Does("drop") != nil:
		return 3
	case r.Does("redirect") != nil:
		return 2
	case r.Does("route") != nil:
		return 1
	}
	return 0
}

// inOrder gives the rules as they count in the order of version 1.
func inOrder(s *hiss.Set, errs []RouterError) (*hiss.Set, []RouterError) {
	out := &hiss.Set{}
	fail := func(r *hiss.Rule, text string) { errs = append(errs, RouterError{r.Pos, r.End, r.Part, text}) }
	var of [4][]*hiss.Rule
	numbers := false
	for _, r := range s.Rules {
		of[class(r)] = append(of[class(r)], r)
		numbers = numbers || r.Priority() != 0
	}
	left := maxOrdered
	lift := func(r *hiss.Rule, over []*hiss.Rule) *hiss.Rule {
		if !numbers {
			return r
		}
		var not []*hiss.Node
		for _, o := range over {
			if left--; s.Over(o, r) <= 0 {
				continue
			}
			if left -= 16; left < 0 {
				fail(r, errLift.many)
				return r
			}
			why := ""
			switch {
			case hiss.Apart(r, o):
				continue
			case lasting(r) || lasting(o):
				why = errLift.lasts
			case class(r) == 2:
				why = errLift.redirect
			case has(r.Target, hiss.OpAddr, hiss.OpNet) || has(o.Target, hiss.OpAddr, hiss.OpNet):
				why = errLift.address
			}
			if why != "" {
				fail(r, why)
				return r
			}
			not = append(not, &hiss.Node{Op: hiss.OpNot, Kids: []*hiss.Node{o.Target}})
		}
		if not == nil {
			return r
		}
		x := *r
		x.Target = &hiss.Node{Op: hiss.OpAnd, Kids: append([]*hiss.Node{r.Target}, not...)}
		return &x
	}
	others := slices.Concat(of[1], of[2])
	var leads []*hiss.Rule
	for _, r := range of[2] {
		r = lift(r, of[1])
		for _, n := range split(r.Target, hiss.OpOr) { // each by itself, as one can be smaller than another
			x := *r
			x.Target = n
			leads = append(leads, &x)
		}
	}
	if !s.InOrder(0) {
		slices.SortStableFunc(leads, func(a, b *hiss.Rule) int {
			p, _ := s.Weight(a)
			q, _ := s.Weight(b)
			return cmp.Or(cmp.Compare(kind(a.Target), kind(b.Target)), q-p, b.Priority()-a.Priority(), smallerFirst(a.Target, b.Target))
		})
		low := 0 // the lowest number of a name
		for i, r := range leads {
			if p, _ := s.Weight(r); kind(r.Target) == 0 {
				low = min(p, low)
				if i == 0 {
					low = p
				}
			} else if i > 0 && kind(leads[0].Target) == 0 && p > low {
				fail(r, errLift.name)
			}
		}
	}
	out.Rules = append(out.Rules, of[0]...)
	out.Rules = append(out.Rules, leads...)
	for _, r := range s.Rules {
		switch class(r) {
		case 3:
			out.Rules = append(out.Rules, lift(r, others))
		case 1:
			out.Rules = append(out.Rules, r)
		}
	}
	return out, errs
}

// lasting: what it does can count longer than it fits, or for other names.
func lasting(r *hiss.Rule) bool {
	for _, d := range r.Do {
		if d.Arg("for") != nil || d.Arg("reverse_dns") != nil {
			return true
		}
	}
	return has(r.Target, hiss.OpFact, hiss.OpCompare, hiss.OpCall)
}

// kind: version 1 looks at names first, and then at addresses.
func kind(n *hiss.Node) int {
	if n.Op == hiss.OpSite {
		return 0
	}
	return 1
}

// smallerFirst sorts two sites so that one that lies in the other stands before it: then
// it has more letters that are certain, or as many and is the more exact kind.
func smallerFirst(a, b *hiss.Node) int {
	x, y := exactness(a), exactness(b)
	return cmp.Or(y[0]-x[0], y[1]-x[1], x[2]-y[2])
}

func exactness(n *hiss.Node) [3]int {
	if n.Op != hiss.OpSite {
		if _, bits, ok := strings.Cut(n.Text, "/"); ok {
			k := 0
			for _, c := range bits {
				k = k*10 + int(c-'0')
			}
			return [3]int{k}
		}
		return [3]int{128} // IPv4 and IPv6 never meet
	}
	p, err := match.Parse(n.Text)
	if err != nil {
		return [3]int{}
	}
	v := p.Value
	switch p.Kind {
	case match.Exact:
		return [3]int{len(v), 5}
	case match.Suffix:
		return [3]int{len(v), 4}
	case match.Subdomains:
		return [3]int{len(v) + 1, 2}
	case match.Keyword:
		return [3]int{len(v), 1}
	case match.Glob:
		// ? is a letter too, and * less than ** .
		return [3]int{len(strings.ReplaceAll(v, "*", "")), 3, strings.Count(v, "**")}
	}
	return [3]int{}
}

var ttlOf = regexp.MustCompile(`\bttl=([0-9a-zµ.]+)`)

// ttl is for how long a rule of version 1 says that it holds.
func ttl(line string) time.Duration {
	if m := ttlOf.FindStringSubmatch(line); m != nil {
		d, _ := time.ParseDuration(m[1])
		return d
	}
	return 0
}
