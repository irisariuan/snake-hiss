package convert

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/rulefile"
)

// Rules of version 1 count in this order: drop, redirect, route, and of two redirects the
// first. Lines in version 2.1 have none, but prioritize and the smaller site. So what a
// drop with a lower number would take from a route with a higher one is left out of it, and
// redirects are sorted:
//
//	~ads -> drop                            ==>  drop:and:(~ads, not:ads.shop.example)
//	ads.shop.example -> route, prioritize(1)     ads.shop.example

const (
	// maxOrdered is how many pairs of lines are looked at for that.
	maxOrdered = 1 << 21
	// maxLeftOut is how many lines are left out of others, and maxOfOne of a single one.
	maxLeftOut, maxOfOne = 1 << 13, 1 << 9
)

var errLift = struct{ many, address, lasts, over, redirect, name, left string }{
	many:     "on a router too many lines have a prioritize that lifts them above others: write fewer of them, or for larger sites",
	address:  "on a router an address is taken or blocked whatever name leads to it: so prioritize only decides between lines for names, and these two can meet",
	lasts:    "on a router prioritize does not decide about a line with for:, reverse_dns:, connected(...), extension(...) or a variable, and these two can meet",
	over:     "on a router a drop comes before a redirect, whatever prioritize says: leave the site out of this drop, as in ~ads and not ads.example -> drop",
	redirect: "on a router a redirect comes before all that takes a site, whatever prioritize says, and these two can meet",
	name:     "on a router a redirect of a name comes before one of an address, whatever prioritize says, and these two can meet",
	left:     "on a router what is left out comes before all else, whatever prioritize says, and a line with a higher number can meet this one",
}

// class is the place in version 1 of an action, or of what is left out. 0: it has none.
func class(r *hiss.Rule) int {
	switch {
	case r.Out:
		return 4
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
// left is how many pairs of lines may be looked at.
func inOrder(s *hiss.Set, errs []RouterError, left *int) (*hiss.Set, []RouterError) {
	out := &hiss.Set{}
	fail := func(r *hiss.Rule, text string) { errs = append(errs, RouterError{r.Pos, r.End, r.Part, text}) }
	var of [5][]*hiss.Rule
	for _, r := range s.Rules {
		of[class(r)] = append(of[class(r)], r)
	}
	over, much := lifted(s, of, left)
	if much != nil {
		fail(much, errLift.many)
		return &hiss.Set{}, errs
	}
	lift := func(r *hiss.Rule) *hiss.Rule {
		if over[r] == nil {
			return r
		}
		not := []*hiss.Node{r.Target}
		for _, o := range over[r] {
			why := ""
			switch {
			case r.Out:
				why = errLift.left
			case class(r) == 2:
				why = errLift.redirect
			case class(o) == 2:
				why = errLift.over
			case lasting(r) || lasting(o):
				why = errLift.lasts
			case has(r.Target, hiss.OpAddr, hiss.OpNet) || has(o.Target, hiss.OpAddr, hiss.OpNet):
				why = errLift.address
			}
			if why != "" {
				fail(r, why)
				return r
			}
			not = append(not, &hiss.Node{Op: hiss.OpNot, Kids: []*hiss.Node{o.Target}})
		}
		x := *r
		x.Target = &hiss.Node{Op: hiss.OpAnd, Kids: not}
		return &x
	}
	var leads []*hiss.Rule
	for _, r := range of[2] {
		if r.Part > 0 { // no router takes it, and its number would count in its own text only
			fail(r, rulefile.ErrRedirect)
			continue
		}
		r = lift(r)
		for _, n := range split(r.Target, hiss.OpOr) { // each by itself, as one can be smaller than another
			x := *r
			x.Target = n
			leads = append(leads, &x)
		}
	}
	if !s.InOrder(0) {
		slices.SortStableFunc(leads, func(a, b *hiss.Rule) int {
			return cmp.Or(kind(a.Target)-kind(b.Target), b.Priority()-a.Priority(), smallerFirst(a.Target, b.Target))
		})
		at := slices.IndexFunc(leads, func(r *hiss.Rule) bool { return kind(r.Target) > 0 })
		if at > 0 { // names are sorted by their number, so the last one has the lowest
			for _, r := range leads[at:] {
				if r.Priority() > leads[at-1].Priority() {
					fail(r, errLift.name)
				}
			}
		}
	}
	for _, r := range s.Rules {
		if k := class(r); k == 0 || k == 4 {
			out.Rules = append(out.Rules, lift(r))
		}
	}
	out.Rules = append(out.Rules, leads...)
	for _, r := range s.Rules {
		switch class(r) {
		case 3:
			out.Rules = append(out.Rules, lift(r))
		case 1:
			out.Rules = append(out.Rules, r)
		}
	}
	return out, errs
}

// lifted are for each rule those that come before it, other than in version 1, and can fit
// at the same time. much: there are too many, as of this one.
func lifted(s *hiss.Set, of [5][]*hiss.Rule, left *int) (out map[*hiss.Rule][]*hiss.Rule, much *hiss.Rule) {
	out = map[*hiss.Rule][]*hiss.Rule{}
	all := 0
	for _, low := range []int{4, 3, 2} { // what version 1 puts first
		// Most lines have no number of their own, and then there is nothing to do.
		both := func(r *hiss.Rule) (int, int) {
			p, q := r.Priority(), 0
			q, _ = s.Weight(r)
			return min(p, q), max(p, q)
		}
		least, most := hiss.MaxPriority, -hiss.MaxPriority
		var above, below []*hiss.Rule
		for _, r := range of[low] {
			p, _ := both(r)
			least = min(least, p)
		}
		for _, o := range slices.Concat(of[1:low]...) {
			if _, p := both(o); p > least {
				above, most = append(above, o), max(most, p)
			}
		}
		for _, r := range of[low] {
			if p, _ := both(r); p < most && len(above) > 0 {
				below = append(below, r)
			}
		}
		if len(below) == 0 {
			continue
		}
		at := newNearby(below)
		for _, o := range above {
			for _, i := range at.near(o) {
				r := below[i]
				if *left--; *left < 0 {
					return nil, o
				}
				if s.Over(o, r) <= 0 || hiss.Apart(r, o) || !hiss.Meet(r, o) {
					continue
				}
				if all++; all > maxLeftOut || len(out[r]) == maxOfOne {
					return nil, o
				}
				cost := weigh(o.Target) // it is written out, which takes longer
				if len(out[r]) == 0 {
					cost += weigh(r.Target)
				}
				*left -= max(32, 4*cost)
				out[r] = append(out[r], o)
			}
		}
	}
	return out, nil
}

// nearby finds rules by what they name.
type nearby struct {
	all  []int
	wide []int            // those that can be for any name, as ~word or an address
	at   map[string][]int // by under
	in   map[string][]int // by each name that they are at or below
}

// placed are the names below which all lies that a condition names. nil: that is not known.
func placed(n *hiss.Node) (out []string) {
	switch n.Op {
	case hiss.OpSite:
		if p, err := match.Parse(n.Text); err == nil && under(p) != "" {
			return []string{under(p)}
		}
	case hiss.OpOr:
		for _, k := range n.Kids {
			x := placed(k)
			if x == nil {
				return nil
			}
			out = append(out, x...)
		}
	case hiss.OpAnd: // one of them is enough
		for _, k := range n.Kids {
			if x := placed(k); x != nil {
				return x
			}
		}
	}
	return out
}

func newNearby(list []*hiss.Rule) *nearby {
	p := &nearby{at: map[string][]int{}, in: map[string][]int{}}
	for i, r := range list {
		p.all = append(p.all, i)
		names := placed(r.Target)
		if names == nil {
			p.wide = append(p.wide, i)
		}
		for _, u := range names {
			p.at[u] = append(p.at[u], i)
			for ok := true; ok; _, u, ok = strings.Cut(u, ".") {
				p.in[u] = append(p.in[u], i)
			}
		}
	}
	return p
}

// near are those that can have a name in common with r, each once.
func (p *nearby) near(r *hiss.Rule) []int {
	names := placed(r.Target)
	if names == nil {
		return p.all
	}
	out := slices.Clone(p.wide)
	for _, u := range names {
		out = append(out, p.in[u]...)
		for _, up, ok := strings.Cut(u, "."); ok; _, up, ok = strings.Cut(up, ".") {
			out = append(out, p.at[up]...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// lasting: what it does can count longer than it fits, or for other names.
func lasting(r *hiss.Rule) bool {
	for _, d := range r.Do {
		if d.Arg("for") != nil || d.Arg("reverse_dns") != nil {
			return true
		}
	}
	return has(r.Target, hiss.OpFact, hiss.OpCompare, hiss.OpCall, hiss.OpRef)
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
