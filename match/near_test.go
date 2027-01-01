package match

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// What is found by name is what a look at each rule finds.
func TestNearby(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	pick := func(list ...string) string { return list[r.IntN(len(list))] }
	name := func() string {
		return pick("", "", "www.", "x.y.", "ads-") + pick("a", "b", "shop") + pick(".example", ".test", ".co.example", "")
	}
	var expr func(deep int) string
	expr = func(deep int) string {
		switch k := r.IntN(8); {
		case deep > 0 && k == 0:
			return "and:(" + expr(deep-1) + ", not:" + expr(deep-1) + ")"
		case deep > 0 && k == 1:
			return "and:(" + expr(deep-1) + ", " + expr(deep-1) + ")"
		case deep > 0 && k == 2:
			return "or:(" + expr(deep-1) + ", " + expr(deep-1) + ")"
		}
		return pick("", "", "=", ".", "~", "*.", "**.", "a*.", "s?op.") + name()
	}
	found, tried := 0, 0
	for range 4000 {
		var rules []string
		for range 1 + r.IntN(6) {
			var l string
			switch r.IntN(6) {
			case 0:
				l = expr(2)
			case 1:
				l = pick("drop:", "drop[ttl=1h]:", "drop[blockdns=1;ttl=1h]:") + expr(2)
			case 2:
				l = "route:" + expr(2)
			case 3:
				l = "if:" + expr(1) + ";then:" + pick("route:", "drop[blockdns=1]:") + expr(2) + ";else:" + pick("route:", "drop:") + expr(1)
			default:
				l = "if:" + expr(1) + ";then:" + pick("route:", "drop:") + expr(1)
			}
			if _, errs := Compile([]string{l}); len(errs) == 0 {
				rules = append(rules, l)
			}
		}
		fast, slow := MustCompile(rules), MustCompile(rules)
		slow.once.Do(slow.build)
		all := func(n int) (x nearby) {
			for i := range n {
				x.wide = append(x.wide, i)
			}
			return x
		}
		slow.steps, slow.routes, slow.conds = all(len(slow.Steps)), all(len(slow.Routes)), nearby{}
		for i, r := range slow.Routes {
			if r.If != nil {
				slow.conds.wide = append(slow.conds.wide, i)
			}
		}
		for range 6 {
			names := []string{name()}
			if r.IntN(3) == 0 {
				names = append(names, name())
			}
			holds := func(r *Route) bool { return len(r.Raw)%2 == 0 }
			what := func(s *Set) string {
				var steps []string
				for _, st := range s.StepsFor(names...) {
					steps = append(steps, st.Raw())
				}
				b, ok := s.BlocksLookup(names[0], holds)
				return fmt.Sprintf("%+v %q %v %s %v", s.MatchAny(names...), steps, s.CondHits(names...), b, ok)
			}
			a, b := what(fast), what(slow)
			if a != b {
				t.Fatalf("%q %q:\n%s\nwant\n%s", rules, names, a, b)
			}
			tried++
			if strings.Contains(a, "Matched:true") {
				found++
			}
		}
	}
	if found < tried/10 {
		t.Errorf("only %d of %d matched", found, tried)
	}
}

func TestNearbyFinds(t *testing.T) {
	var x nearby
	x.add(0, []string{"a.example"}, true)
	x.add(1, nil, false)
	x.add(2, []string{"example", "a.example"}, true)
	if got := x.near([]string{"www.a.example", "b.example"}); !reflect.DeepEqual(got, []int{0, 1, 2}) {
		t.Error(got)
	}
	if got := x.near([]string{"b.test"}); !slices.Equal(got, []int{1}) {
		t.Error(got)
	}
}

func BenchmarkManySteps(b *testing.B) {
	var rules []string
	for i := range 50000 {
		rules = append(rules, fmt.Sprintf("if:=c.var.invalid;then:drop:s%d.example", i), fmt.Sprintf("if:=d.var.invalid;then:route:r%d.example", i))
	}
	s := MustCompile(rules)
	s.MatchAny("x")
	for b.Loop() {
		s.MatchAny("www.s7.example")
		s.StepsFor("www.s7.example")
	}
}
