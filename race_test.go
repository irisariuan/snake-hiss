package hiss

import (
	"fmt"
	"sync"
	"testing"
)

// Many connections ask the same rules at the same time, and the first ones make
// what is only made once. Run with -race.
func TestDecideSideBySide(t *testing.T) {
	other := must(t, "news.example", Connections)
	s := must(t, `var n = false
fn later(s: site) = $s and port == 443
a.example, ~word -> set($n, true)
if app('Mail') { b.example -> route }
later(c.example) -> drop
x.d.example -> route
* and port == 443 -> drop
!d.example`, Connections)
	s.Also = []*Set{other}
	names := []string{"a.example", "b.example", "c.example", "d.example", "x.d.example", "news.example", "x.example"}
	want := make([]string, len(names))
	ask := func(i int) string {
		c := &Case{Names: []string{names[i]}, Ask: func(name string, _ map[string]*Node) (Value, bool) {
			if name == "port" {
				return Value{Kind: Number, Num: 443}, true
			}
			return Value{}, false
		}}
		d, why := s.Explain(c)
		return fmt.Sprint(s.Steps(&d), d.Sure(), d.Settled(), len(why))
	}
	got := make([]string, 8*len(names))
	var wg sync.WaitGroup
	for i := range got {
		wg.Go(func() { got[i] = ask(i % len(names)) })
	}
	wg.Wait()
	for i := range want {
		want[i] = ask(i)
	}
	for i := range got {
		if got[i] != want[i%len(names)] {
			t.Errorf("%s: %s, alone %s", names[i%len(names)], got[i], want[i%len(names)])
		}
	}
}
