package convert

import (
	"math/rand/v2"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-hiss/ruleset"
)

// What rules remember for a time is the same after the conversion: both
// versions see the same connections begin and end.
func TestRemembersTheSame(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	// The last one has no rule of its own: in version 1 a site that an if: asks
	// about is only routed, whatever its other rules say.
	sites := []string{"a.example", "b.example", "c.example", "video.example"}
	addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}) }
	kept := 0
	for range 3000 {
		// One rule for each site: of several, version 1 takes the latest.
		var lines []string
		for _, s := range sites[:3] {
			other := sites[3]
			lines = append(lines, pick(r,
				"if:"+pick(r, "", "not:")+other+";then:"+pick(r, "route", "drop")+"[ttl=5m]:"+s,
				"if:"+other+";then:route[ttl=5m]:"+s+";else:route[ttl=10m]:=x."+s,
				"route[ttl=5m]:"+s,
				"drop[ttl=5m]:"+s,
				s))
		}
		got := Policy(lines, Options{})
		hiss, errs := ruleset.CompileHiss(got.Text, nil)
		if len(errs) > 0 {
			t.Fatal(errs)
		}
		both := [2]*ruleset.Rules{ruleset.Compile("", lines, nil, nil, nil), hiss}
		now := time.Unix(1e9, 0)
		var s [2]*ruleset.Sessions
		for i := range s {
			s[i] = ruleset.NewSessions()
			s[i].Now = func() time.Time { return now }
		}
		var open [][2]*ruleset.Conn
		var log []string
		for range 15 {
			switch r.IntN(4) {
			case 0:
				d := time.Duration(1+r.IntN(4)) * time.Minute
				now = now.Add(d)
				log = append(log, "wait "+d.String())
			case 1:
				if len(open) > 0 {
					i := r.IntN(len(open))
					open[i][0].Close()
					open[i][1].Close()
					open = append(open[:i], open[i+1:]...)
					log = append(log, "close "+strconv.Itoa(i))
				}
			default:
				i := r.IntN(len(sites))
				f := ruleset.Flow{Names: []string{sites[i]}, Dst: addr(i), Opening: true}
				if r.IntN(4) == 0 {
					f.Names = nil
				}
				var says [2]ruleset.Answer
				for k := range both {
					f.Sessions = s[k]
					says[k] = ruleset.Match(1, both[k:k+1], f)
				}
				log = append(log, strings.Join(f.Names, "")+" "+f.Dst.String())
				if says[0].What != says[1].What {
					t.Fatalf("version 1 %+v\nHiss %+v\n%s\n---\n%s---\n%s", says[0], says[1], strings.Join(lines, "\n"), got.Text, strings.Join(log, "\n"))
				}
				if f.Names == nil && says[0].What != ruleset.None {
					kept++
				}
				if says[0].What != ruleset.Drop {
					open = append(open, [2]*ruleset.Conn{s[0].Opened("", f.Names, f.Dst), s[1].Opened("", f.Names, f.Dst)})
				}
			}
		}
	}
	if kept < 500 {
		t.Error("too little was remembered:", kept)
	}
}
