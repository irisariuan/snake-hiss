package hiss

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// A list of 20,000 sites has to fit in the VPN of a phone, twice while it is saved.
func TestSmallInMemory(t *testing.T) {
	const lines, most = 20_000, 700
	for _, line := range []string{"site%d.example -> drop\n", "site%d.example\n"} {
		var b strings.Builder
		b.WriteString("@rules 2.1\n")
		for i := range lines {
			fmt.Fprintf(&b, line, i)
		}
		text := b.String()
		heap := func() int {
			runtime.GC()
			runtime.GC()
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			return int(m.HeapAlloc)
		}
		before := heap()
		s, errs := Compile(text, Connections)
		if len(errs) > 0 {
			t.Fatal(errs)
		}
		if each := (heap() - before) / lines; each > most {
			t.Errorf("%q takes %d bytes a line, not %d", line, each, most)
		}
		runtime.KeepAlive(s)
		runtime.KeepAlive(text)
	}
}
