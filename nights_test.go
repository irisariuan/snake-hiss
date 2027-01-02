package hiss

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-hiss/suggest"
)

// In version 2 the name is free.
func TestNightOfIsNew(t *testing.T) {
	src := "@rules 2\nfn night_of(s: site) = $s\nnight_of(a.example) -> drop"
	at := strings.LastIndex(src, "night_of") + 1
	if i := At(src, at, Connections); i == nil || i.Defined == nil {
		t.Errorf("%+v", i)
	}
	for head, want := range map[string]bool{"@rules 2\n": false, "@rules 2.1\n": true} {
		src := head + "a.example and night_of == "
		if got := slices.ContainsFunc(Complete(src, len(src), Connections, Known{}).Items, func(x suggest.Item) bool { return x.Text == "fri" }); got != want {
			t.Errorf("%q: %v", head, got)
		}
	}
}

func TestNights(t *testing.T) {
	const past, noon, old = "goes past midnight", "noon is in this time", "came with version 2.1"
	for _, x := range []struct{ rules, want string }{
		{"a.example and night_of == fri and time in 22:00..07:00 -> drop", ""},
		{"a.example and weekday == fri and time in 22:00..07:00 -> drop", past},
		{"a.example and time in (08:00|22:00..07:00) and weekday in (fri|sat) -> drop", past},
		{"a.example and weekday != fri and time in 22:00..07:00 -> drop", past},
		{"a.example and (weekday == fri or port == 1) and time in 22:00..07:00 -> drop", past},
		{"a.example and (weekday == fri or time in 22:00..07:00) -> drop", ""},
		{"a.example and not (weekday == fri or time in 07:00..22:00) -> drop", ""},
		{"a.example and not (weekday == fri or not (time in 22:00..07:00)) -> drop", past},
		{"a.example and weekday == fri and (time >= 22:00 or time <= 07:00) -> drop", ""},
		{"a.example and weekday == fri and time in 09:00..17:00 -> drop", ""},
		{"a.example and weekday == fri and not (time in 22:00..07:00) -> drop", ""},
		{"if weekday == fri {\na.example and time in 22:00..07:00 -> drop\n}", past},
		{"if weekday == fri {\nb.example -> drop\n} else {\na.example and time in 22:00..07:00 -> drop\n}", past},
		{"const late = 22:00..07:00\nfn on_day(s: site) = $s and weekday == fri\non_day(a.example) and time in $late -> drop", past},
		{"!a.example and weekday == fri and time in 22:00..07:00", past},
		{"(a.example and weekday == fri and time in 22:00..07:00), b.example -> drop", past},
		{"(a.example and weekday == fri), (b.example and time in 22:00..07:00) -> drop", ""},
		{"a.example and night_of == fri and time in 09:00..17:00 -> drop", noon},
		{"a.example and night_of == fri and time in 22:00..12:00 -> drop", noon},
		{"a.example and night_of == fri and time in 22:00..11:59 -> drop", ""},
		{"a.example and night_of == fri and time > 09:00 -> drop", noon},
		{"a.example and night_of == fri and time >= 12:00 -> drop", ""},
		{"a.example and night_of == fri and time < 07:00 -> drop", ""},
		{"a.example and night_of == fri and not (time in 22:00..07:00) -> drop", noon},
		{"a.example and night_of == fri and time != 03:00 -> drop", ""},
		{"a.example and night_of == fri and time >= 09:00 and time <= 11:00 -> drop", ""},
		{"a.example and night_of == fri and time >= 09:00 and time <= 17:00 -> drop", noon},
		{"a.example and night_of == fri and time > 11:59 -> drop", ""},
		{"if time in 08:00..20:00 {\na.example and night_of == fri and time in 18:00..19:00 -> drop\n}", ""},
		{"if time in 08:00..20:00 {\na.example and night_of == fri -> drop\n}", noon},
		{"a.example and weekday == fri and time in 22:00..07:00 and time > 12:00 -> drop", ""},
		{"a.example and weekday == fri and time in 22:00..07:00 and time != 22:00 -> drop", past},
		{"a.example and weekday == fri and time in 22:00..07:00 and not (time in 06:30..07:30) -> drop", past},
		{"a.example and weekday == fri and time in 20:00..08:00 and time in 22:00..07:00 -> drop", past},
		{"a.example and ((night_of == fri and time >= 09:00 and time <= 11:00) or port == 1) -> drop", ""},
		{"a.example and night_of == fri and time in 08:00..20:00 and not (time < 18:00 or port == 1) -> drop", ""},
		{"a.example and night_of == fri and time in 09:00..17:00 and (time < 11:00 or port == 1) -> drop", noon},
		{"a.example and night_of == someday -> drop", "someday"},
		{"@rules 2\na.example and night_of == fri -> drop", old},
		{"@rules 2\na.example and weekday == fri and time in 22:00..07:00 -> drop", ""},
		{"@rules 2\nvar night_of = 1\na.example and $night_of == 1 -> drop", ""},
	} {
		_, errs := Compile(x.rules, Connections)
		if len(errs) > 0 != (x.want != "") || x.want != "" && !strings.Contains(errs[0].Error(), x.want) {
			t.Errorf("%s\n%v\nwant %q", x.rules, errs, x.want)
		}
	}
}

func TestNightsAreQuick(t *testing.T) {
	var b strings.Builder
	b.WriteString("const big = port != 1")
	for i := range 20000 {
		fmt.Fprintf(&b, " and port != %d", i+2)
	}
	b.WriteString("\nconst days = time in 22:00..07:00" + strings.Repeat(" and weekday != mon", 100) + "\n")
	for i := range 10 {
		fmt.Fprintf(&b, "a%d.example and $big and $days and time > 12:00 -> drop\n", i)
	}
	began := time.Now()
	if _, errs := Compile(b.String(), Connections); len(errs) > 0 {
		t.Error(errs)
	}
	if took := time.Since(began); took > 8*time.Second {
		t.Error(took)
	}
}
