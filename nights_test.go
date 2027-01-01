package hiss

import (
	"strings"
	"testing"
)

func TestNights(t *testing.T) {
	const past, noon, old = "goes past midnight", "noon is in this time", "came with version 2.1"
	for _, x := range []struct{ rules, want string }{
		{"a.example and night_of == fri and time in 22:00..07:00 -> drop", ""},
		{"a.example and weekday == fri and time in 22:00..07:00 -> drop", past},
		{"a.example and time in [08:00, 22:00..07:00] and weekday in [fri, sat] -> drop", past},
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
		{"a.example and weekday == fri and time in 22:00..07:00, b.example -> drop", past},
		{"a.example and weekday == fri, b.example and time in 22:00..07:00 -> drop", ""},
		{"a.example and night_of == fri and time in 09:00..17:00 -> drop", noon},
		{"a.example and night_of == fri and time in 22:00..12:00 -> drop", noon},
		{"a.example and night_of == fri and time in 22:00..11:59 -> drop", ""},
		{"a.example and night_of == fri and time > 09:00 -> drop", noon},
		{"a.example and night_of == fri and time >= 12:00 -> drop", ""},
		{"a.example and night_of == fri and time < 07:00 -> drop", ""},
		{"a.example and night_of == fri and not (time in 22:00..07:00) -> drop", noon},
		{"a.example and night_of == fri and time != 03:00 -> drop", ""},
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
