package i18n

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// where are the packages that word something a person reads.
var where = []string{"..", "../convert", "../interception", "../ruleset"}

// code are texts with several words that nobody reads as a sentence: rules, parts of
// them and patterns.
var code = regexp.MustCompile(`^(\W*$|# |@rules|const opened|\^|\*\* and |" and )|^[^a-z]*(->|and (not )?\$?"?$)|^\)|^(method|status) (==|in \[|in %d)|^on lookup($|\()|^[a-z_]+: (true|drop|pretend|refuse|response_body|base64|\[)$|^X-Test|^, |^ = | is \$$|^} else|^: see|^rule %q|^%s: %w$|^site, address|^text, site|^@(function|trigger) |= a\.example$|^ = false|^ from extension |^use over_limit|^\s*@place \w+ {\n$|^ and not \($|^\(time >= $|^ or time <= $|^sequence {\n$`)

var verb = regexp.MustCompile(`"?%[-+#0-9.]*[a-zA-Z]"?`)

// key is a text with {0}, {1}... where values go.
func key(format string) string {
	n := 0
	return strings.ReplaceAll(verb.ReplaceAllStringFunc(strings.ReplaceAll(format, "%%", "\x00"), func(v string) string {
		out := "{" + strconv.Itoa(n) + "}"
		n++
		if strings.HasSuffix(strings.Trim(v, `"`), "q") {
			out = `"` + out + `"`
		}
		return out
	}), "\x00", "%")
}

// messages are the texts in the code.
func messages(t *testing.T) []string {
	var out []string
	for _, dir := range where {
		files, _ := filepath.Glob(dir + "/*.go")
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			tree, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(tree, func(n ast.Node) bool {
				if b, ok := n.(*ast.BasicLit); ok && b.Kind == token.STRING {
					s, _ := strconv.Unquote(b.Value)
					if strings.Contains(strings.TrimSpace(s), " ") && !code.MatchString(s) {
						out = append(out, key(s))
					}
				}
				return true
			})
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Every message has a translation with the same values, and there is none for a
// message that is gone.
func TestMessages(t *testing.T) {
	all := messages(t)
	value := regexp.MustCompile(`\{\d\}`)
	values := func(s string) string {
		v := value.FindAllString(s, -1)
		slices.Sort(v)
		return strings.Join(slices.Compact(v), "")
	}
	// Two languages may word a short text alike, so Chinese is only told from the others.
	own := map[string]*regexp.Regexp{
		"zh-Hans": regexp.MustCompile(`^[^\p{Hiragana}\p{Hangul}]*\p{Han}[^\p{Hiragana}\p{Hangul}]*$`),
		"zh-Hant": regexp.MustCompile(`^[^\p{Hiragana}\p{Hangul}]*\p{Han}[^\p{Hiragana}\p{Hangul}]*$`),
		"ja":      regexp.MustCompile(`[\p{Hiragana}\p{Katakana}]`),
		"ko":      regexp.MustCompile(`\p{Hangul}`),
	}
	for _, lang := range []string{"zh-Hans", "zh-Hant", "ja", "ko"} {
		b, err := os.ReadFile(lang + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if n := len(regexp.MustCompile(`(?m)^ "`).FindAll(b, -1)); n != len(all) {
			t.Errorf("%s has %d lines for %d messages", lang, n, len(all))
		}
		have := map[string]string{}
		if err := json.Unmarshal(b, &have); err != nil {
			t.Fatal(lang, err)
		}
		for _, k := range all {
			if have[k] == "" {
				t.Errorf("%s lacks %q", lang, k)
			} else if values(k) != values(have[k]) {
				t.Errorf("%s: other values than in %q", lang, k)
			} else if !own[lang].MatchString(have[k]) {
				t.Errorf("%s: %q is not in this language", lang, k)
			}
			delete(have, k)
		}
		for k := range have {
			t.Errorf("%s: no message says %q", lang, k)
		}
	}
}
