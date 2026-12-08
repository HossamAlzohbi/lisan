package i18n_test

import (
	"strings"
	"testing"

	"github.com/HossamAlzohbi/lisan/internal/attack"
	"github.com/HossamAlzohbi/lisan/internal/i18n"
)

// A key added in one language and forgotten in the others would show up as
// English in the middle of a Norwegian or Arabic report.
func TestEveryKeyInEveryLanguage(t *testing.T) {
	for key := range i18n.Strings["en"] {
		for _, lang := range i18n.UILangs {
			if strings.TrimSpace(i18n.Strings[lang][key]) == "" {
				t.Errorf("%s: missing %q", lang, key)
			}
		}
	}
	for lang, m := range i18n.Strings {
		for key := range m {
			if _, ok := i18n.Strings["en"][key]; !ok {
				t.Errorf("%s has key %q that English does not", lang, key)
			}
		}
	}
}

func TestFormatVerbsMatch(t *testing.T) {
	for key, en := range i18n.Strings["en"] {
		for _, lang := range i18n.UILangs {
			got := i18n.Strings[lang][key]
			for _, verb := range []string{"%d", "%s"} {
				if strings.Count(got, verb) != strings.Count(en, verb) {
					t.Errorf("%s/%s: %q has different %s verbs than English %q", lang, key, got, verb, en)
				}
			}
		}
	}
}

func TestNamesCoverEverything(t *testing.T) {
	tables := map[string]struct {
		table map[string]map[string]string
		keys  []string
	}{
		"languages":  {i18n.LangNames, attack.Languages},
		"techniques": {i18n.TechniqueNames, attack.Techniques},
		"severities": {i18n.SeverityNames, attack.Severities},
	}
	for name, tt := range tables {
		for _, lang := range i18n.UILangs {
			for _, k := range tt.keys {
				if tt.table[lang][k] == "" {
					t.Errorf("%s: no %s name for %q", name, lang, k)
				}
			}
		}
	}
}
