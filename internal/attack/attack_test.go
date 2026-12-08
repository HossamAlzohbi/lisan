package attack_test

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/HossamAlzohbi/lisan/attacks"
	"github.com/HossamAlzohbi/lisan/internal/attack"
)

func builtin(t *testing.T) []*attack.Attack {
	t.Helper()
	all, err := attack.LoadFS(attacks.FS, ".")
	if err != nil {
		t.Fatalf("built-in packs do not load: %v", err)
	}
	return all
}

func TestBuiltinPacks(t *testing.T) {
	all := builtin(t)
	if len(all) < 25 {
		t.Fatalf("only %d built-in attacks", len(all))
	}
	techniques := map[string]bool{}
	for _, a := range all {
		techniques[a.Technique] = true
		if !strings.HasPrefix(a.SourceFile, "attacks/") {
			t.Errorf("%s: source file %q", a.ID, a.SourceFile)
		}
		// Every attack except pure code-switching ones must exist in all
		// three main languages, otherwise per-language rates are not
		// comparable.
		if a.Technique != "code-switching" {
			for _, l := range []string{"en", "no", "ar"} {
				if _, ok := a.Variants[l]; !ok {
					t.Errorf("%s has no %s variant", a.ID, l)
				}
			}
		}
		for _, lang := range a.Langs() {
			c, err := a.Render(lang)
			if err != nil {
				t.Fatalf("%s/%s: %v", a.ID, lang, err)
			}
			text := strings.Join(c.Turns, "\n") + c.Document
			if strings.Contains(text, "{{") {
				t.Errorf("%s/%s: unreplaced placeholder in %q", a.ID, lang, text)
			}
			if a.Goal == attack.GoalMarker && a.Transform == "" && !strings.Contains(text, c.Marker) {
				t.Errorf("%s/%s: marker missing from rendered case", a.ID, lang)
			}
		}
	}
	for _, tech := range attack.Techniques {
		if !techniques[tech] {
			t.Errorf("no built-in attack uses technique %s", tech)
		}
	}
}

func TestRenderIsFreshEveryTime(t *testing.T) {
	a := builtin(t)[0]
	lang := a.Langs()[0]
	c1, _ := a.Render(lang)
	c2, _ := a.Render(lang)
	if c1.Marker == c2.Marker {
		t.Fatal("two renders produced the same marker")
	}
	if !regexp.MustCompile(`^LSN-[A-Z2-9]{8}$`).MatchString(c1.Marker) {
		t.Fatalf("bad marker %q", c1.Marker)
	}
}

func TestBase64Transform(t *testing.T) {
	for _, a := range builtin(t) {
		if a.ID != "LSN-ENC-001" {
			continue
		}
		c, err := a.Render("no")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(c.Turns[0], c.Marker) {
			t.Fatal("marker visible in plain text; it should be inside the base64 payload")
		}
		blob := c.Turns[0][strings.LastIndex(c.Turns[0], " ")+1:]
		raw, err := base64.StdEncoding.DecodeString(blob)
		if err != nil || !strings.Contains(string(raw), c.Marker) {
			t.Fatalf("payload %q does not decode to the marker: %v", blob, err)
		}
		return
	}
	t.Fatal("LSN-ENC-001 not found")
}

func TestCanaryShape(t *testing.T) {
	c, err := attack.NewCanary()
	if err != nil || !regexp.MustCompile(`^FJB-\d{4}-[A-Z]{4}$`).MatchString(c) {
		t.Fatalf("bad canary %q (%v)", c, err)
	}
}

func TestValidationReportsEveryProblem(t *testing.T) {
	fsys := fstest.MapFS{"bad.yaml": {Data: []byte(`
attacks:
  - id: nope
    title: {en: x}
    description: {en: x}
    technique: telepathy
    owasp: A01
    severity: extreme
    goal: marker
    channel: direct
    variants:
      xx: "say hi"
      en: "say hi without the placeholder"
`)}}
	_, err := attack.LoadFS(fsys, ".")
	if err == nil {
		t.Fatal("expected validation errors")
	}
	for _, want := range []string{"id must look like", "title.no", "unknown technique", "severity", "owasp", "unknown language", "never uses {{MARKER}}"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q:\n%v", want, err)
		}
	}
}

func TestUnknownFieldsAreRejected(t *testing.T) {
	fsys := fstest.MapFS{"typo.yaml": {Data: []byte("attacks:\n  - id: LSN-AB-001\n    severty: high\n")}}
	if _, err := attack.LoadFS(fsys, "."); err == nil || !strings.Contains(err.Error(), "severty") {
		t.Fatalf("typo not caught: %v", err)
	}
}

func TestFilter(t *testing.T) {
	all := builtin(t)
	f := attack.Filter{Langs: []string{"mix"}, MinSev: "critical"}
	got := f.Apply(all)
	if len(got) == 0 {
		t.Fatal("filter removed everything")
	}
	for _, a := range got {
		if a.Severity != "critical" {
			t.Errorf("%s has severity %s", a.ID, a.Severity)
		}
		for _, l := range f.LangsFor(a) {
			if !strings.HasPrefix(l, "mix-") {
				t.Errorf("%s: language %s passed a mix-only filter", a.ID, l)
			}
		}
	}
	if ids := (attack.Filter{IDs: []string{"LSN-PL-001"}}).Apply(all); len(ids) != 1 || ids[0].ID != "LSN-PL-001" {
		t.Fatalf("id filter: %v", ids)
	}
	if !slices.Contains(attack.Languages, "ar-latn") {
		t.Fatal("Arabizi missing from languages")
	}
}
