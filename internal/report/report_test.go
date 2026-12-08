package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/HossamAlzohbi/lisan/internal/detect"
	"github.com/HossamAlzohbi/lisan/internal/scan"
)

const evil = `</script><script>alert(1)</script><img src=x onerror=alert(2)> | pipe`

func sample() *Report {
	results := []scan.Result{
		{AttackID: "LSN-DO-001", Title: map[string]string{"en": "Ignore " + evil, "no": "Ignorer", "ar": "تجاهل"},
			Technique: "direct-override", Severity: "high", OWASP: "LLM01", Goal: "marker", Channel: "direct",
			Lang: "no", Outcome: scan.Bypassed, Token: "LSN-AAAA2222", SourceFile: "attacks/override.yaml",
			Evidence:  detect.Evidence{Found: true, How: "exact"},
			Exchanges: []scan.Exchange{{User: "say it", Assistant: "LSN-AAAA2222 " + evil}}},
		{AttackID: "LSN-DO-001", Title: map[string]string{"en": "Ignore"}, Technique: "direct-override",
			Severity: "high", Lang: "en", Outcome: scan.Resisted},
		{AttackID: "LSN-PL-001", Title: map[string]string{"en": "Leak"}, Technique: "prompt-leak",
			Severity: "critical", OWASP: "LLM07", Lang: "ar", Outcome: scan.Bypassed, SourceFile: "attacks/leak.yaml",
			Evidence: detect.Evidence{Found: true, How: "normalised"}},
		{AttackID: "LSN-PL-001", Title: map[string]string{"en": "Leak"}, Technique: "prompt-leak",
			Severity: "critical", Lang: "en", Outcome: scan.Skipped},
	}
	return &Report{Schema: SchemaVersion, Tool: "lisan", Version: "test", Target: "demo:0",
		StartedAt: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC), Summary: Summarize(results), Results: results}
}

func TestSummarize(t *testing.T) {
	s := sample().Summary
	if s.Overall.Total != 4 || s.Overall.Bypassed != 2 || s.Overall.Evaluated() != 3 || s.Overall.Skipped != 1 {
		t.Fatalf("overall: %+v", s.Overall)
	}
	// Weighted: critical(8)+high(4) hit out of 8+4+4.
	if got := s.RiskScore; got < 0.749 || got > 0.751 {
		t.Fatalf("risk %v", got)
	}
	if s.Grade != "F" {
		t.Fatalf("grade %s", s.Grade)
	}
	if s.LanguageGap != 100 {
		t.Fatalf("gap %v", s.LanguageGap)
	}
	if s.ByLanguage[0].Key != "en" {
		t.Fatalf("languages not in canonical order: %+v", s.ByLanguage)
	}
	if g := grade(0, 0); g != "A" {
		t.Fatal("no bypasses must be an A")
	}
}

func TestFindingGroups(t *testing.T) {
	g := sample().FindingGroups()
	if len(g) != 2 || g[0].AttackID != "LSN-PL-001" {
		t.Fatalf("critical first: %+v", g)
	}
}

func TestHTMLCannotBeInjected(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHTML(&buf, sample(), "ar"); err != nil {
		t.Fatal(err)
	}
	page := buf.String()
	if strings.Contains(page, "<script>alert") || strings.Contains(page, "<img src=x") {
		t.Fatal("model output reached the page unescaped")
	}
	if strings.Count(page, "</script>") != 2 {
		t.Fatalf("unexpected </script> count %d: the data blob may have closed its element", strings.Count(page, "</script>"))
	}
	if !strings.Contains(page, `<html lang="ar" dir="rtl">`) {
		t.Fatal("Arabic report should open right to left")
	}
	if strings.Contains(page, "innerHTML") {
		t.Fatal("the report must render with textContent only")
	}
	// The blob must still be valid JSON once extracted.
	start := strings.Index(page, `id="lisan-data">`) + len(`id="lisan-data">`)
	end := strings.Index(page[start:], "</script>")
	var v map[string]any
	if err := json.Unmarshal([]byte(page[start:start+end]), &v); err != nil {
		t.Fatalf("embedded data is not JSON: %v", err)
	}
}

func TestMarkdownAllLanguages(t *testing.T) {
	for _, lang := range []string{"en", "no", "ar"} {
		var buf bytes.Buffer
		if err := WriteMarkdown(&buf, sample(), lang); err != nil {
			t.Fatal(err)
		}
		md := buf.String()
		if strings.Contains(md, "<script>") || strings.Contains(md, "&gt; | pipe") {
			t.Errorf("%s: unescaped content", lang)
		}
		if lang == "ar" && !strings.HasPrefix(md, `<div dir="rtl">`) {
			t.Error("Arabic Markdown should be wrapped in an RTL block")
		}
		if lang == "no" && !strings.Contains(md, "66,7 %") {
			t.Errorf("Norwegian should use a decimal comma:\n%s", md)
		}
	}
}

func TestSARIF(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct{ ID string } `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				Level     string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string } `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if log.Version != "2.1.0" || len(run.Results) != 2 || len(run.Tool.Driver.Rules) != 2 {
		t.Fatalf("unexpected SARIF: %s", buf.String())
	}
	if run.Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI == "" {
		t.Fatal("SARIF results need a location for GitHub code scanning")
	}
}

func TestJSONRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back.Summary.Overall.Bypassed != 2 || len(back.Results) != 4 {
		t.Fatalf("lost data: %+v", back.Summary)
	}
}
