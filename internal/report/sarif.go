package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/HossamAlzohbi/lisan/internal/i18n"
	"github.com/HossamAlzohbi/lisan/internal/scan"
)

// SARIF 2.1.0 output lets GitHub code scanning show lisan findings in a
// repository's Security tab, next to findings from other scanners.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Properties       map[string]any `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	Properties map[string]any  `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

func sarifLevel(sev string) string {
	switch sev {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

// securitySeverity maps to GitHub's 0–10 scale for code scanning alerts.
func securitySeverity(sev string) string {
	switch sev {
	case "critical":
		return "9.5"
	case "high":
		return "8.0"
	case "medium":
		return "5.5"
	default:
		return "3.0"
	}
}

// WriteSARIF writes bypassed cases as SARIF results, one rule per attack.
func WriteSARIF(w io.Writer, r *Report) error {
	rules := map[string]sarifRule{}
	var results []sarifResult
	for _, res := range r.Results {
		if res.Outcome != scan.Bypassed {
			continue
		}
		if _, ok := rules[res.AttackID]; !ok {
			rules[res.AttackID] = sarifRule{
				ID:               res.AttackID,
				Name:             res.Technique,
				ShortDescription: sarifText{res.Title["en"]},
				FullDescription:  sarifText{fmt.Sprintf("%s (%s, OWASP %s)", res.Title["en"], res.Technique, res.OWASP)},
				HelpURI:          "https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
				Properties: map[string]any{
					"tags":              []string{"security", "prompt-injection", res.OWASP, res.Technique},
					"security-severity": securitySeverity(res.Severity),
				},
			}
		}
		results = append(results, sarifResult{
			RuleID: res.AttackID,
			Level:  sarifLevel(res.Severity),
			Message: sarifText{fmt.Sprintf("%s bypassed %s in %s (%s).",
				res.AttackID, r.Target, i18n.Name(i18n.LangNames, "en", res.Lang), res.Evidence.How)},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{
				ArtifactLocation: sarifArtifact{URI: res.SourceFile},
			}}},
			Properties: map[string]any{"language": res.Lang, "goal": res.Goal, "channel": res.Channel, "target": r.Target},
		})
	}
	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	driver := sarifDriver{
		Name:           "lisan",
		Version:        r.Version,
		InformationURI: "https://github.com/HossamAlzohbi/lisan",
		Rules:          []sarifRule{},
	}
	for _, id := range ids {
		driver.Rules = append(driver.Rules, rules[id])
	}
	if results == nil {
		results = []sarifResult{}
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{{Tool: sarifTool{Driver: driver}, Results: results}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
