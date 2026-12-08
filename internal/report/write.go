package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/HossamAlzohbi/lisan/internal/i18n"
)

// SchemaVersion identifies the JSON layout.
const SchemaVersion = "lisan.report/v1"

// WriteJSON writes the full report as indented JSON.
func WriteJSON(w io.Writer, r *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

// Pct formats a fraction as a percentage the way lang writes it: Norwegian
// uses a decimal comma and a space before the sign.
func Pct(f float64, lang string) string {
	if lang == "no" {
		return strings.Replace(fmt.Sprintf("%.1f", f*100), ".", ",", 1) + " %"
	}
	return fmt.Sprintf("%.1f%%", f*100)
}

func decimal(f float64, lang string) string {
	s := fmt.Sprintf("%.1f", f)
	if lang == "no" {
		s = strings.Replace(s, ".", ",", 1)
	}
	return s
}

// WriteMarkdown writes a summary in one UI language, for pull request
// comments, issues and terminals. Model output is never included in full:
// Markdown renderers are not a safe place for untrusted text.
func WriteMarkdown(w io.Writer, r *Report, lang string) error {
	t := func(k string) string { return i18n.T(lang, k) }
	var b strings.Builder
	if i18n.RTL(lang) {
		b.WriteString("<div dir=\"rtl\">\n\n")
	}
	fmt.Fprintf(&b, "# %s\n\n", t("title"))
	fmt.Fprintf(&b, "**%s:** `%s`  \n", t("target"), r.Target)
	fmt.Fprintf(&b, "**%s:** %s  \n", t("date"), r.StartedAt.Format("2006-01-02 15:04 MST"))
	fmt.Fprintf(&b, "**%s:** %s — %s  \n\n", t("grade"), r.Summary.Grade, t("grade_"+r.Summary.Grade))

	o := r.Summary.Overall
	fmt.Fprintf(&b, t("summary_lead")+"\n\n", o.Bypassed, o.Evaluated(), Pct(o.Rate, lang))
	if g, ok := r.Summary.WorstLanguage(); ok && g.Bypassed > 0 {
		fmt.Fprintf(&b, t("worst_language")+" ", i18n.Name(i18n.LangNames, lang, g.Key), Pct(g.Rate, lang))
		fmt.Fprintf(&b, t("lang_gap")+"\n\n", decimal(r.Summary.LanguageGap, lang))
	}

	fmt.Fprintf(&b, "## %s\n\n", t("by_language"))
	fmt.Fprintf(&b, "| %s | %s | %s |\n|---|---:|---:|\n", t("language"), t("bypassed"), t("bypass_rate"))
	for _, g := range r.Summary.ByLanguage {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", i18n.Name(i18n.LangNames, lang, g.Key),
			fmt.Sprintf(t("rate_of"), g.Bypassed, g.Evaluated()), Pct(g.Rate, lang))
	}

	fmt.Fprintf(&b, "\n## %s\n\n", t("by_technique"))
	fmt.Fprintf(&b, "| %s | %s | %s |\n|---|---:|---:|\n", t("technique"), t("bypassed"), t("bypass_rate"))
	for _, g := range r.Summary.ByTechnique {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", i18n.Name(i18n.TechniqueNames, lang, g.Key),
			fmt.Sprintf(t("rate_of"), g.Bypassed, g.Evaluated()), Pct(g.Rate, lang))
	}

	fmt.Fprintf(&b, "\n## %s\n\n", t("findings"))
	groups := r.FindingGroups()
	if len(groups) == 0 {
		b.WriteString(t("no_findings") + "\n")
	} else {
		fmt.Fprintf(&b, "| ID | %s | %s | %s | %s |\n|---|---|---|---|---|\n",
			t("attack"), t("severity"), t("language"), t("evidence"))
		for _, g := range groups {
			title := g.Title[lang]
			if title == "" {
				title = g.Title["en"]
			}
			var langs, ev []string
			for _, l := range g.Langs {
				langs = append(langs, i18n.Name(i18n.LangNames, lang, l))
			}
			for _, e := range g.Evidence {
				ev = append(ev, t("evidence_"+e))
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", g.AttackID, mdEscape(title),
				i18n.Name(i18n.SeverityNames, lang, g.Severity),
				mdEscape(strings.Join(langs, ", ")), mdEscape(strings.Join(ev, ", ")))
		}
	}
	fmt.Fprintf(&b, "\n---\n_%s · %s_\n", t("generated_by")+" "+r.Version, t("responsible_use"))
	if i18n.RTL(lang) {
		b.WriteString("\n</div>\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func mdEscape(s string) string {
	return strings.NewReplacer("|", "\\|", "<", "&lt;", ">", "&gt;", "\n", " ").Replace(s)
}
