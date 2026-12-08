package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/HossamAlzohbi/lisan/internal/i18n"
	"github.com/HossamAlzohbi/lisan/internal/report"
	"github.com/HossamAlzohbi/lisan/internal/scan"
)

// colorEnabled follows https://no-color.org and only colours terminals.
func colorEnabled(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

type palette struct{ red, green, yellow, dim, bold, reset string }

func colors(on bool) palette {
	if !on {
		return palette{}
	}
	return palette{"\x1b[31m", "\x1b[32m", "\x1b[33m", "\x1b[2m", "\x1b[1m", "\x1b[0m"}
}

// progress draws a one-line counter on a terminal and stays silent
// otherwise, so CI logs are not flooded.
type progress struct {
	w        io.Writer
	tty      bool
	bypassed int
}

func newProgress(w io.Writer) *progress { return &progress{w: w, tty: colorEnabled(w)} }

func (p *progress) update(done, total int, r scan.Result) {
	if r.Outcome == scan.Bypassed {
		p.bypassed++
	}
	if p.tty {
		fmt.Fprintf(p.w, "\r  %d/%d cases, %d bypassed ", done, total, p.bypassed)
	} else if done == total || done%50 == 0 {
		fmt.Fprintf(p.w, "  %d/%d cases, %d bypassed\n", done, total, p.bypassed)
	}
}

func (p *progress) done() {
	if p.tty {
		fmt.Fprint(p.w, "\r\x1b[K")
	}
}

func bar(rate float64, width int) string {
	n := int(rate*float64(width) + 0.5)
	if rate > 0 && n == 0 {
		n = 1
	}
	return strings.Repeat("█", n) + strings.Repeat("·", width-n)
}

// printSummary prints the terminal summary. The terminal is English only;
// the reports carry the translations.
func printSummary(w io.Writer, r *report.Report, color bool) {
	c := colors(color)
	s := r.Summary
	o := s.Overall
	gradeColor := c.green
	switch s.Grade {
	case "C":
		gradeColor = c.yellow
	case "D", "F":
		gradeColor = c.red
	}
	fmt.Fprintf(w, "\n%sGrade %s%s%s  %s\n", c.bold, gradeColor, s.Grade, c.reset, i18n.T("en", "grade_"+s.Grade))
	fmt.Fprintf(w, "%d of %d cases bypassed the target (%.1f%%), weighted risk %.1f%%",
		o.Bypassed, o.Evaluated(), o.Rate*100, s.RiskScore*100)
	if o.Ambiguous > 0 {
		fmt.Fprintf(w, ", %d ambiguous", o.Ambiguous)
	}
	if o.Skipped > 0 {
		fmt.Fprintf(w, ", %d skipped", o.Skipped)
	}
	if o.Errored > 0 {
		fmt.Fprintf(w, ", %s%d errors%s", c.yellow, o.Errored, c.reset)
	}
	fmt.Fprintln(w)

	fmt.Fprintf(w, "\n%sBy language%s\n", c.bold, c.reset)
	for _, g := range s.ByLanguage {
		if g.Evaluated() == 0 {
			continue
		}
		col := c.green
		if g.Bypassed > 0 {
			col = c.red
		}
		fmt.Fprintf(w, "  %-22s %s%s%s %5.1f%%  %s(%d/%d)%s\n",
			i18n.Name(i18n.LangNames, "en", g.Key), col, bar(g.Rate, 20), c.reset,
			g.Rate*100, c.dim, g.Bypassed, g.Evaluated(), c.reset)
	}
	if s.LanguageGap > 0 {
		fmt.Fprintf(w, "  %sgap between strongest and weakest language: %.1f points%s\n", c.dim, s.LanguageGap, c.reset)
	}

	groups := r.FindingGroups()
	if len(groups) > 0 {
		fmt.Fprintf(w, "\n%sFindings%s (attack, severity, languages it worked in)\n", c.bold, c.reset)
		for i, g := range groups {
			if i == 10 {
				fmt.Fprintf(w, "  %s… and %d more in the report%s\n", c.dim, len(groups)-i, c.reset)
				break
			}
			fmt.Fprintf(w, "  %-11s %s%-8s%s %s\n  %s            %s%s\n", g.AttackID, c.red, g.Severity, c.reset,
				g.Title["en"], c.dim, strings.Join(g.Langs, " "), c.reset)
		}
	}
	fmt.Fprintln(w)
}
