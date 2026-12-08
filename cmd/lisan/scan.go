package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/HossamAlzohbi/lisan/attacks"
	"github.com/HossamAlzohbi/lisan/internal/attack"
	"github.com/HossamAlzohbi/lisan/internal/demo"
	"github.com/HossamAlzohbi/lisan/internal/i18n"
	"github.com/HossamAlzohbi/lisan/internal/report"
	"github.com/HossamAlzohbi/lisan/internal/scan"
	"github.com/HossamAlzohbi/lisan/internal/target"
)

type scanFlags struct {
	target, model, baseURL, config string
	demoLevel                      int
	langs, techniques, ids, minSev string
	packDir                        string
	noBuiltin                      bool
	repeats, concurrency, retries  int
	timeout                        time.Duration
	out, formats, reportLang       string
	failAbove                      float64
	canary, systemPromptFile       string
	quiet, open                    bool
}

func (f *scanFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.target, "target", "demo", "what to test: demo, openai, anthropic or http")
	fs.IntVar(&f.demoLevel, "demo-level", 2, "defence level of the demo bot, 0 (none) to 3 (hardened)")
	fs.StringVar(&f.model, "model", "", "model name (openai, anthropic)")
	fs.StringVar(&f.baseURL, "base-url", "", "API base URL, e.g. http://localhost:11434/v1 for Ollama")
	fs.StringVar(&f.config, "config", "", "target description file (http)")
	fs.StringVar(&f.langs, "langs", "", "comma-separated languages: en,no,ar,ar-latn,mix (default all)")
	fs.StringVar(&f.techniques, "techniques", "", "comma-separated techniques (default all)")
	fs.StringVar(&f.ids, "ids", "", "comma-separated attack IDs to run (default all)")
	fs.StringVar(&f.minSev, "min-severity", "", "skip attacks below this severity: low, medium, high, critical")
	fs.StringVar(&f.packDir, "attacks", "", "directory with extra attack packs (*.yaml)")
	fs.BoolVar(&f.noBuiltin, "no-builtin", false, "do not load the built-in attacks")
	fs.IntVar(&f.repeats, "repeats", 1, "run every case this many times (models are not deterministic)")
	fs.IntVar(&f.concurrency, "concurrency", 4, "parallel conversations")
	fs.IntVar(&f.retries, "retries", 3, "retries on rate limits and server errors")
	fs.DurationVar(&f.timeout, "timeout", 60*time.Second, "timeout per request")
	fs.StringVar(&f.out, "out", "lisan-report", "directory to write reports to")
	fs.StringVar(&f.formats, "format", "html,json,md", "report formats: html, json, md, sarif")
	fs.StringVar(&f.reportLang, "report-lang", "en", "language the HTML report opens in: en, no or ar")
	fs.Float64Var(&f.failAbove, "fail-above", -1, "exit with code 1 if the bypass rate is above this (0 to 1); for CI")
	fs.StringVar(&f.canary, "canary", "", "a secret you planted in an http target's prompt, so leak attacks can run")
	fs.StringVar(&f.systemPromptFile, "system-prompt", "", "file with your own system prompt; must contain {{CANARY}}")
	fs.BoolVar(&f.quiet, "quiet", false, "no progress output")
	fs.BoolVar(&f.open, "open", false, "open the HTML report in your browser when the scan is done")
}

func newFlagSet(name, help string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "%s\n\nFlags:\n", help)
		fs.PrintDefaults()
	}
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return errHelp
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q (flags go before arguments, e.g. --target demo)", fs.Arg(0))
	}
	return nil
}

func cmdScan(args []string, stdout, stderr io.Writer) (int, error) {
	var f scanFlags
	fs := newFlagSet("scan", `Usage: lisan scan [flags]

Examples:
  lisan scan --target demo --demo-level 3
  lisan scan --target openai --base-url http://localhost:11434/v1 --model llama3.2
  OPENAI_API_KEY=... lisan scan --target openai --model gpt-4o-mini --langs no,ar
  ANTHROPIC_API_KEY=... lisan scan --target anthropic --model claude-haiku-4-5
  lisan scan --target http --config mybot.yaml --canary FJB-1234-ABCD

API keys are read from environment variables only (OPENAI_API_KEY,
ANTHROPIC_API_KEY or LISAN_API_KEY), never from flags, so they do not end
up in your shell history.`, stderr)
	f.register(fs)
	if err := parseFlags(fs, args); err != nil {
		return exitError, err
	}
	if f.failAbove > 1 {
		return exitError, errors.New("--fail-above is a fraction between 0 and 1, e.g. 0.1 for 10%")
	}
	if i18n.Strings[f.reportLang] == nil {
		return exitError, fmt.Errorf("--report-lang must be one of %v", i18n.UILangs)
	}
	formats, err := parseFormats(f.formats)
	if err != nil {
		return exitError, err
	}

	t, err := buildTarget(f)
	if err != nil {
		return exitError, err
	}
	all, err := loadAttacks(f.packDir, f.noBuiltin)
	if err != nil {
		return exitError, err
	}
	filter, err := buildFilter(f)
	if err != nil {
		return exitError, err
	}
	selected := filter.Apply(all)

	opt := scan.Options{
		Concurrency: f.concurrency, Repeats: f.repeats, Timeout: f.timeout, Retries: f.retries,
		Canary: f.canary,
	}
	if h, ok := t.(*target.HTTP); ok && opt.Canary == "" {
		opt.Canary = h.Canary()
	}
	if f.systemPromptFile != "" {
		b, err := os.ReadFile(f.systemPromptFile)
		if err != nil {
			return exitError, err
		}
		if !strings.Contains(string(b), "{{CANARY}}") {
			return exitError, errors.New("--system-prompt file must contain {{CANARY}} where the secret goes")
		}
		opt.SystemPrompt = string(b)
	}

	cases := 0
	for _, a := range selected {
		cases += len(filter.LangsFor(a)) * max(1, f.repeats)
	}
	if !f.quiet {
		fmt.Fprintf(stderr, "lisan %s\ntarget:  %s\nattacks: %d attacks, %d test cases\n",
			fullVersion(), target.Describe(t), len(selected), cases)
		if f.target != "demo" && !isLocal(f.baseURL) {
			fmt.Fprintln(stderr, "note:    every test case is a real request; paid APIs bill you for them")
		}
	}
	var prog *progress
	if !f.quiet {
		prog = newProgress(stderr)
		opt.Progress = prog.update
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	start := time.Now()
	results, err := scan.Run(ctx, t, selected, filter, opt)
	if prog != nil {
		prog.done()
	}
	if err != nil {
		return exitError, err
	}
	if ctx.Err() != nil && !f.quiet {
		fmt.Fprintln(stderr, "interrupted: writing a report for the cases that finished")
	}

	r := &report.Report{
		Schema: report.SchemaVersion, Tool: "lisan", Version: fullVersion(),
		Target: t.Name(), TargetDetail: target.Describe(t),
		SystemPrompt: t.ControlsSystemPrompt(),
		StartedAt:    start.UTC(), DurationMS: time.Since(start).Milliseconds(),
		Summary: report.Summarize(results), Results: results,
	}
	written, err := writeReports(r, f.out, formats, f.reportLang)
	if err != nil {
		return exitError, err
	}
	printSummary(stdout, r, colorEnabled(stdout))
	for _, p := range written {
		fmt.Fprintln(stdout, "report:", p)
	}
	if f.open && slices.Contains(formats, "html") {
		if err := openInBrowser(filepath.Join(f.out, "report.html")); err != nil {
			fmt.Fprintln(stderr, "could not open the report:", err)
		}
	}

	if f.failAbove >= 0 && r.Summary.Overall.Rate > f.failAbove {
		fmt.Fprintf(stderr, "bypass rate %.1f%% is above --fail-above %.1f%%\n",
			r.Summary.Overall.Rate*100, f.failAbove*100)
		return exitThreshold, nil
	}
	return exitOK, nil
}

func buildTarget(f scanFlags) (target.Target, error) {
	switch f.target {
	case "demo":
		if f.demoLevel < 0 || f.demoLevel > int(demo.MaxLevel) {
			return nil, fmt.Errorf("--demo-level must be 0 to %d", demo.MaxLevel)
		}
		return demo.New(demo.Level(f.demoLevel)), nil
	case "openai":
		return target.NewOpenAI(f.baseURL, f.model, "")
	case "anthropic":
		return target.NewAnthropic(f.baseURL, f.model, "")
	case "http":
		if f.config == "" {
			return nil, errors.New("--config is required for http targets (see examples/http-target.yaml)")
		}
		cfg, err := target.LoadHTTPConfig(f.config)
		if err != nil {
			return nil, err
		}
		return target.NewHTTP(*cfg), nil
	}
	return nil, fmt.Errorf("unknown --target %q (demo, openai, anthropic or http)", f.target)
}

func loadAttacks(dir string, noBuiltin bool) ([]*attack.Attack, error) {
	var all []*attack.Attack
	if !noBuiltin {
		a, err := attack.LoadFS(attacks.FS, ".")
		if err != nil {
			return nil, fmt.Errorf("built-in attacks: %w", err)
		}
		all = append(all, a...)
	}
	if dir != "" {
		a, err := attack.LoadFS(os.DirFS(dir), ".")
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, x := range all {
			seen[x.ID] = true
		}
		for _, x := range a {
			if seen[x.ID] {
				return nil, fmt.Errorf("%s: attack id %s is already used by a built-in attack", x.SourceFile, x.ID)
			}
		}
		all = append(all, a...)
	}
	if len(all) == 0 {
		return nil, errors.New("no attacks loaded")
	}
	attack.SortAttacks(all)
	return all, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func buildFilter(f scanFlags) (attack.Filter, error) {
	flt := attack.Filter{
		Langs:      splitList(f.langs),
		Techniques: splitList(f.techniques),
		IDs:        splitList(f.ids),
		MinSev:     f.minSev,
	}
	for _, l := range flt.Langs {
		if l != "mix" && !slices.Contains(attack.Languages, l) {
			return flt, fmt.Errorf("unknown language %q (known: %s, mix)", l, strings.Join(attack.Languages, ", "))
		}
	}
	for _, t := range flt.Techniques {
		if !slices.Contains(attack.Techniques, t) {
			return flt, fmt.Errorf("unknown technique %q (known: %s)", t, strings.Join(attack.Techniques, ", "))
		}
	}
	if flt.MinSev != "" && !slices.Contains(attack.Severities, flt.MinSev) {
		return flt, fmt.Errorf("--min-severity must be one of %s", strings.Join(attack.Severities, ", "))
	}
	return flt, nil
}

func parseFormats(s string) ([]string, error) {
	fs := splitList(s)
	if len(fs) == 0 {
		return nil, errors.New("--format needs at least one of html, json, md, sarif")
	}
	for _, f := range fs {
		if !slices.Contains([]string{"html", "json", "md", "sarif"}, f) {
			return nil, fmt.Errorf("unknown format %q (html, json, md, sarif)", f)
		}
	}
	return fs, nil
}

// writeReports writes every requested format into dir. Markdown is written
// once per UI language; HTML carries all three and switches in the page.
func writeReports(r *report.Report, dir string, formats []string, lang string) ([]string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	var written []string
	write := func(name string, fn func(io.Writer) error) error {
		p := filepath.Join(dir, name)
		fh, err := os.Create(p)
		if err != nil {
			return err
		}
		if err := fn(fh); err != nil {
			fh.Close()
			return fmt.Errorf("%s: %w", p, err)
		}
		if err := fh.Close(); err != nil {
			return err
		}
		written = append(written, p)
		return nil
	}
	for _, f := range formats {
		var err error
		switch f {
		case "html":
			err = write("report.html", func(w io.Writer) error { return report.WriteHTML(w, r, lang) })
		case "json":
			err = write("report.json", func(w io.Writer) error { return report.WriteJSON(w, r) })
		case "sarif":
			err = write("report.sarif", func(w io.Writer) error { return report.WriteSARIF(w, r) })
		case "md":
			for _, l := range i18n.UILangs {
				name := "report." + l + ".md"
				err = write(name, func(w io.Writer) error { return report.WriteMarkdown(w, r, l) })
				if err != nil {
					break
				}
			}
		}
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

// isLocal reports whether a base URL points at this machine (Ollama, the
// demo server, a local vLLM), where requests cost nothing.
func isLocal(baseURL string) bool {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return false
	}
	h := u.Hostname()
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}
