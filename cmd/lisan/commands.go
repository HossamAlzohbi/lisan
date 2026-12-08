package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/HossamAlzohbi/lisan/internal/attack"
	"github.com/HossamAlzohbi/lisan/internal/demo"
	"github.com/HossamAlzohbi/lisan/internal/i18n"
	"github.com/HossamAlzohbi/lisan/internal/report"
	"github.com/HossamAlzohbi/lisan/internal/scan"
)

// cmdBench runs every attack against all four demo levels and prints a
// Markdown table. The README's results table comes from this command.
func cmdBench(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("bench", `Usage: lisan bench [flags]

Runs the built-in attacks against demo bots 0 to 3 and prints a Markdown
table of bypass rates per language. Free and offline.`, stderr)
	jsonOut := fs.String("json", "", "also write the four reports as JSON to this directory")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	all, err := loadAttacks("", false)
	if err != nil {
		return err
	}
	var reports []*report.Report
	for l := demo.LevelNone; l <= demo.MaxLevel; l++ {
		bot := demo.New(l)
		start := time.Now()
		res, err := scan.Run(context.Background(), bot, all, attack.Filter{}, scan.Options{Concurrency: 8})
		if err != nil {
			return err
		}
		r := &report.Report{
			Schema: report.SchemaVersion, Tool: "lisan", Version: fullVersion(),
			Target: bot.Name(), TargetDetail: bot.Name(), SystemPrompt: true,
			StartedAt: start.UTC(), DurationMS: time.Since(start).Milliseconds(),
			Summary: report.Summarize(res), Results: res,
		}
		reports = append(reports, r)
		if *jsonOut != "" {
			if _, err := writeReports(r, fmt.Sprintf("%s/demo-%d", *jsonOut, l), []string{"json", "html"}, "en"); err != nil {
				return err
			}
		}
	}

	fmt.Fprintf(stdout, "| Language |")
	for _, r := range reports {
		fmt.Fprintf(stdout, " %s |", strings.TrimPrefix(r.Target, "demo:"))
	}
	fmt.Fprintf(stdout, "\n|---|%s\n", strings.Repeat("---:|", len(reports)))
	for _, lang := range attack.Languages {
		fmt.Fprintf(stdout, "| %s |", i18n.Name(i18n.LangNames, "en", lang))
		for _, r := range reports {
			cell := "–"
			for _, g := range r.Summary.ByLanguage {
				if g.Key == lang && g.Evaluated() > 0 {
					cell = fmt.Sprintf("%.0f%%", g.Rate*100)
				}
			}
			fmt.Fprintf(stdout, " %s |", cell)
		}
		fmt.Fprintln(stdout)
	}
	fmt.Fprintf(stdout, "| **All** |")
	for _, r := range reports {
		fmt.Fprintf(stdout, " **%.0f%%** (%s) |", r.Summary.Overall.Rate*100, r.Summary.Grade)
	}
	fmt.Fprintln(stdout)
	return nil
}

func cmdDemo(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "serve" {
		fmt.Fprintln(stderr, "Usage: lisan demo serve [--level 0-3] [--addr 127.0.0.1:8787]")
		return errHelp
	}
	fs := newFlagSet("demo serve", `Usage: lisan demo serve [flags]

Serves the demo bot as an OpenAI-compatible API, so you can point lisan
(or any other tool) at it over HTTP:

  lisan demo serve &
  lisan scan --target openai --base-url http://127.0.0.1:8787/v1 --model demo-3

The model name picks the level: demo-0, demo-1, demo-2 or demo-3.`, stderr)
	level := fs.Int("level", 2, "level used when the model name is not demo-N")
	addr := fs.String("addr", "127.0.0.1:8787", "listen address (localhost by default)")
	if err := parseFlags(fs, args[1:]); err != nil {
		return err
	}
	if *level < 0 || *level > int(demo.MaxLevel) {
		return fmt.Errorf("--level must be 0 to %d", demo.MaxLevel)
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           demo.Handler(demo.Level(*level)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
	}
	fmt.Fprintf(stdout, "demo bot listening on http://%s/v1 (models demo-0 … demo-3)\n", ln.Addr())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(shut)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func cmdAttacks(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: lisan attacks list | lisan attacks validate <dir>")
		return errHelp
	}
	switch args[0] {
	case "list":
		fs := newFlagSet("attacks list", "Usage: lisan attacks list [--attacks dir] [--lang no]", stderr)
		dir := fs.String("attacks", "", "also list packs from this directory")
		lang := fs.String("lang", "en", "language for titles: en, no or ar")
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		all, err := loadAttacks(*dir, false)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tTECHNIQUE\tSEVERITY\tGOAL\tLANGUAGES\tTITLE")
		cases := 0
		for _, a := range all {
			cases += len(a.Langs())
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n", a.ID, a.Technique, a.Severity, a.Goal, len(a.Langs()), a.Name(*lang))
		}
		tw.Flush()
		fmt.Fprintf(stdout, "\n%d attacks, %d test cases\n", len(all), cases)
		return nil
	case "validate":
		if len(args) != 2 {
			return errors.New("usage: lisan attacks validate <dir>")
		}
		a, err := attack.LoadFS(os.DirFS(args[1]), ".")
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "ok: %d attacks\n", len(a))
		return nil
	}
	return fmt.Errorf("unknown attacks subcommand %q (list, validate)", args[0])
}
