// Command lisan tests chatbots for prompt injection in Norwegian, Arabic,
// English and mixtures of the three.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
)

// version is set at build time with -ldflags "-X main.version=v0.1.0".
var version = "dev"

// Exit codes. CI pipelines rely on these.
const (
	exitOK        = 0
	exitThreshold = 1 // the scan ran, and the target did worse than --fail-above
	exitError     = 2 // the scan could not run
)

const usage = `lisan: multilingual prompt injection testing for chatbots

Usage:
  lisan scan    [flags]   run attacks against a target and write reports
  lisan bench   [flags]   compare the four built-in demo bots
  lisan demo    serve     run the demo bot as an OpenAI-compatible server
  lisan attacks list      list the built-in attacks
  lisan attacks validate  check an attack pack directory for mistakes
  lisan version

Start here (free, offline, no API key):
  lisan scan --target demo --demo-level 2

Run "lisan <command> -h" for the flags of a command.
Only test systems you own or have written permission to test.
`

func main() {
	if len(os.Args) == 1 && runtime.GOOS == "windows" && isTerminal(os.Stdin) {
		os.Exit(doubleClicked(os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitError
	}
	var err error
	code := exitOK
	switch args[0] {
	case "scan":
		code, err = cmdScan(args[1:], stdout, stderr)
	case "bench":
		err = cmdBench(args[1:], stdout, stderr)
	case "demo":
		err = cmdDemo(args[1:], stdout, stderr)
	case "attacks":
		err = cmdAttacks(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "lisan", fullVersion())
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
	default:
		fmt.Fprintf(stderr, "lisan: unknown command %q\n\n%s", args[0], usage)
		return exitError
	}
	if err != nil {
		if !errors.Is(err, errHelp) {
			fmt.Fprintln(stderr, "lisan:", err)
		}
		return exitError
	}
	return code
}

// errHelp is returned when a command printed its own help text.
var errHelp = errors.New("help requested")

func fullVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}
