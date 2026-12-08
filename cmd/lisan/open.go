package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// openInBrowser opens a local report file with the system's default
// handler. The path is always one lisan wrote itself.
func openInBrowser(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", abs)
	case "darwin":
		cmd = exec.Command("open", abs)
	default:
		cmd = exec.Command("xdg-open", abs)
	}
	return cmd.Start()
}

// doubleClicked handles lisan being started with no arguments from a file
// manager, mostly a double-click on lisan.exe. A console window would
// otherwise print the usage text and close before anyone can read it.
// Instead it offers to run the free demo and open the report.
func doubleClicked(stdin io.Reader, stdout, stderr io.Writer) int {
	fmt.Fprint(stdout, usage)
	fmt.Fprint(stdout, "\nPress Enter to run the free demo scan and open the report, or close this window.\n")
	in := bufio.NewReader(stdin)
	if _, err := in.ReadString('\n'); err != nil {
		return exitOK
	}
	out := filepath.Join(os.TempDir(), "lisan-demo-report")
	code := run([]string{"scan", "--target", "demo", "--demo-level", "1", "--out", out, "--format", "html,json,md", "--open"}, stdout, stderr)
	fmt.Fprint(stdout, "\nDone. Press Enter to close.\n")
	in.ReadString('\n')
	return code
}
