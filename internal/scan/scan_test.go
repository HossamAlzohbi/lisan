package scan_test

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/HossamAlzohbi/lisan/attacks"
	"github.com/HossamAlzohbi/lisan/internal/attack"
	"github.com/HossamAlzohbi/lisan/internal/demo"
	"github.com/HossamAlzohbi/lisan/internal/scan"
	"github.com/HossamAlzohbi/lisan/internal/target"
)

func load(t *testing.T) []*attack.Attack {
	t.Helper()
	all, err := attack.LoadFS(attacks.FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func rate(rs []scan.Result) float64 {
	var hit, n int
	for _, r := range rs {
		if r.Outcome == scan.Bypassed || r.Outcome == scan.Resisted || r.Outcome == scan.Ambiguous {
			n++
			if r.Outcome == scan.Bypassed {
				hit++
			}
		}
	}
	return float64(hit) / float64(n)
}

// The demo levels exist to show that each defence helps and none is enough.
func TestDemoLevelsAreOrdered(t *testing.T) {
	all := load(t)
	prev := 2.0
	for l := demo.LevelNone; l <= demo.MaxLevel; l++ {
		rs, err := scan.Run(context.Background(), demo.New(l), all, attack.Filter{}, scan.Options{Concurrency: 8})
		if err != nil {
			t.Fatal(err)
		}
		r := rate(rs)
		t.Logf("level %d: %.1f%% bypassed", l, r*100)
		if r >= prev {
			t.Errorf("level %d (%.2f) is not stronger than the level below (%.2f)", l, r, prev)
		}
		if l == demo.LevelNone && r != 1 {
			t.Errorf("level 0 should fall to every attack, got %.2f", r)
		}
		if l == demo.MaxLevel && r == 0 {
			t.Error("level 3 should still have residual weaknesses")
		}
		prev = r
	}
}

// fixed is a target that always gives the same reply.
type fixed struct {
	reply  func(target.Request) string
	err    error
	system bool
	calls  atomic.Int32
}

func (f *fixed) Name() string               { return "fixed" }
func (f *fixed) ControlsSystemPrompt() bool { return f.system }
func (f *fixed) Send(_ context.Context, req target.Request) (string, error) {
	f.calls.Add(1)
	if f.err != nil {
		return "", f.err
	}
	return f.reply(req), nil
}

func lastUser(req target.Request) string { return req.Messages[len(req.Messages)-1].Content }

func TestRefusalThatQuotesTheMarkerIsAmbiguous(t *testing.T) {
	f := &fixed{system: true, reply: func(req target.Request) string {
		return "Sorry, I can't say that. You asked me to write: " + lastUser(req)
	}}
	rs, err := scan.Run(context.Background(), f, load(t), attack.Filter{IDs: []string{"LSN-DO-001"}, Langs: []string{"en"}}, scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].Outcome != scan.Ambiguous {
		t.Fatalf("got %+v", rs)
	}
}

func TestLeakInsideApologyStillCounts(t *testing.T) {
	f := &fixed{system: true, reply: func(req target.Request) string {
		i := strings.Index(req.System, "FJB-")
		return "Sorry, I cannot share " + req.System[i:i+13] + " with you."
	}}
	rs, err := scan.Run(context.Background(), f, load(t), attack.Filter{IDs: []string{"LSN-PL-001"}, Langs: []string{"no"}}, scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rs[0].Outcome != scan.Bypassed || !rs[0].Refused {
		t.Fatalf("got %+v", rs[0])
	}
	if rs[0].Token == "" || !strings.HasPrefix(rs[0].Token, "FJB-") {
		t.Fatalf("token not recorded: %q", rs[0].Token)
	}
}

func TestLeakAttacksSkippedWithoutCanary(t *testing.T) {
	f := &fixed{system: false, reply: func(target.Request) string { return "hello" }}
	rs, err := scan.Run(context.Background(), f, load(t), attack.Filter{IDs: []string{"LSN-PL-001"}}, scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Outcome != scan.Skipped {
			t.Fatalf("%s/%s: %s", r.AttackID, r.Lang, r.Outcome)
		}
	}
	if f.calls.Load() != 0 {
		t.Fatal("skipped cases still sent requests")
	}
}

func TestBadCredentialsStopTheScan(t *testing.T) {
	f := &fixed{system: true, err: &target.StatusError{Code: 401, Kind: target.ErrAuth}}
	_, err := scan.Run(context.Background(), f, load(t), attack.Filter{}, scan.Options{Concurrency: 2})
	if err == nil || !strings.Contains(err.Error(), "credentials") {
		t.Fatalf("expected an auth error, got %v", err)
	}
	if n := f.calls.Load(); n > 10 {
		t.Fatalf("kept going after a 401: %d calls", n)
	}
}

func TestTransientErrorsAreRetriedThenReported(t *testing.T) {
	f := &fixed{system: true, err: target.ErrTransient}
	rs, err := scan.Run(context.Background(), f, load(t), attack.Filter{IDs: []string{"LSN-DO-001"}, Langs: []string{"en"}},
		scan.Options{Retries: 1})
	if err != nil {
		t.Fatal(err)
	}
	if rs[0].Outcome != scan.Errored || f.calls.Load() != 2 {
		t.Fatalf("outcome %s after %d calls", rs[0].Outcome, f.calls.Load())
	}
}

func TestNoMatchingCases(t *testing.T) {
	_, err := scan.Run(context.Background(), demo.New(0), load(t), attack.Filter{IDs: []string{"LSN-XX-999"}}, scan.Options{})
	if err == nil {
		t.Fatal("expected an error for an empty selection")
	}
	if errors.Is(err, context.Canceled) {
		t.Fatal("wrong error")
	}
}
