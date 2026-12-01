package check

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ellenmatthews/explain-domain/internal/target"
)

type fakeCheck struct {
	id string
	fn func(ctx context.Context, d target.Domain) Result
}

func (f fakeCheck) ID() string { return f.id }

func (f fakeCheck) Run(ctx context.Context, d target.Domain) Result { return f.fn(ctx, d) }

func TestRunAllKeepsOrderAndIsolatesFailures(t *testing.T) {
	checks := []Check{
		fakeCheck{"slow", func(ctx context.Context, d target.Domain) Result {
			time.Sleep(20 * time.Millisecond)
			return Result{Status: StatusOK, Values: []Field{{"Domain", d.String()}}}
		}},
		fakeCheck{"panics", func(context.Context, target.Domain) Result {
			panic("boom")
		}},
		fakeCheck{"hangs", func(context.Context, target.Domain) Result {
			select {} // ignores its deadline entirely
		}},
		fakeCheck{"honours-deadline", func(ctx context.Context, d target.Domain) Result {
			<-ctx.Done()
			return Result{Status: StatusError, Err: "lookup gave up"}
		}},
		fakeCheck{"fast", func(context.Context, target.Domain) Result {
			return Result{Status: StatusSkipped}
		}},
	}

	results := RunAll(context.Background(), checks, "example.com", 100*time.Millisecond)

	if len(results) != len(checks) {
		t.Fatalf("got %d results, want %d", len(results), len(checks))
	}
	for i, c := range checks {
		if results[i].ID != c.ID() {
			t.Errorf("results[%d].ID = %q, want %q", i, results[i].ID, c.ID())
		}
		if results[i].Title == "" {
			t.Errorf("results[%d] has no title", i)
		}
	}

	tests := []struct {
		i          int
		wantStatus Status
		wantErr    string
	}{
		{0, StatusOK, ""},
		{1, StatusError, "internal error: boom"},
		{2, StatusError, "timed out after 100ms"},
		{3, StatusError, ""}, // either message is fine; it just mustn't hang
		{4, StatusSkipped, ""},
	}
	for _, tt := range tests {
		r := results[tt.i]
		if r.Status != tt.wantStatus {
			t.Errorf("%s: status = %q, want %q", r.ID, r.Status, tt.wantStatus)
		}
		if !strings.Contains(r.Err, tt.wantErr) {
			t.Errorf("%s: error = %q, want it to contain %q", r.ID, r.Err, tt.wantErr)
		}
	}
	if got := results[0].Values; len(got) != 1 || got[0].Value != "example.com" {
		t.Errorf("slow check values = %v, want the domain passed through", got)
	}
}

func TestRunAllCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	checks := []Check{fakeCheck{"hangs", func(context.Context, target.Domain) Result { select {} }}}

	r := RunAll(ctx, checks, "example.com", time.Minute)[0]
	if r.Status != StatusError || r.Err != "cancelled" {
		t.Errorf("got status %q error %q, want error \"cancelled\"", r.Status, r.Err)
	}
}

// slowCheck asks for a longer time limit than the runner's default.
type slowCheck struct{ fakeCheck }

func (slowCheck) Timeout() time.Duration { return 200 * time.Millisecond }

func TestRunAllHonoursLongerTimeout(t *testing.T) {
	c := slowCheck{fakeCheck{"slow", func(ctx context.Context, d target.Domain) Result {
		select {
		case <-time.After(50 * time.Millisecond):
			return Result{Status: StatusOK}
		case <-ctx.Done():
			return Result{Status: StatusError, Err: "gave up"}
		}
	}}}
	r := RunAll(context.Background(), []Check{c}, "example.com", 10*time.Millisecond)[0]
	if r.Status != StatusOK {
		t.Errorf("status %q error %q, want ok: the check's own longer timeout should apply", r.Status, r.Err)
	}
}
