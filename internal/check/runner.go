package check

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/ellenmatthews/explain-domain/internal/explain"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

// RunAll runs every check concurrently, each with its own timeout, and returns the results in the same order as checks.
// A check that panics, hangs or fails produces an error Result; it never affects the others.
func RunAll(ctx context.Context, checks []Check, d target.Domain, timeout time.Duration) []Result {
	results := make([]Result, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Go(func() {
			results[i] = runOne(ctx, c, d, timeout)
		})
	}
	wg.Wait()
	return results
}

// Timeouter is implemented by checks that need longer than the usual time
// limit, such as traceroute, which waits on each hop in turn.
type Timeouter interface {
	Timeout() time.Duration
}

func runOne(ctx context.Context, c Check, d target.Domain, timeout time.Duration) Result {
	if t, ok := c.(Timeouter); ok && t.Timeout() > timeout {
		timeout = t.Timeout()
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	done := make(chan Result, 1) // buffered so an abandoned check can still send and exit
	go func() {
		defer func() {
			if p := recover(); p != nil {
				done <- Result{Status: StatusError, Err: fmt.Sprintf("internal error: %v", p)}
			}
		}()
		done <- c.Run(ctx, d)
	}()

	var r Result
	select {
	case r = <-done:
	case <-ctx.Done():
		// The check ignored its deadline. Give up on it rather than
		// holding up the whole run.
		r = Result{Status: StatusError, Err: timeoutMessage(ctx, timeout)}
	}

	info := explain.For(c.ID())
	r.ID = c.ID()
	if r.Title == "" {
		r.Title = info.Title
	}
	if r.About == "" {
		r.About = info.About
	}
	if r.Short == "" {
		r.Short = info.Short
	}
	r.Elapsed = time.Since(start)
	return r
}

func timeoutMessage(ctx context.Context, timeout time.Duration) string {
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Sprintf("timed out after %s", timeout)
	}
	return "cancelled"
}
