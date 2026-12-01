package lookup

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHeadDoesNotFollowRedirects(t *testing.T) {
	var gotMethod, gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotUA = r.Method, r.UserAgent()
		w.Header().Set("Server", "example-server")
		http.Redirect(w, r, "https://www.example.com/", http.StatusMovedPermanently)
	}))
	defer srv.Close()

	resp, err := NewHTTPClient().Head(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != http.StatusMovedPermanently {
		t.Errorf("status = %d, want 301 (the redirect itself, not where it leads)", resp.Status)
	}
	if got := resp.Header.Get("Location"); got != "https://www.example.com/" {
		t.Errorf("Location = %q", got)
	}
	if resp.Header.Get("Server") != "example-server" || resp.Proto != "HTTP/1.1" {
		t.Errorf("got server %q proto %q", resp.Header.Get("Server"), resp.Proto)
	}
	if gotMethod != http.MethodHead || gotUA != userAgent {
		t.Errorf("server saw method %q user agent %q", gotMethod, gotUA)
	}
}

func TestHeadCancelled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewHTTPClient().Head(ctx, srv.URL); err == nil {
		t.Error("expected an error from a cancelled context")
	}
}
