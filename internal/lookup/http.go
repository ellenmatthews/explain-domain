package lookup

import (
	"context"
	"io"
	"net/http"
	"time"
)

// userAgent identifies the tool to the servers it contacts.
const userAgent = "explain-domain (+https://github.com/ellenmatthews/explain-domain)"

// HTTP sends a single HEAD request without following redirects.
type HTTP interface {
	Head(ctx context.Context, url string) (HTTPResponse, error)
}

// HTTPResponse is the status line and headers of one response.
type HTTPResponse struct {
	Status int    // e.g. 301
	Proto  string // e.g. "HTTP/2.0"
	Header http.Header
}

// HTTPClient is the real HTTP implementation.
type HTTPClient struct {
	client *http.Client
}

// NewHTTPClient returns a client that never follows redirects, so callers see every hop.
func NewHTTPClient() *HTTPClient {
	return &HTTPClient{client: &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: 30 * time.Second, // backstop; callers normally set a shorter deadline on ctx
	}}
}

// Head implements HTTP.
func (c *HTTPClient) Head(ctx context.Context, url string) (HTTPResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return HTTPResponse{}, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.client.Do(req)
	if err != nil {
		return HTTPResponse{}, err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body) // lets the connection be reused
	return HTTPResponse{Status: resp.StatusCode, Proto: resp.Proto, Header: resp.Header}, nil
}
