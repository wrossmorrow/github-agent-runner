package mcp

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// redactEndpoint returns endpoint in a form safe to interpolate into
// error messages and logs: when the URL parses, query strings and
// fragments are stripped (they frequently carry API keys such as
// ?subscription-key=...) and userinfo is masked via u.Redacted(). When
// the URL is unparseable, the raw value is dropped entirely rather than
// risk echoing configured credentials. This mirrors pkg/render's
// redactEndpoint so both surfaces redact identically.
func redactEndpoint(endpoint string) string {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u == nil {
		return "<unparseable endpoint URL>"
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.RawFragment = ""
	return u.Redacted()
}

// redactTransportError rewrites a *url.Error (which embeds the full
// request URL, including any query parameters or userinfo that could
// carry secrets) into its redacted form, so transport failures can be
// logged without ever echoing an endpoint's query string.
func redactTransportError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return fmt.Errorf("%s %s: %w", urlErr.Op, redactEndpoint(urlErr.URL), urlErr.Err)
	}
	return err
}
