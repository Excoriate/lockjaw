// Package browser opens a validated source link only on an explicit keypress.
package browser

import (
	"errors"
	"net/url"
	"strings"
)

var errOpen = errors.New("could not open the browser")

// Open accepts only Lockjaw's supported HTTPS destinations. Never forward a
// report string to a shell, a configurable opener or an arbitrary protocol.
func Open(address string) error {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.User != nil || (u.Host != "dev.azure.com" && u.Host != "github.com") || !strings.HasPrefix(u.Path, "/") || strings.ContainsAny(address, "\\\r\n\t") {
		return errors.New("no trusted source link")
	}
	return launch(address)
}
