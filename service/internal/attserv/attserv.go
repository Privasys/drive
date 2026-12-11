// Package attserv says which attestation servers verify a peer's quote.
//
// Privasys's attestation server is always asked, with the token the control
// plane hands this app. When the control plane names a server of its own and
// that is another server, it is asked as well, without that token (a token is
// sent to the server it is for, and no other). Every server asked must
// confirm the quote; the RA-TLS client refuses the connection otherwise.
package attserv

import (
	"net/url"
	"strings"

	ratls "enclave-os-mini/clients/go/ratls"
)

// Verification returns the servers for one verification: Privasys's with
// token, plus named when it is another server. named may be empty.
func Verification(named, token string) ratls.QuoteVerification {
	q := ratls.QuoteVerification{Base: ratls.PrivasysServers(ratls.StaticToken(token))}
	if named = strings.TrimSpace(named); named != "" && !sameOrigin(named, ratls.PrivasysAttestationServer) {
		q.AddExtra(ratls.AttestationServer{URL: named})
	}
	return q
}

// sameOrigin reports whether a and b are the same server: scheme, host and
// port, with the default port for https left out. A path does not make
// another server, so "https://as.privasys.org" is Privasys's.
func sameOrigin(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && hostPort(ua) == hostPort(ub)
}

func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" || (strings.EqualFold(u.Scheme, "https") && port == "443") {
		return strings.ToLower(u.Hostname())
	}
	return strings.ToLower(u.Hostname()) + ":" + port
}
