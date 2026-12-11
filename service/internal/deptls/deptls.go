// Package deptls dials attested cross-enclave dependencies. It builds an
// *http.Client whose TLS leg speaks RA-TLS to a Privasys app host (the
// gateway splices the connection straight to the enclave when the RA-TLS
// ALPN marker is advertised) and completes the handshake only when the
// peer proves, by quote, that it IS the pinned dependency: measurement
// registers plus required OID values (code hash, app id), verified with
// the same certificate matcher the platform uses everywhere else. Any
// mismatch aborts the connection before a byte of application data is
// sent — fail closed.
package deptls

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	ratls "enclave-os-mini/clients/go/ratls"

	"github.com/Privasys/drive/service/internal/attserv"
)

// egressIdentity returns this container's manager-minted RA-TLS v2 client
// identity, presented on the dependency dial so a callee running ingress
// mutual RA-TLS can verify WHO is calling (app id + measurement) instead of
// trusting a bearer token. The identity carries no evidence; the manager
// quotes it per connection when the callee requires client evidence. Nil
// off platform (no manager to mint from), which leaves the dial server-auth
// only: a callee that does NOT require a client identity still accepts it,
// and one that DOES rejects the handshake, the correct fail-closed outcome.
// connect makes an attested connection. On the platform the container's
// manager makes it with the container's identity
// (EgressIdentity.ConnectCompat; the old flow only on a host before Enclave OS
// Virtual tdx-v0.2.157), so the container never holds the identity key, whose
// evidence binds the key and not the certificate's app id and code hash. Off
// platform it is server-auth only.
func connect(id *ratls.EgressIdentity, host string, port int, opts *ratls.Options) (*ratls.Client, error) {
	if id != nil {
		return id.ConnectCompat(host, port, opts)
	}
	return ratls.Connect(host, port, opts)
}

func egressIdentity() *ratls.EgressIdentity {
	mgrURL := os.Getenv("PRIVASYS_MANAGER_URL")
	if mgrURL == "" {
		return nil
	}
	return ratls.NewEgressIdentity(mgrURL, os.Getenv("PRIVASYS_CONTAINER_TOKEN"))
}

// CredentialSource supplies the attestation-server endpoint and a
// currently-valid verification token for remote quote verification.
// Called at dial time so a long-lived client always verifies with fresh
// credentials (attestation tokens expire in minutes).
type CredentialSource func(ctx context.Context) (attestationServer, token string, err error)

// ParseDependencySet decodes the canonical dependency-set JSON (the
// exact object the control plane stores and returns on the app record).
// It rejects an empty set: a pinned dialler with nothing pinned would
// be indistinguishable from a typo.
func ParseDependencySet(raw string) (ratls.DependencySet, error) {
	var set ratls.DependencySet
	if err := unmarshalStrict(raw, &set); err != nil {
		return set, fmt.Errorf("dependency set is not valid JSON: %w", err)
	}
	if len(set.Entries) == 0 {
		return set, errors.New("dependency set declares no entries")
	}
	for _, e := range set.Entries {
		if e.AppID == "" {
			return set, errors.New("dependency entry missing app_id")
		}
		if len(e.Measurements) == 0 {
			return set, fmt.Errorf("dependency %s pins no measurement", e.AppID)
		}
	}
	return set, nil
}

// NewHTTPClient returns an *http.Client restricted to pinned attested
// dependencies. Every connection handshakes RA-TLS, verifies the peer's
// quote against the attestation server, and matches the certificate
// against the pinned set; web-PKI verification is intentionally
// replaced, not supplemented (the peer's authority IS its quote).
// allowDebugImages permits dev-profile enclave images and must stay
// false in production.
func NewHTTPClient(set ratls.DependencySet, creds CredentialSource, allowDebugImages bool) *http.Client {
	// Built once and reused across connections; nil off platform
	// (server-auth-only dial).
	id := egressIdentity()
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			host, portStr = addr, "443"
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("deptls: port %q: %w", portStr, err)
		}
		server, token, err := creds(ctx)
		if err != nil {
			return nil, fmt.Errorf("deptls: attestation credentials: %w", err)
		}
		// Challenge mode (the default): the peer's evidence is requested after
		// the handshake and bound to this connection's exporter value, so a
		// replayed quote cannot pass. Connect advertises the RA-TLS ALPN marker
		// that routes the gateway onto the splice path (pure L4 to the enclave)
		// and http/1.1 for the transport below.
		opts := &ratls.Options{
			ServerName: host,
			Timeout:    15 * time.Second,
		}
		// Mutual leg: on the platform the manager makes the connection with
		// our identity, quoted for it when the callee requires it (ingress
		// mutual RA-TLS).
		cli, err := connect(id, host, port, opts)
		if err != nil {
			return nil, fmt.Errorf("deptls: %w", err)
		}
		// Verify before the connection carries any application data: any
		// failure closes it here, so nothing is ever sent to an unverified
		// peer. Web PKI is intentionally replaced (the peer's authority IS its
		// quote); the Privasys intermediate signs the leaf.
		info, err := cli.VerifyCertificate(&ratls.VerificationPolicy{
			TEE:               ratls.TeeTypeTDX,
			QuoteVerification: attserv.Verification(server, token),
			AllowDebugImages:  allowDebugImages,
		})
		if err != nil {
			cli.Close()
			return nil, fmt.Errorf("deptls: peer attestation failed: %w", err)
		}
		if err := matchPinned(info, set); err != nil {
			cli.Close()
			return nil, err
		}
		return cli.NetConn(), nil
	}
	// Verified connections are pooled (verify once per channel) and retired
	// inside the peer's verdict window, or on its lapsed-verdict refusal
	// (verdict.go).
	return &http.Client{
		Transport: newVerdictTransport(&http.Transport{
			DialTLSContext:      dial,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     60 * time.Second,
		}),
		Timeout: 120 * time.Second,
	}
}

// matchPinned enforces the pin against a verified peer certificate.
// A peer that advertises the app-id OID (4.1) goes through the ordinary
// top-level gate (entry selected by the peer's app id). A standing
// workload certificate without an app id carries only the other workload OIDs,
// so with a single pinned entry the entry is selected by construction —
// this client dials exactly one dependency — and matched in full
// (measurements + required OIDs). Multiple entries without a peer
// app id cannot be disambiguated and fail closed.
func matchPinned(info ratls.CertInfo, set ratls.DependencySet) error {
	if ratls.AppIDFromCert(info) != "" {
		return ratls.VerifyPeerIsDependency(info, ratls.TeeTypeTDX, set)
	}
	if len(set.Entries) != 1 {
		return errors.New("deptls: peer certificate carries no app id and the pin is not a single entry (fail closed)")
	}
	return ratls.MatchDependency(info, ratls.TeeTypeTDX, set.Entries[0])
}

// NewIdentityHTTPClient returns an *http.Client for ONE app named by the
// control plane's resolve endpoint rather than by a declared dependency:
// the peer's quote is verified against the attestation server as for a
// pinned dependency, and its leaf must then carry exactly the app id and
// the image digest the control plane records for that app. No measurement
// register is pinned: the quote's validity is the attestation server's
// verdict, and the identity is the control plane's. This is what lets Drive
// reach whichever app holds a folder for the holder (the holder's window,
// enclave OS `/__privasys/v1/holders/files`) without a declaration per app.
func NewIdentityHTTPClient(appIDHex, imageDigestHex string, creds CredentialSource, allowDebugImages bool) *http.Client {
	id := egressIdentity()
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			host, portStr = addr, "443"
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("deptls: port %q: %w", portStr, err)
		}
		server, token, err := creds(ctx)
		if err != nil {
			return nil, fmt.Errorf("deptls: attestation credentials: %w", err)
		}
		opts := &ratls.Options{ServerName: host, Timeout: 15 * time.Second}
		cli, err := connect(id, host, port, opts)
		if err != nil {
			return nil, fmt.Errorf("deptls: %w", err)
		}
		info, err := cli.VerifyCertificate(&ratls.VerificationPolicy{
			TEE:               ratls.TeeTypeTDX,
			QuoteVerification: attserv.Verification(server, token),
			AllowDebugImages:  allowDebugImages,
		})
		if err != nil {
			cli.Close()
			return nil, fmt.Errorf("deptls: peer attestation failed: %w", err)
		}
		if err := matchIdentity(info, appIDHex, imageDigestHex); err != nil {
			cli.Close()
			return nil, err
		}
		return cli.NetConn(), nil
	}
	return &http.Client{
		Transport: newVerdictTransport(&http.Transport{
			DialTLSContext:      dial,
			MaxIdleConnsPerHost: 2,
			IdleConnTimeout:     60 * time.Second,
		}),
		Timeout: 60 * time.Second,
	}
}

// matchIdentity requires the verified leaf to name the app (OID 4.1) and the
// deployed image (OID 4.2) the control plane resolved.
func matchIdentity(info ratls.CertInfo, appIDHex, imageDigestHex string) error {
	if got := ratls.AppIDFromCert(info); got == "" || !strings.EqualFold(got, appIDHex) {
		return fmt.Errorf("deptls: peer is app %q, not %q (fail closed)", got, appIDHex)
	}
	for _, o := range info.CustomOids {
		if o.OID == ratls.OidWorkloadCodeHash {
			if got := hex.EncodeToString(o.Value); strings.EqualFold(got, imageDigestHex) {
				return nil
			}
			return fmt.Errorf("deptls: peer runs image %s, the control plane resolves %s (fail closed)", hex.EncodeToString(o.Value)[:16], imageDigestHex[:16])
		}
	}
	return errors.New("deptls: peer certificate carries no image digest (fail closed)")
}
