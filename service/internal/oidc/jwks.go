package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// JWKSVerifier validates platform OIDC bearer tokens offline via JWKS
// discovery, so a request is authorised without the enclave ever
// contacting the platform with the payload. Verification is deliberately
// stdlib-only (mirrors the enclave manager's verifier and the
// confidential-ai handler): the same issuer, `roles` claim, and
// signature algorithms (RS*, ES*). Only the (cached) JWKS is fetched.
type JWKSVerifier struct {
	issuer   string
	audience string // required aud list (comma-separated); empty skips the check
	// enforce refuses a token outside audience; false only logs it (the
	// log-only step before enforcing a list on a running instance).
	enforce bool
	audMu   sync.RWMutex
	seenAud map[string]bool // audiences already logged in log-only mode
	typ     string          // required JOSE typ (WithType); also demands ES256 and exp
	// access accepts only access tokens (WithAccessTokens).
	access bool
	// statement accepts a token with no sub (WithStatement).
	statement bool
	// defaultAudience is what SetAudience("") restores: the list given at
	// construction, enforced.
	defaultAudience string

	client *http.Client

	mu        sync.RWMutex
	keys      map[string]*jwk
	fetchedAt time.Time
}

// NewJWKSVerifier returns a verifier for tokens issued by issuer.
// audience may be empty to skip the aud check.
func NewJWKSVerifier(issuer, audience string) *JWKSVerifier {
	return &JWKSVerifier{
		issuer:          strings.TrimRight(issuer, "/"),
		audience:        audience,
		defaultAudience: audience,
		enforce:         audience != "",
		client:          &http.Client{Timeout: 10 * time.Second},
		keys:            map[string]*jwk{},
	}
}

// WithType returns a verifier that also requires the JOSE header typ, an
// ES256 signature and an exp claim: for a purpose-made IdP token, such as a
// wallet form answer, that must never pass for anything else.
func (v *JWKSVerifier) WithType(typ string) *JWKSVerifier {
	v.typ = typ
	return v
}

// WithStatement is WithType for a purpose-made IdP statement that names no
// subject (an owner binding): Verify then returns it with an empty Sub, and
// the caller reads its claims.
func (v *JWKSVerifier) WithStatement(typ string) *JWKSVerifier {
	v.typ = typ
	v.statement = true
	return v
}

// Verify validates the token's signature, issuer, audience and expiry.
func (v *JWKSVerifier) Verify(ctx context.Context, token string) (*Identity, error) {
	parts := strings.SplitN(token, ".", 3)
	if len(parts) != 3 {
		return nil, errors.New("oidc: malformed token")
	}

	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("oidc: header decode: %w", err)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("oidc: header parse: %w", err)
	}

	if v.access && header.Typ != "" && header.Typ != "JWT" {
		return nil, fmt.Errorf("oidc: token type %q is not an access token", header.Typ)
	}
	if v.typ != "" && (header.Typ != v.typ || header.Alg != "ES256") {
		return nil, fmt.Errorf("oidc: token type %q/%s, want %q/ES256", header.Typ, header.Alg, v.typ)
	}

	key, err := v.signingKey(ctx, header.Kid, header.Alg)
	if err != nil {
		return nil, fmt.Errorf("oidc: jwks lookup: %w", err)
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("oidc: sig decode: %w", err)
	}
	if err := jwkVerify(header.Alg, key, signingInput, sig); err != nil {
		return nil, fmt.Errorf("oidc: signature: %w", err)
	}

	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("oidc: claims decode: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		return nil, fmt.Errorf("oidc: claims parse: %w", err)
	}

	if v.access {
		// The IdP's own rule for an access token (VerifyAccessToken): the
		// typ claim at+jwt, and never an operation-bound approval. Every
		// other statement its key signs (spend tokens, approvals, grants,
		// disclosures, form answers) is refused here.
		if typ, _ := claims["typ"].(string); typ != "at+jwt" {
			return nil, errors.New("oidc: not an access token")
		}
		if _, ok := claims["vault_op"]; ok {
			return nil, errors.New("oidc: an operation-bound token is not a bearer")
		}
	}
	if iss, _ := claims["iss"].(string); iss != v.issuer {
		return nil, fmt.Errorf("oidc: issuer %q != %q", iss, v.issuer)
	}
	v.audMu.RLock()
	audience, enforce := v.audience, v.enforce
	v.audMu.RUnlock()
	if audience != "" && !checkAnyAudience(claims, audience) {
		if enforce {
			return nil, fmt.Errorf("oidc: audience missing %q", audience)
		}
		v.logUnlisted(claims)
	}
	if exp, ok := claims["exp"].(float64); ok {
		if time.Now().Unix() > int64(exp) {
			return nil, errors.New("oidc: token expired")
		}
	} else if v.typ != "" {
		return nil, errors.New("oidc: token has no exp")
	}

	id := &Identity{Issuer: v.issuer, Audience: audience, Roles: rolesClaim(claims), Claims: claims}
	id.Sub, _ = claims["sub"].(string)
	id.Email, _ = claims["email"].(string)
	id.SID, _ = claims["sid"].(string)
	if id.Sub == "" && !v.statement {
		return nil, errors.New("oidc: token has no sub")
	}
	return id, nil
}

// rolesClaim extracts a string list from the `roles` claim (array form)
// and Keycloak's realm_access.roles, matching the manager's checkRole.
func rolesClaim(claims map[string]any) []string {
	var out []string
	if arr, ok := claims["roles"].([]any); ok {
		for _, r := range arr {
			if s, ok := r.(string); ok {
				out = append(out, s)
			}
		}
	}
	if ra, ok := claims["realm_access"].(map[string]any); ok {
		if arr, ok := ra["roles"].([]any); ok {
			for _, r := range arr {
				if s, ok := r.(string); ok {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

// checkAnyAudience accepts a token addressed to any of a comma-separated
// list. Drive takes two while it moves from the platform audience to its own
// (per-app subjects): tokens its sign-in issued before, and after.
func checkAnyAudience(claims map[string]any, expected string) bool {
	for _, aud := range strings.Split(expected, ",") {
		if aud = strings.TrimSpace(aud); aud != "" && checkAudience(claims, aud) {
			return true
		}
	}
	return false
}

func checkAudience(claims map[string]any, expected string) bool {
	switch aud := claims["aud"].(type) {
	case string:
		return aud == expected
	case []any:
		for _, a := range aud {
			if s, ok := a.(string); ok && s == expected {
				return true
			}
		}
	}
	return false
}

// --- JWKS ---

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (v *JWKSVerifier) signingKey(ctx context.Context, kid, alg string) (*jwk, error) {
	v.mu.RLock()
	if len(v.keys) > 0 && time.Since(v.fetchedAt) < 5*time.Minute {
		if k, ok := v.keys[kid]; ok {
			v.mu.RUnlock()
			return k, nil
		}
	}
	v.mu.RUnlock()

	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.keys) > 0 && time.Since(v.fetchedAt) < 5*time.Minute {
		if k, ok := v.keys[kid]; ok {
			return k, nil
		}
	}

	jwksURL, err := v.discoverJWKS(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := v.fetchJWKS(ctx, jwksURL)
	if err != nil {
		return nil, err
	}
	v.keys = keys
	v.fetchedAt = time.Now()

	if k, ok := keys[kid]; ok {
		return k, nil
	}
	if kid == "" {
		for _, k := range keys {
			if k.Alg == alg || (k.Use == "sig" && k.Alg == "") {
				return k, nil
			}
		}
	}
	return nil, fmt.Errorf("key %q not in JWKS", kid)
}

func (v *JWKSVerifier) discoverJWKS(ctx context.Context) (string, error) {
	url := v.issuer + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("discovery status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	var disc struct {
		JwksURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(body, &disc); err != nil {
		return "", fmt.Errorf("discovery parse: %w", err)
	}
	if disc.JwksURI == "" {
		return "", errors.New("discovery: no jwks_uri")
	}
	return disc.JwksURI, nil
}

func (v *JWKSVerifier) fetchJWKS(ctx context.Context, uri string) (map[string]*jwk, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("jwks fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("jwks parse: %w", err)
	}
	keys := make(map[string]*jwk, len(doc.Keys))
	for i := range doc.Keys {
		k := doc.Keys[i]
		keys[k.Kid] = &k
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks empty")
	}
	return keys, nil
}

// --- signature verification ---

func jwkVerify(alg string, key *jwk, signingInput, sig []byte) error {
	switch {
	case strings.HasPrefix(alg, "RS"):
		return jwkVerifyRSA(alg, key, signingInput, sig)
	case strings.HasPrefix(alg, "ES"):
		return jwkVerifyEC(key, signingInput, sig)
	default:
		return fmt.Errorf("unsupported alg %q", alg)
	}
}

func jwkVerifyRSA(alg string, key *jwk, signingInput, sig []byte) error {
	if key.Kty != "RSA" {
		return fmt.Errorf("expected RSA key, got %s", key.Kty)
	}
	nb, err := base64.RawURLEncoding.DecodeString(key.N)
	if err != nil {
		return err
	}
	eb, err := base64.RawURLEncoding.DecodeString(key.E)
	if err != nil {
		return err
	}
	e := 0
	for _, b := range eb {
		e = e<<8 + int(b)
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}
	var h crypto.Hash
	switch alg {
	case "RS256":
		h = crypto.SHA256
	case "RS384":
		h = crypto.SHA384
	case "RS512":
		h = crypto.SHA512
	default:
		return fmt.Errorf("unsupported RSA alg %q", alg)
	}
	hh := h.New()
	hh.Write(signingInput)
	return rsa.VerifyPKCS1v15(pub, h, hh.Sum(nil), sig)
}

func jwkVerifyEC(key *jwk, signingInput, sig []byte) error {
	if key.Kty != "EC" {
		return fmt.Errorf("expected EC key, got %s", key.Kty)
	}
	xb, err := base64.RawURLEncoding.DecodeString(key.X)
	if err != nil {
		return err
	}
	yb, err := base64.RawURLEncoding.DecodeString(key.Y)
	if err != nil {
		return err
	}
	var curve elliptic.Curve
	var size int
	var hash func([]byte) []byte
	switch key.Crv {
	case "P-256":
		curve, size = elliptic.P256(), 32
		hash = func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }
	case "P-384":
		curve, size = elliptic.P384(), 48
		hash = func(b []byte) []byte { s := sha512.Sum384(b); return s[:] }
	default:
		return fmt.Errorf("unsupported curve %q", key.Crv)
	}
	if len(sig) != size*2 {
		return fmt.Errorf("EC sig wrong length %d, want %d", len(sig), size*2)
	}
	pub := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
	r := new(big.Int).SetBytes(sig[:size])
	s := new(big.Int).SetBytes(sig[size:])
	if !ecdsa.Verify(pub, hash(signingInput), r, s) {
		return errors.New("EC signature invalid")
	}
	return nil
}

// SetAudience sets the accepted audiences (a comma-separated list) at
// runtime, from the instance's configuration. enforce refuses a token
// outside the list; without it the token is accepted and its audience
// logged once, so a list can be checked against real traffic first. An
// empty list restores the list given at construction, enforced.
func (v *JWKSVerifier) SetAudience(audience string, enforce bool) {
	if strings.TrimSpace(audience) == "" {
		audience, enforce = v.defaultAudience, v.defaultAudience != ""
	}
	v.audMu.Lock()
	defer v.audMu.Unlock()
	v.audience, v.enforce = strings.TrimSpace(audience), enforce
	v.seenAud = nil
}

// logUnlisted logs, once per distinct value, the audience of a token that
// the log-only mode accepted outside the list.
func (v *JWKSVerifier) logUnlisted(claims map[string]any) {
	var auds []string
	switch a := claims["aud"].(type) {
	case string:
		auds = []string{a}
	case []any:
		for _, x := range a {
			if s, ok := x.(string); ok {
				auds = append(auds, s)
			}
		}
	}
	key := strings.Join(auds, ",")
	v.audMu.Lock()
	if v.seenAud == nil {
		v.seenAud = map[string]bool{}
	}
	seen := v.seenAud[key]
	v.seenAud[key] = true
	v.audMu.Unlock()
	if !seen {
		azp, _ := claims["azp"].(string)
		log.Printf("oidc: accepted a token outside the audience list (log-only): aud=%q azp=%q", key, azp)
	}
}

// WithAccessTokens returns a verifier that accepts only access tokens, as
// the IdP itself does (JOSE typ JWT or none, typ claim at+jwt, no vault_op).
func (v *JWKSVerifier) WithAccessTokens() *JWKSVerifier {
	v.access = true
	return v
}
