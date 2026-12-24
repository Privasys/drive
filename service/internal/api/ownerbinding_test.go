package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/drive/service/internal/config"
	"github.com/Privasys/drive/service/internal/oidc"
	"github.com/Privasys/drive/service/internal/store"
)

func newJTI() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// bindingClaims is a statement privasys.id would make for appSub's account.
func bindingClaims(issuer, appSub, account string) map[string]any {
	return map[string]any{
		"iss": issuer, "aud": OwnerBindingAudience(testAppHex), "purpose": ownerBindingPurpose,
		"app_sub": appSub, "account": account, "jti": newJTI(),
		"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
	}
}

func withClaim(c map[string]any, k string, v any) map[string]any {
	out := map[string]any{}
	for kk, vv := range c {
		out[kk] = vv
	}
	if v == nil {
		delete(out, k)
	} else {
		out[k] = v
	}
	return out
}

// After the switch, a Drive with no recorded key owner sets up its key with
// privasys.id's owner binding for the signed-in subject, taken once; nothing
// else stands in for it.
func TestOwnerBindingSetsUpAKeyAfterTheSwitch(t *testing.T) {
	idp := newTestIdP(t)
	fake := newPlantedMEKs()
	var srv *Server
	ts := newFullServer(t, func(s *Server) { s.MEKs = fake; srv = s })
	srv.OwnerBindings = oidc.NewJWKSVerifier(idp.URL, OwnerBindingAudience(testAppHex)).WithStatement(OwnerBindingType)
	cfg := config.Config{}
	if cur := srv.CurrentConfig(); cur != nil {
		cfg = *cur
	}
	cfg.OwnSubjects = true
	srv.InstallConfig(&cfg)
	ctx := context.Background()

	const driveAuth = "Bearer dev:drive-9:someone@example.org"
	_, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant", driveAuth, "")
	var tenant struct{ ID string }
	_ = json.Unmarshal(body, &tenant)
	stmt := func(header, claims map[string]any) string {
		h := map[string]any{"typ": OwnerBindingType}
		for k, v := range header {
			h[k] = v
		}
		return idp.mint(t, h, claims)
	}
	setUp := func(binding string) (int, string) {
		b := provisionBody(user1Handle)
		b = strings.TrimSuffix(b, "}") + fmt.Sprintf(`,"owner_binding":%q}`, binding)
		resp, out := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", driveAuth, b)
		return resp.StatusCode, string(out)
	}
	good := bindingClaims(idp.URL, "drive-9", "user-1")
	for name, c := range map[string]struct {
		header map[string]any
		claims map[string]any
	}{
		"another app":         {nil, withClaim(good, "aud", "privasys-owner-binding:app:0123456789abcdef0123456789abcdef")},
		"the control plane's": {nil, withClaim(good, "aud", "privasys-owner-binding:control-plane")},
		"a sign-in header":    {map[string]any{"typ": "JWT"}, good},
		"expired":             {nil, withClaim(good, "exp", time.Now().Add(-time.Minute).Unix())},
		"someone else":        {nil, withClaim(good, "app_sub", "drive-10")},
		"another purpose":     {nil, withClaim(good, "purpose", "privasys-owner-binding/v0")},
		"with a sub":          {nil, withClaim(good, "sub", "drive-9")},
		"with a typ claim":    {nil, withClaim(good, "typ", "at+jwt")},
		"a bad jti":           {nil, withClaim(good, "jti", "x")},
		"no account":          {nil, withClaim(good, "account", nil)},
		"another issuer":      {nil, withClaim(good, "iss", "https://elsewhere.example")},
	} {
		if code, b := setUp(stmt(c.header, c.claims)); code < 400 {
			t.Errorf("%s: %d %s, want refused", name, code, b)
		}
		if acct, _ := srv.Store.OwnerAccountOf(ctx, tenant.ID); acct != "" {
			t.Fatalf("%s: recorded %q", name, acct)
		}
	}
	if len(fake.keys) != 0 {
		t.Fatalf("a key was created: %v", fake.keys)
	}

	statement := stmt(nil, good)
	if code, b := setUp(statement); code != http.StatusCreated {
		t.Fatalf("with the binding: %d %s, want 201", code, b)
	}
	if acct, _ := srv.Store.OwnerAccountOf(ctx, tenant.ID); acct != "user-1" {
		t.Fatalf("owner account %q, want user-1", acct)
	}
	// Taken once: its jti is spent.
	if err := srv.Store.UseOwnerBinding(ctx, good["jti"].(string)); !errors.Is(err, store.ErrOwnerBindingUsed) {
		t.Fatalf("the statement's jti is not spent: %v", err)
	}
}

// Drive's sign-in verifier never takes an owner binding for a sign-in, not
// even a copy re-headed as a JWT with an access token's typ claim.
func TestTheSignInVerifierRefusesAnOwnerBinding(t *testing.T) {
	idp := newTestIdP(t)
	signIn := oidc.NewJWKSVerifier(idp.URL, "privasys-drive,app:"+testAppHex).WithAccessTokens()
	claims := bindingClaims(idp.URL, "drive-9", "user-1")
	if _, err := signIn.Verify(context.Background(), idp.mint(t, map[string]any{"typ": OwnerBindingType}, claims)); err == nil {
		t.Fatal("the sign-in verifier took an owner binding")
	}
	if _, err := signIn.Verify(context.Background(), idp.mint(t, map[string]any{"typ": "JWT"}, withClaim(claims, "typ", "at+jwt"))); err == nil {
		t.Fatal("the sign-in verifier took a re-headed owner binding")
	}
	// The binding verifier, for its part, takes no sign-in token.
	binding := oidc.NewJWKSVerifier(idp.URL, OwnerBindingAudience(testAppHex)).WithStatement(OwnerBindingType)
	access := map[string]any{"iss": idp.URL, "aud": "privasys-drive", "sub": "drive-9", "typ": "at+jwt", "exp": time.Now().Add(time.Minute).Unix()}
	if _, err := binding.Verify(context.Background(), idp.mint(t, map[string]any{"typ": "JWT"}, access)); err == nil {
		t.Fatal("the binding verifier took an access token")
	}
}
