package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/wsczx/remlink/auth"
)

type mockOIDCIdP struct {
	server   *httptest.Server
	issuer   string
	key      *rsa.PrivateKey
	kid      string
	username string
	groups   []string
	nonce    string
}

func newMockOIDCIdP(t *testing.T) *mockOIDCIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockOIDCIdP{key: key, kid: "kid-1", username: "alice", groups: []string{"vpn-users"}}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":         m.issuer,
			"token_endpoint": m.serverURL("/token"),
			"jwks_uri":       m.serverURL("/jwks"),
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("code_verifier") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		idToken := m.sign(t, jwt.MapClaims{
			"iss":                m.issuer,
			"aud":                "my-client",
			"exp":                time.Now().Add(time.Hour).Unix(),
			"nonce":              m.nonce,
			"preferred_username": m.username,
			"groups":             m.groups,
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at",
			"id_token":     idToken,
			"token_type":   "Bearer",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		pub := &m.key.PublicKey
		jwks := map[string]any{"keys": []any{map[string]any{
			"kid": m.kid, "kty": "RSA",
			"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString([]byte{0x01, 0x00, 0x01}),
		}}}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	})

	m.server = httptest.NewServer(mux)
	m.issuer = m.server.URL
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockOIDCIdP) serverURL(p string) string { return m.server.URL + p }

func (m *mockOIDCIdP) sign(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = m.kid
	s, err := tok.SignedString(m.key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (m *mockOIDCIdP) newCfg(t *testing.T) *auth.OIDCConfig {
	t.Helper()
	cfg := auth.OIDCConfig{
		IssuerURL:     m.issuer,
		ClientID:      "my-client",
		UsernameClaim: "preferred_username",
		GroupsClaim:   "groups",
	}
	return &cfg
}

func TestOIDCExchangeUser_Success(t *testing.T) {
	m := newMockOIDCIdP(t)
	m.nonce = "test-nonce"
	cfg := m.newCfg(t)
	user, err := oidcExchangeUser(context.Background(), cfg, m.serverURL("/cb"), "code", "verifier", "test-nonce")
	if err != nil {
		t.Fatalf("应成功: %v", err)
	}
	if user != "alice" {
		t.Fatalf("用户名应为 alice，got %q", user)
	}
}

func TestOIDCExchangeUser_BlockedUser(t *testing.T) {
	m := newMockOIDCIdP(t)
	m.nonce = "test-nonce"
	cfg := m.newCfg(t)
	cfg.BlockedUsers = "alice"
	if _, err := oidcExchangeUser(context.Background(), cfg, m.serverURL("/cb"), "code", "verifier", "test-nonce"); err == nil {
		t.Fatal("被拒用户应失败")
	}
}

func TestOIDCExchangeUser_AllowedGroups(t *testing.T) {
	m := newMockOIDCIdP(t)
	m.nonce = "test-nonce"
	cfg := m.newCfg(t)
	cfg.AllowedGroups = "vpn-users"
	if _, err := oidcExchangeUser(context.Background(), cfg, m.serverURL("/cb"), "code", "verifier", "test-nonce"); err != nil {
		t.Fatalf("在允许组内应放行: %v", err)
	}

	cfg2 := m.newCfg(t)
	cfg2.AllowedGroups = "other-group"
	if _, err := oidcExchangeUser(context.Background(), cfg2, m.serverURL("/cb"), "code", "verifier", "test-nonce"); err == nil {
		t.Fatal("不在允许组内应拒绝")
	}
}

func TestOIDCExchangeUser_BadSignature(t *testing.T) {
	m := newMockOIDCIdP(t)
	m.nonce = "test-nonce"
	// discovery + token 仍用原 key 签，但 jwks 返回另一把公钥，导致验签失败
	badKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": m.issuer, "token_endpoint": m.serverURL("/token"), "jwks_uri": m.serverURL("/jwks"),
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		idToken := m.sign(t, jwt.MapClaims{
			"iss": m.issuer, "aud": "my-client", "exp": time.Now().Add(time.Hour).Unix(),
			"nonce": m.nonce, "preferred_username": "alice", "groups": []string{"vpn-users"},
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "id_token": idToken})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		pub := &badKey.PublicKey
		jwks := map[string]any{"keys": []any{map[string]any{
			"kid": m.kid, "kty": "RSA",
			"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString([]byte{0x01, 0x00, 0x01}),
		}}}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	})
	m.server.Config.Handler = mux

	cfg := m.newCfg(t)
	if _, err := oidcExchangeUser(context.Background(), cfg, m.serverURL("/cb"), "code", "verifier", "test-nonce"); err == nil {
		t.Fatal("公钥与签名不匹配应拒绝")
	}
}
