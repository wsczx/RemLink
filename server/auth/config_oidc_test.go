package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
)

func encodeBase64URL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestSplitNonEmpty(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"   ", nil},
		{"a,b,c", []string{"a", "b", "c"}},
		{" a , b ,, c ", []string{"a", "b", "c"}},
		{"x,,", []string{"x"}},
	}
	for _, c := range cases {
		got := splitNonEmpty(c.in)
		if len(got) != len(c.want) {
			t.Fatalf("splitNonEmpty(%q) = %v, want %v", c.in, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("splitNonEmpty(%q)[%d] = %q, want %q", c.in, i, got[i], c.want[i])
			}
		}
	}
}

func TestCheckUserAllowed(t *testing.T) {
	cfg := &OIDCConfig{
		BlockedUsers:  "badguy",
		AllowedGroups: "vpn-users,admin",
	}

	// 拒绝名单命中
	if ok, _ := cfg.CheckUserAllowed("badguy", []string{"vpn-users"}); ok {
		t.Fatal("拒绝名单用户应被拒绝")
	}

	// 组白名单命中
	if ok, _ := cfg.CheckUserAllowed("alice", []string{"admin"}); !ok {
		t.Fatal("在允许组内的用户应放行")
	}

	// 组白名单未命中
	if ok, _ := cfg.CheckUserAllowed("bob", []string{"other"}); ok {
		t.Fatal("不在允许组内的用户应被拒绝")
	}

	// 无白名单限制时放行（仅拒绝名单生效）
	cfg2 := &OIDCConfig{BlockedUsers: "badguy"}
	if ok, _ := cfg2.CheckUserAllowed("alice", nil); !ok {
		t.Fatal("无允许组限制时应放行")
	}
}

func TestVerifyIDTokenClaims(t *testing.T) {
	doc := &oidcDiscovery{Issuer: "https://idp.example.com"}

	cfg := &OIDCConfig{
		IssuerURL: "https://idp.example.com",
		ClientID:  "my-client",
	}

	now := time.Now().Unix()
	good := jwt.MapClaims{"iss": "https://idp.example.com", "aud": "my-client", "exp": float64(now + 100)}
	if err := cfg.verifyIDTokenClaims(doc, good); err != nil {
		t.Fatalf("合法 claims 应校验通过: %v", err)
	}

	// iss 不匹配
	badIss := jwt.MapClaims{"iss": "https://evil.com", "aud": "my-client", "exp": float64(now + 100)}
	if err := cfg.verifyIDTokenClaims(doc, badIss); err == nil {
		t.Fatal("iss 不匹配应报错")
	}

	// aud 不匹配
	badAud := jwt.MapClaims{"iss": "https://idp.example.com", "aud": "other", "exp": float64(now + 100)}
	if err := cfg.verifyIDTokenClaims(doc, badAud); err == nil {
		t.Fatal("aud 不匹配应报错")
	}

	// aud 数组命中
	audArr := jwt.MapClaims{"iss": "https://idp.example.com", "aud": []any{"x", "my-client"}, "exp": float64(now + 100)}
	if err := cfg.verifyIDTokenClaims(doc, audArr); err != nil {
		t.Fatalf("aud 数组命中应校验通过: %v", err)
	}

	// 已过期
	expired := jwt.MapClaims{"iss": "https://idp.example.com", "aud": "my-client", "exp": float64(now - 100)}
	if err := cfg.verifyIDTokenClaims(doc, expired); err == nil {
		t.Fatal("已过期应报错")
	}
}

func TestJWKPublicKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	n := key.N.Bytes()
	e := []byte{0x01, 0x00, 0x01} // 65537

	k := jwk{
		KID: "test",
		Kty: "RSA",
		N:   encodeBase64URL(n),
		E:   encodeBase64URL(e),
	}
	pub, err := k.publicKey()
	if err != nil {
		t.Fatalf("构造公钥失败: %v", err)
	}
	if pub.E != 65537 {
		t.Fatalf("公钥 e 错误: %d", pub.E)
	}
	if pub.N.Cmp(key.N) != 0 {
		t.Fatal("公钥 n 不匹配")
	}

	// 非 RSA 类型应报错
	if _, err := (jwk{Kty: "EC"}).publicKey(); err == nil {
		t.Fatal("非 RSA 类型应报错")
	}
}

type mockOIDCIdP struct {
	server   *httptest.Server
	issuer   string
	key      *rsa.PrivateKey
	kid      string
	username string
	groups   []string
	nonce    string // 授权请求中的 nonce，token 端点回显到 id_token
	tokenErr bool   // token 端点返回错误而非正常响应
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
			"issuer":                 m.issuer,
			"authorization_endpoint": m.serverURL("/auth"),
			"token_endpoint":         m.serverURL("/token"),
			"jwks_uri":               m.serverURL("/jwks"),
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if m.tokenErr {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		_ = r.ParseForm()
		// mock 校验 PKCE 参数存在
		if r.Form.Get("code_verifier") == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad_verifier"}`))
			return
		}
		idToken := m.signIDToken(t, jwt.MapClaims{
			"iss":                m.issuer,
			"aud":                "my-client",
			"exp":                time.Now().Add(time.Hour).Unix(),
			"nonce":              m.nonce,
			"preferred_username": m.username,
			"groups":             m.groups,
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at-xxx",
			"id_token":     idToken,
			"token_type":   "Bearer",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		pub := &m.key.PublicKey
		jwks := jwksDoc{Keys: []jwk{{
			KID: m.kid,
			Kty: "RSA",
			N:   encodeBase64URL(pub.N.Bytes()),
			E:   encodeBase64URL([]byte{0x01, 0x00, 0x01}),
		}}}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	})

	m.server = httptest.NewServer(mux)
	m.issuer = m.server.URL
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockOIDCIdP) serverURL(path string) string {
	return m.server.URL + path
}

func (m *mockOIDCIdP) signIDToken(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = m.kid
	signed, err := tok.SignedString(m.key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestVerifyIDToken_E2E(t *testing.T) {
	m := newMockOIDCIdP(t)
	cfg := &OIDCConfig{
		IssuerURL: m.issuer,
		ClientID:  "my-client",
	}

	// 先走一次完整授权码流程拿到 id_token
	ctx := context.Background()
	authURL, verifier, nonce, err := cfg.GetAuthURL(ctx, m.serverURL("/cb"), "state-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(authURL, "code_challenge=") {
		t.Fatal("授权 URL 应含 PKCE code_challenge")
	}
	if !strings.Contains(authURL, "nonce=") {
		t.Fatal("授权 URL 应含 nonce")
	}
	m.nonce = nonce
	tok, err := cfg.ExchangeToken(ctx, m.serverURL("/cb"), "code-1", verifier)
	if err != nil {
		t.Fatalf("ExchangeToken 失败: %v", err)
	}
	if tok.IDToken == "" {
		t.Fatal("应返回 id_token")
	}

	claims, err := cfg.VerifyIDToken(ctx, tok.IDToken, nonce)
	if err != nil {
		t.Fatalf("合法 id_token 验签应通过: %v", err)
	}
	if claims["preferred_username"] != "alice" {
		t.Fatalf("username 提取错误: %v", claims["preferred_username"])
	}
}

func TestVerifyIDToken_WrongAud(t *testing.T) {
	m := newMockOIDCIdP(t)
	cfg := &OIDCConfig{IssuerURL: m.issuer, ClientID: "wrong-client"}

	ctx := context.Background()
	_, verifier, nonce, _ := cfg.GetAuthURL(ctx, m.serverURL("/cb"), "s")
	m.nonce = nonce
	tok, err := cfg.ExchangeToken(ctx, m.serverURL("/cb"), "code", verifier)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.VerifyIDToken(ctx, tok.IDToken, nonce); err == nil {
		t.Fatal("client_id 不匹配应验签失败")
	}
}

func TestVerifyIDToken_UnsignedToken(t *testing.T) {
	m := newMockOIDCIdP(t)
	cfg := &OIDCConfig{IssuerURL: m.issuer, ClientID: "my-client"}

	// 用另一把私钥签一个 aud 正确的假 token
	evil, _ := rsa.GenerateKey(rand.Reader, 2048)
	bad := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": m.issuer, "aud": "my-client", "exp": time.Now().Add(time.Hour).Unix(),
	})
	bad.Header["kid"] = m.kid
	signed, err := bad.SignedString(evil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.VerifyIDToken(context.Background(), signed, "expected-nonce"); err == nil {
		t.Fatal("签名不匹配 JWKS 公钥应验签失败")
	}
}

func TestExchangeToken_Error(t *testing.T) {
	m := newMockOIDCIdP(t)
	m.tokenErr = true
	cfg := &OIDCConfig{IssuerURL: m.issuer, ClientID: "my-client"}

	if _, err := cfg.ExchangeToken(context.Background(), m.serverURL("/cb"), "bad", "verifier"); err == nil {
		t.Fatal("token 端点报错时应返回错误")
	}
}

func TestGetAuthURL_ScopeAndPKCE(t *testing.T) {
	m := newMockOIDCIdP(t)
	cfg := &OIDCConfig{
		IssuerURL: m.issuer,
		ClientID:  "my-client",
		Scopes:    "openid profile email",
	}
	authURL, verifier, _, err := cfg.GetAuthURL(context.Background(), m.serverURL("/cb"), "state-x")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	q := u.Query()
	if q.Get("scope") != "openid profile email" {
		t.Fatalf("scope 错误: %q", q.Get("scope"))
	}
	if q.Get("code_challenge") == "" {
		t.Fatal("应含 code_challenge")
	}
	if q.Get("code_challenge_method") != "S256" {
		t.Fatal("应声明 S256 挑战方法")
	}
	if q.Get("state") != "state-x" {
		t.Fatal("state 不匹配")
	}
	if verifier == "" {
		t.Fatal("应返回 code_verifier")
	}
}

func TestFetchJWKSCachedSingleflight(t *testing.T) {
	var mu sync.Mutex
	fetches := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetches++
		mu.Unlock()
		time.Sleep(50 * time.Millisecond) // 放大窗口，确保并发请求重叠
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[{"kty":"RSA","kid":"k1","n":"AQAB","e":"AQAB"}]}`))
	}))
	defer srv.Close()

	uri := srv.URL + "/jwks-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	jwksCache.Delete(uri)

	const n = 10
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := fetchJWKSCached(context.Background(), uri)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("并发拉取失败: %v", err)
		}
	}

	mu.Lock()
	got := fetches
	mu.Unlock()
	if got != 1 {
		t.Fatalf("singleflight 应只抓取 1 次，实际 %d 次", got)
	}

	// 命中缓存：后续请求不再抓取
	if _, err := fetchJWKSCached(context.Background(), uri); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	got = fetches
	mu.Unlock()
	if got != 1 {
		t.Fatalf("缓存命中不应再抓取，实际 %d 次", got)
	}
}

func TestVerifyIDToken_EmptyNonce(t *testing.T) {
	m := newMockOIDCIdP(t)
	cfg := &OIDCConfig{
		IssuerURL: m.issuer,
		ClientID:  "my-client",
	}
	ctx := context.Background()
	_, verifier, nonce, err := cfg.GetAuthURL(ctx, m.serverURL("/cb"), "state-1")
	if err != nil {
		t.Fatal(err)
	}
	m.nonce = nonce
	tok, err := cfg.ExchangeToken(ctx, m.serverURL("/cb"), "code-1", verifier)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.VerifyIDToken(ctx, tok.IDToken, ""); err == nil {
		t.Fatal("缺少 nonce 参数应报错")
	}
}
