// OIDC Provider 配置类型及协议交互
package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"golang.org/x/sync/singleflight"
)

type OIDCConfig struct {
	IssuerURL     string `json:"issuer_url"`
	ClientID      string `json:"client_id"`
	ClientSecret  string `json:"client_secret"`
	RedirectURL   string `json:"redirect_url"`
	Scopes        string `json:"scopes"`
	UsernameClaim string `json:"username_claim"`
	GroupsClaim   string `json:"groups_claim"`
	AllowedGroups string `json:"allowed_groups"`
	BlockedUsers  string `json:"blocked_users"`
	UsePKCE       bool   `json:"use_pkce"`
}

func (c *OIDCConfig) Validate() error {
	if c.IssuerURL == "" {
		return fmt.Errorf("签发者地址不能为空")
	}
	if c.ClientID == "" {
		return fmt.Errorf("客户端 ID 不能为空")
	}
	if c.AllowedGroups != "" {
		for part := range strings.SplitSeq(c.AllowedGroups, ",") {
			if strings.TrimSpace(part) == "" {
				return fmt.Errorf("允许的组列表存在空值")
			}
		}
	}
	if c.BlockedUsers != "" {
		for part := range strings.SplitSeq(c.BlockedUsers, ",") {
			if strings.TrimSpace(part) == "" {
				return fmt.Errorf("拒绝的用户列表存在空值")
			}
		}
	}
	return nil
}

func (c *OIDCConfig) wellKnownURL() string {
	return strings.TrimRight(c.IssuerURL, "/") + "/.well-known/openid-configuration"
}

// 每次登录要构造授权地址、换 token、验签，共三次 discovery，故缓存
func (c *OIDCConfig) Discover(ctx context.Context) (*oidcDiscovery, error) {
	url := c.wellKnownURL()
	if v, ok := discoveryCache.Load(url); ok {
		if e, valid := v.(discoveryCacheEntry); valid && time.Now().Before(e.expires) {
			return e.doc, nil
		}
	}
	v, err, _ := discoveryGroup.Do(url, func() (any, error) {
		if cached, ok := discoveryCache.Load(url); ok {
			if e, valid := cached.(discoveryCacheEntry); valid && time.Now().Before(e.expires) {
				return e.doc, nil
			}
		}
		result, fetchErr := fetchWithSharedContext(ctx, func(fetchCtx context.Context) (any, error) {
			return fetchOIDCConfig(fetchCtx, url)
		})
		if fetchErr != nil {
			return nil, fetchErr
		}
		doc := result.(*oidcDiscovery)
		discoveryCache.Store(url, discoveryCacheEntry{doc: doc, expires: time.Now().Add(discoveryCacheTTL)})
		return doc, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*oidcDiscovery), nil
}

// codeVerifier 与 nonce 由调用方写入 SSO 状态，回调时分别用于换 token 与校验 id_token
func (c *OIDCConfig) GetAuthURL(ctx context.Context, redirectURI, state string) (authURL string, codeVerifier string, nonce string, err error) {
	doc, err := c.Discover(ctx)
	if err != nil {
		return "", "", "", fmt.Errorf("OIDC 发现端点失败: %w", err)
	}
	if doc.AuthorizationEndpoint == "" {
		return "", "", "", fmt.Errorf("IdP 未提供授权端点")
	}

	scopes := c.Scopes
	if strings.TrimSpace(scopes) == "" {
		scopes = "openid profile email"
	}

	verifier, err := randomPKCEVerifier()
	if err != nil {
		return "", "", "", fmt.Errorf("生成 PKCE 失败: %w", err)
	}
	nonce, err = randomPKCEVerifier()
	if err != nil {
		return "", "", "", fmt.Errorf("生成 nonce 失败: %w", err)
	}

	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", c.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", scopes)
	q.Set("state", state)
	q.Set("nonce", nonce)
	// 公共客户端或无 secret 时 PKCE 是唯一保护，必须开启
	if c.UsePKCE || c.ClientSecret == "" {
		q.Set("code_challenge", pkceChallenge(verifier))
		q.Set("code_challenge_method", "S256")
	}

	return doc.AuthorizationEndpoint + "?" + q.Encode(), verifier, nonce, nil
}

func (c *OIDCConfig) ExchangeToken(ctx context.Context, redirectURI, code, codeVerifier string) (*oidcTokenResponse, error) {
	doc, err := c.Discover(ctx)
	if err != nil {
		return nil, fmt.Errorf("OIDC 发现端点失败: %w", err)
	}
	if doc.TokenEndpoint == "" {
		return nil, fmt.Errorf("IdP 未提供 token 端点")
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", c.ClientID)
	if c.ClientSecret != "" {
		form.Set("client_secret", c.ClientSecret)
	} else if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}

	body := strings.NewReader(form.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 token 端点失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		buf, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("token 端点返回 %d: %s", resp.StatusCode, string(buf))
	}
	var tok oidcTokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		return nil, fmt.Errorf("解析 token 响应失败: %w", err)
	}
	return &tok, nil
}

func (c *OIDCConfig) ParseAllowedGroups() []string {
	return splitNonEmpty(c.AllowedGroups)
}

func (c *OIDCConfig) ParseBlockedUsers() []string {
	return splitNonEmpty(c.BlockedUsers)
}

func (c *OIDCConfig) CheckUserAllowed(username string, groups []string) (bool, string) {
	for _, b := range c.ParseBlockedUsers() {
		if b == username {
			return false, fmt.Sprintf("用户 %s 在拒绝名单中", username)
		}
	}
	allowed := c.ParseAllowedGroups()
	if len(allowed) == 0 {
		return true, ""
	}
	for _, g := range allowed {
		for _, ug := range groups {
			if g == ug {
				return true, ""
			}
		}
	}
	return false, fmt.Sprintf("用户 %s 不在允许登录的组中", username)
}

func randomPKCEVerifier() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type oidcDiscovery struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JwksURI               string `json:"jwks_uri"`
	Issuer                string `json:"issuer"`
}

type oidcTokenResponse struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

func fetchOIDCConfig(ctx context.Context, rawURL string) (*oidcDiscovery, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("discovery 端点返回 %d", resp.StatusCode)
	}
	var doc oidcDiscovery
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("解析 discovery 文档失败: %w", err)
	}
	return &doc, nil
}

func splitNonEmpty(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

type jwk struct {
	KID string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwksDoc struct {
	Keys []jwk `json:"keys"`
}

// 仅支持 RSA：主流 IdP 都用它签 id_token，ECC 暂不处理
func (k jwk) publicKey() (*rsa.PublicKey, error) {
	if k.Kty != "RSA" {
		return nil, fmt.Errorf("不支持的 JWK 类型 %q", k.Kty)
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, fmt.Errorf("解码 JWK n 失败: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, fmt.Errorf("解码 JWK e 失败: %w", err)
	}
	n := new(big.Int).SetBytes(nBytes)
	e := new(big.Int).SetBytes(eBytes)
	if n.Sign() <= 0 {
		return nil, fmt.Errorf("JWK n 无效")
	}
	if e.BitLen() > 32 || !e.IsInt64() {
		return nil, fmt.Errorf("JWK e 过大")
	}
	ei := int(e.Int64())
	if ei < 3 || ei%2 == 0 {
		return nil, fmt.Errorf("JWK e 无效")
	}
	return &rsa.PublicKey{N: n, E: ei}, nil
}

func (c *OIDCConfig) VerifyIDToken(ctx context.Context, idToken, expectedNonce string) (jwt.MapClaims, error) {
	doc, err := c.Discover(ctx)
	if err != nil {
		return nil, fmt.Errorf("OIDC 发现失败: %w", err)
	}
	if doc.JwksURI == "" {
		return nil, fmt.Errorf("IdP 未提供 JWKS 端点")
	}

	keyFunc, err := c.jwksKeyFunc(ctx, doc.JwksURI)
	if err != nil {
		return nil, err
	}

	parser := jwt.NewParser(jwt.WithValidMethods([]string{"RS256", "RS384", "RS512"}))
	token, err := parser.Parse(idToken, keyFunc)
	if err != nil {
		return nil, fmt.Errorf("解析 id_token 失败: %w", err)
	}
	if !token.Valid {
		return nil, fmt.Errorf("id_token 签名无效")
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("id_token claims 格式异常")
	}

	if err := c.verifyIDTokenClaims(doc, claims); err != nil {
		return nil, err
	}
	if expectedNonce == "" {
		return nil, fmt.Errorf("缺少 nonce 参数")
	}
	if claims["nonce"] != expectedNonce {
		return nil, fmt.Errorf("id_token nonce 不匹配")
	}
	return claims, nil
}

func (c *OIDCConfig) verifyIDTokenClaims(doc *oidcDiscovery, claims jwt.MapClaims) error {
	issuer := strings.TrimRight(c.IssuerURL, "/")
	if claims["iss"] != issuer && claims["iss"] != doc.Issuer {
		return fmt.Errorf("id_token iss 不匹配")
	}
	if aud, _ := claims["aud"].(string); aud != c.ClientID {
		// aud 可为数组（多 audience）
		if auds, ok := claims["aud"].([]any); !ok || len(auds) == 0 {
			return fmt.Errorf("id_token aud 不匹配")
		} else {
			matched := false
			for _, a := range auds {
				if s, _ := a.(string); s == c.ClientID {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("id_token aud 不匹配")
			}
		}
	}
	rawExp, ok := claims["exp"]
	if !ok {
		return fmt.Errorf("id_token 缺少 exp")
	}
	exp, ok := rawExp.(float64)
	if !ok || int64(exp) < time.Now().Unix() {
		return fmt.Errorf("id_token 已过期或 exp 格式异常")
	}
	return nil
}

func (c *OIDCConfig) jwksKeyFunc(ctx context.Context, jwksURI string) (jwt.Keyfunc, error) {
	keys, err := fetchJWKSCached(ctx, jwksURI)
	if err != nil {
		return nil, err
	}
	return func(token *jwt.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		alg, _ := token.Header["alg"].(string)
		for _, k := range keys {
			if k.KID != kid {
				continue
			}
			// 加密用途的 key 不能验签；use 空视为通用
			if k.Use == "enc" {
				continue
			}
			// JWK 声明了 alg 时必须与 token 一致
			if k.Alg != "" && k.Alg != alg {
				continue
			}
			pub, err := k.publicKey()
			if err != nil {
				return nil, err
			}
			return pub, nil
		}
		return nil, fmt.Errorf("JWKS 中找不到匹配 kid=%q 且可用于验签的密钥", kid)
	}, nil
}

func fetchJWKS(ctx context.Context, uri string) ([]jwk, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("拉取 JWKS 失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("JWKS 端点返回 %d", resp.StatusCode)
	}
	var doc jwksDoc
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("解析 JWKS 失败: %w", err)
	}
	if len(doc.Keys) == 0 {
		return nil, fmt.Errorf("JWKS 为空")
	}
	return doc.Keys, nil
}

type jwksCacheEntry struct {
	keys    []jwk
	expires time.Time
}

var (
	discoveryCache    sync.Map
	discoveryGroup    singleflight.Group
	discoveryCacheTTL = 5 * time.Minute
	jwksCache         sync.Map
	jwksGroup         singleflight.Group
	jwksCacheTTL      = 60 * time.Second
)

type discoveryCacheEntry struct {
	doc     *oidcDiscovery
	expires time.Time
}

const sharedFetchTimeout = 10 * time.Second

// 共享抓取不继承调用者取消，避免一个请求取消导致并发调用者全部失败
func fetchWithSharedContext(ctx context.Context, fetch func(context.Context) (any, error)) (any, error) {
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sharedFetchTimeout)
	defer cancel()
	return fetch(fetchCtx)
}

func fetchJWKSCached(ctx context.Context, uri string) ([]jwk, error) {
	if v, ok := jwksCache.Load(uri); ok {
		if e, valid := v.(jwksCacheEntry); valid && time.Now().Before(e.expires) {
			return e.keys, nil
		}
	}
	v, err, _ := jwksGroup.Do(uri, func() (any, error) {
		if cached, ok := jwksCache.Load(uri); ok {
			if e, valid := cached.(jwksCacheEntry); valid && time.Now().Before(e.expires) {
				return e.keys, nil
			}
		}
		result, fetchErr := fetchWithSharedContext(ctx, func(fetchCtx context.Context) (any, error) {
			return fetchJWKS(fetchCtx, uri)
		})
		if fetchErr != nil {
			return nil, fetchErr
		}
		keys := result.([]jwk)
		jwksCache.Store(uri, jwksCacheEntry{keys: keys, expires: time.Now().Add(jwksCacheTTL)})
		return keys, nil
	})
	if err != nil {
		return nil, err
	}
	return v.([]jwk), nil
}
