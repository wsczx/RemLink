package handler

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
)

func (h *SSOHandler) OIDCAuthCallback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	if state == "" || code == "" {
		SAMLError(w, fmt.Errorf("OIDC 回调缺少 state 或 code"))
		return
	}

	pending, groupname, ok := h.verifySAMLPending(w, r, state)
	if !ok {
		return
	}

	cfg, err := h.svc.OidcConfig(groupname)
	if err != nil {
		base.Error("OIDC 读取配置失败:", err)
		SAMLError(w, fmt.Errorf("读取 OIDC 配置失败"))
		return
	}

	redirectURI := fmt.Sprintf("%s/OIDCAuth/callback", getServerAddr(r))
	if cfg.RedirectURL != "" {
		redirectURI = cfg.RedirectURL
	}

	verifier, nonce := "", ""
	if pending.Ctx.SSO != nil {
		verifier = pending.Ctx.SSO.CodeVerifier
		nonce = pending.Ctx.SSO.Nonce
	}
	userID, err := oidcExchangeUser(r.Context(), &cfg.OIDCConfig, redirectURI, code, verifier, nonce)
	if err != nil {
		base.Error("OIDC 认证失败:", err)
		SAMLError(w, fmt.Errorf("OIDC 认证失败"))
		return
	}

	h.finishSAMLOAuth(w, r, state, "oidc", userID, pending)
}

// 原生回调与 WebAuth 子会话共用，保证两种入口行为一致
func oidcExchangeUser(ctx context.Context, cfg *auth.OIDCConfig, redirectURI, code, codeVerifier, nonce string) (string, error) {
	if code == "" {
		return "", fmt.Errorf("OIDC 回调缺少 code")
	}
	tok, err := cfg.ExchangeToken(ctx, redirectURI, code, codeVerifier)
	if err != nil {
		return "", fmt.Errorf("换取 token 失败: %w", err)
	}
	if tok.IDToken == "" {
		return "", fmt.Errorf("OIDC 未返回 id_token")
	}

	claims, err := cfg.VerifyIDToken(ctx, tok.IDToken, nonce)
	if err != nil {
		return "", fmt.Errorf("校验 id_token 失败: %w", err)
	}

	usernameClaim := strings.TrimSpace(cfg.UsernameClaim)
	if usernameClaim == "" {
		usernameClaim = "sub"
	}
	rawUser, ok := claims[usernameClaim]
	if !ok {
		return "", fmt.Errorf("id_token 中缺少用户名声明 %q", usernameClaim)
	}
	userID, _ := rawUser.(string)
	if strings.TrimSpace(userID) == "" {
		return "", fmt.Errorf("OIDC 用户名为空")
	}

	groups := extractStringSlice(claims[cfg.GroupsClaim])
	if allowed, reason := cfg.CheckUserAllowed(userID, groups); !allowed {
		return "", fmt.Errorf("用户被拒绝登录: %s", reason)
	}
	return userID, nil
}

func extractStringSlice(v any) []string {
	switch t := v.(type) {
	case string:
		if strings.TrimSpace(t) == "" {
			return nil
		}
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return t
	}
	return nil
}
