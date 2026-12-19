package auth

import "testing"

func TestOIDCAuth_Authenticate(t *testing.T) {
	a := &OIDCAuth{}

	ctx := &Context{SSO: &SSOState{UserID: "alice"}}
	res, err := a.Authenticate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res != StepPass {
		t.Fatalf("已认证应放行，got %v", res)
	}
	if ctx.Conn.Username != "alice" {
		t.Fatalf("应写入用户名，got %q", ctx.Conn.Username)
	}

	ctx2 := &Context{SSO: &SSOState{}}
	res2, err := a.Authenticate(ctx2)
	if err != nil {
		t.Fatal(err)
	}
	if res2 != StepPending {
		t.Fatalf("未认证应挂起，got %v", res2)
	}
}

func TestOIDCAuth_Challenge(t *testing.T) {
	info := (&OIDCAuth{}).Challenge()
	if info == nil {
		t.Fatal("应返回挑战信息")
	}
	if info.Type != ChallengeSSO {
		t.Fatalf("挑战类型应为 sso，got %q", info.Type)
	}
	if info.Template != "saml" {
		t.Fatalf("模板应为 saml，got %q", info.Template)
	}
	if info.Data["sso_type"] != "oidc" {
		t.Fatalf("sso_type 应为 oidc，got %v", info.Data["sso_type"])
	}
}

func TestOIDCAuth_Name(t *testing.T) {
	if (&OIDCAuth{}).Name() != "oidc" {
		t.Fatal("Name 应为 oidc")
	}
}
