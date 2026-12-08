package app

import (
	"embed"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
)

func TestMain(m *testing.M) {
	code := m.Run()
	_ = os.RemoveAll("conf")
	os.Exit(code)
}

func TestNewHoldsUI(t *testing.T) {
	a := New(embed.FS{})
	if a == nil {
		t.Fatal("New 应返回非 nil")
	}
	if a.db != nil {
		t.Error("未 OpenStore 时 db 应为 nil")
	}
}

func TestInitSetsVersion(t *testing.T) {
	base.Test()
	origVer, origCommit, origDate := base.Version(), base.Commit(), base.BuildDate()
	defer base.SetBuild(origVer, origCommit, origDate)

	a := New(embed.FS{})
	if err := a.Init("9.9.9", "testcommit", "2026-11-06"); err != nil {
		t.Fatal(err)
	}

	if base.Version() != "9.9.9" {
		t.Errorf("Version = %q, want 9.9.9", base.Version())
	}
	if base.Commit() != "testcommit" {
		t.Errorf("Commit = %q, want testcommit", base.Commit())
	}
	if base.BuildDate() != "2026-11-06" {
		t.Errorf("BuildDate = %q, want 2026-11-06", base.BuildDate())
	}
}

func TestEmptyVersionKeepsCurrent(t *testing.T) {
	origVer, origCommit, origDate := base.Version(), base.Commit(), base.BuildDate()
	defer base.SetBuild(origVer, origCommit, origDate)

	base.SetBuild("9.9.9", "c", "d")
	base.SetBuild("", "", "")
	if base.Version() != "9.9.9" {
		t.Errorf("Version = %q, want 9.9.9", base.Version())
	}
}

// OpenStore 早于 Start 且会解析组配置；注册表须在 Init 阶段完成注册，
// 否则 SSO 与凭据组合的冲突校验会因空表而静默失效
func TestInitRegistersProvidersBeforeConfigParse(t *testing.T) {
	base.Test()
	a := New(embed.FS{})
	if err := a.Init("9.9.9", "testcommit", "2026-11-06"); err != nil {
		t.Fatal(err)
	}

	if !auth.Registry.IsSSOType("wxwork") {
		t.Fatal("Init 后 SSO 认证器未注册，配置解析期的类型判定会失效")
	}
	_, err := auth.ParseAuthProfile(json.RawMessage(`{"step":[{"type":"wxwork"},{"type":"local"}]}`))
	if err == nil {
		t.Fatal("SSO 与凭据组合应被拒绝")
	}
}

func TestInitReturnsDbJSONError(t *testing.T) {
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(old) }()

	if err := os.Mkdir("conf", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("conf", "db.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}

	a := New(embed.FS{})
	if err := a.Init("9.9.9", "testcommit", "2026-11-06"); err == nil {
		t.Fatal("期望 db.json 解析错误")
	}
}
