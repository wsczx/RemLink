package base

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withTempWorkDir(t *testing.T) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
}

func TestLoadDbConfigMissingFileWritesDefault(t *testing.T) {
	withTempWorkDir(t)

	cfg := &ServerConfig{}
	if err := loadDbConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.DbType != "sqlite3" || cfg.DbSource != "./conf/remlink.db" {
		t.Fatalf("默认数据库配置错误: %+v", cfg)
	}
	data, err := os.ReadFile(filepath.Join("conf", "db.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"db_type"`) {
		t.Fatalf("db.json 内容错误: %s", data)
	}
}

func TestLoadDbConfigReadError(t *testing.T) {
	withTempWorkDir(t)
	if err := os.Mkdir("conf", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join("conf", "db.json"), 0700); err != nil {
		t.Fatal(err)
	}

	err := loadDbConfig(&ServerConfig{})
	if err == nil || !strings.Contains(err.Error(), "读取 db.json 失败") {
		t.Fatalf("期望读取错误, got %v", err)
	}
}

func TestParseDbConfigInvalidJSON(t *testing.T) {
	err := parseDbConfig(&ServerConfig{}, []byte("{"))
	if err == nil || !strings.Contains(err.Error(), "解析 db.json 失败") {
		t.Fatalf("期望解析错误, got %v", err)
	}
}

func TestLoadConfigReturnsDbJSONError(t *testing.T) {
	withTempWorkDir(t)
	if err := os.Mkdir("conf", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("conf", "db.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}

	cmd := NewCommand()
	cmd.initCmd()
	_, _, err := loadConfig(cmd)
	if err == nil || !strings.Contains(err.Error(), "解析 db.json 失败") {
		t.Fatalf("期望 db.json 解析错误, got %v", err)
	}
}

func TestLoadConfigDbJSONWithoutExplicitFlags(t *testing.T) {
	withTempWorkDir(t)
	if err := os.Mkdir("conf", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("conf", "db.json"), []byte(`{"db_type":"mysql","db_source":"/var/lib/remlink.db"}`), 0600); err != nil {
		t.Fatal(err)
	}

	cmd := NewCommand()
	cmd.initCmd()
	cfg, fields, err := loadConfig(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DbType != "mysql" || cfg.DbSource != "/var/lib/remlink.db" {
		t.Fatalf("db.json 配置被覆盖: %+v", cfg)
	}
	if fields["db_type"] || fields["db_source"] {
		t.Fatalf("非显式参数不应记录为显式字段: %+v", fields)
	}
}

func TestLoadConfigExplicitFlagsOverrideDbJSON(t *testing.T) {
	withTempWorkDir(t)
	if err := os.Mkdir("conf", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("conf", "db.json"), []byte(`{"db_type":"mysql","db_source":"/var/lib/remlink.db"}`), 0600); err != nil {
		t.Fatal(err)
	}

	cmd := NewCommand()
	cmd.initCmd()
	if err := cmd.rootCmd.Flags().Set("db_type", "postgres"); err != nil {
		t.Fatal(err)
	}
	if err := cmd.rootCmd.Flags().Set("db_source", "/tmp/cli.db"); err != nil {
		t.Fatal(err)
	}

	cfg, fields, err := loadConfig(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DbType != "postgres" || cfg.DbSource != "/tmp/cli.db" {
		t.Fatalf("显式参数未覆盖 db.json: %+v", cfg)
	}
	if !fields["db_type"] || !fields["db_source"] {
		t.Fatalf("显式字段未记录: %+v", fields)
	}
}
