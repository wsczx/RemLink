package base

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestInitStoresNonNullPointer(t *testing.T) {
	config := GetCfg()
	if config == nil {
		t.Fatal("GetCfg() returned nil after init")
	}
}

func TestGetCfgReturnsConsistentSnapshot(t *testing.T) {
	config := &ServerConfig{
		MaxClient:     42,
		MaxUserClient: 7,
		Compression:   true,
	}
	SetCfgForTest(config)

	got := GetCfg()
	if got.MaxClient != 42 {
		t.Errorf("MaxClient = %d, want 42", got.MaxClient)
	}
	if got.MaxUserClient != 7 {
		t.Errorf("MaxUserClient = %d, want 7", got.MaxUserClient)
	}
	if !got.Compression {
		t.Error("Compression = false, want true")
	}
}

func TestSetCfgForTestPreservesAllFields(t *testing.T) {
	config := &ServerConfig{
		MaxClient:     100,
		MaxUserClient: 3,
		Compression:   true,
		Mtu:           1400,
	}
	SetCfgForTest(config)

	got := GetCfg()
	if got.MaxClient != 100 || got.MaxUserClient != 3 || !got.Compression || got.Mtu != 1400 {
		t.Error("config not preserved after SetCfgForTest")
	}
}

func TestConcurrentReadSafety(t *testing.T) {
	SetCfgForTest(&ServerConfig{MaxClient: 10})

	var wg sync.WaitGroup
	parsedNumber := 1000
	wg.Add(parsedNumber)

	for range parsedNumber {
		go func() {
			defer wg.Done()
			_ = GetCfg().MaxClient
			_ = GetCfg().Compression
			_ = GetCfg().Mtu
		}()
	}
	wg.Wait()
}

func TestConcurrentReadWriteSafety(t *testing.T) {
	SetCfgForTest(&ServerConfig{MaxClient: 10})

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for range 10000 {
			_ = GetCfg().MaxClient
		}
	}()

	go func() {
		defer wg.Done()
		for i := range 1000 {
			config := &ServerConfig{MaxClient: i}
			SetCfgForTest(config)
		}
	}()

	wg.Wait()
}

func TestUpdateCfg(t *testing.T) {
	SetCfgForTest(&ServerConfig{MaxClient: 10, Mtu: 1400})

	UpdateCfg(func(config *ServerConfig) {
		config.MaxClient = 99
		config.Compression = true
	})

	got := GetCfg()
	if got.MaxClient != 99 {
		t.Errorf("MaxClient = %d, want 99", got.MaxClient)
	}
	if got.Mtu != 1400 {
		t.Errorf("Mtu = %d, want 1400 (should be preserved)", got.Mtu)
	}
	if !got.Compression {
		t.Error("Compression should be true after UpdateCfg")
	}
}

func TestSetConfigField(t *testing.T) {
	SetCfgForTest(&ServerConfig{MaxClient: 10})

	restart, err := config.setField("max_client", 99)
	if err != nil {
		t.Fatalf("SetConfigField failed: %v", err)
	}
	if restart {
		t.Log("max_client triggers restart (expected)")
	}

	if GetCfg().MaxClient != 99 {
		t.Errorf("MaxClient = %d, want 99", GetCfg().MaxClient)
	}
}

// 覆盖 JSON 数字转为 float64 后的大数值配置
func TestSetConfigFieldFloat64(t *testing.T) {
	SetCfgForTest(&ServerConfig{NoCompressLimit: 0})

	_, err := config.setField("no_compress_limit", float64(1048576))
	if err != nil {
		t.Fatalf("SetConfigField failed: %v", err)
	}
	if GetCfg().NoCompressLimit != 1048576 {
		t.Errorf("NoCompressLimit = %d, want 1048576", GetCfg().NoCompressLimit)
	}
}

func TestSetConfigFieldBool(t *testing.T) {
	SetCfgForTest(&ServerConfig{Compression: false})

	_, err := config.setField("compression", true)
	if err != nil {
		t.Fatalf("SetConfigField failed: %v", err)
	}
	if !GetCfg().Compression {
		t.Error("Compression should be true")
	}
}

func TestSetConfigFieldString(t *testing.T) {
	SetCfgForTest(&ServerConfig{LogLevel: "info"})

	_, err := config.setField("log_level", "debug")
	if err != nil {
		t.Fatalf("SetConfigField failed: %v", err)
	}
	if GetCfg().LogLevel != "debug" {
		t.Errorf("LogLevel = %s, want debug", GetCfg().LogLevel)
	}
}

func TestSetConfigFieldUnknown(t *testing.T) {
	_, err := config.setField("nonexistent_field", 123)
	if err == nil {
		t.Error("expected error for unknown field")
	}
}

func TestSetConfigFieldRejectsHiddenAndReadonly(t *testing.T) {
	if _, err := config.setField("admin_pass", "secret"); err == nil {
		t.Error("expected error for hidden field")
	}
	if _, err := config.setField("db_type", "mysql"); err == nil {
		t.Error("expected error for readonly field")
	}
}

func TestGetConfigMetaHidesAndMasksFields(t *testing.T) {
	SetCfgForTest(&ServerConfig{
		AdminPass: "hashed-password",
		JwtSecret: "jwt-secret",
	})

	var foundAdminPass bool
	var foundJwtSecret bool
	for _, item := range GetConfigMeta() {
		switch item["name"] {
		case "admin_pass":
			foundAdminPass = true
		case "jwt_secret":
			foundJwtSecret = true
			if item["data"] != "******" {
				t.Errorf("jwt_secret should be masked, got %v", item["data"])
			}
			if item["sensitive"] != true {
				t.Error("jwt_secret should be marked sensitive")
			}
		}
	}
	if foundAdminPass {
		t.Error("admin_pass should be hidden from config meta")
	}
	if !foundJwtSecret {
		t.Error("jwt_secret should be present in config meta")
	}
}

func TestGetSystemWarningsInitialSetup(t *testing.T) {
	SetCfgForTest(&ServerConfig{Issuer: "XX公司VPN"})
	warnings := GetSystemWarnings()
	if len(warnings) == 0 || warnings[0].Code != "initial_setup" || warnings[0].Message != InitialSetupWarning {
		t.Error("default issuer should trigger initial setup warning")
	}

	SetCfgForTest(&ServerConfig{Issuer: "Custom Corp"})
	for _, warning := range GetSystemWarnings() {
		if warning.Code == "initial_setup" {
			t.Error("custom config should not trigger initial setup warning")
		}
	}
}

func TestIsFieldSensitive(t *testing.T) {
	if !IsFieldSensitive("admin_pass") {
		t.Error("admin_pass should be sensitive")
	}
	if !IsFieldSensitive("jwt_secret") {
		t.Error("jwt_secret should be sensitive")
	}
	if IsFieldSensitive("max_client") {
		t.Error("max_client should NOT be sensitive")
	}
}

func TestConfigMetasCoverServerConfig(t *testing.T) {
	structType := reflect.TypeFor[ServerConfig]()
	for field := range structType.Fields() {
		name := field.Tag.Get("json")
		if _, ok := configMetas[name]; !ok {
			t.Errorf("configMetas missing field %q", name)
		}
	}
}

func TestValidateJwtSecret(t *testing.T) {
	orig := GetCfg()
	defer SetCfgForTest(orig)

	SetCfgForTest(&ServerConfig{JwtSecret: "secret"})
	if err := ValidateJwtSecret(); err == nil {
		t.Error("short jwt secret should be rejected")
	}

	SetCfgForTest(&ServerConfig{JwtSecret: strings.Repeat("a", 40)})
	if err := ValidateJwtSecret(); err == nil {
		t.Error("low entropy jwt secret should be rejected")
	}

	SetCfgForTest(&ServerConfig{JwtSecret: "Kq7!vT9#mZ2@rP5%sW8&nB3^dF6*hL1?"})
	if err := ValidateJwtSecret(); err != nil {
		t.Errorf("strong jwt secret should be accepted: %v", err)
	}
}

// 覆盖配置来源的优先级：db.json、显式启动参数、持久化配置和默认值
func TestLoadPersistedPriority(t *testing.T) {
	Log().Init(GetCfg())
	m := NewConfig()
	m.config.Store(&ServerConfig{
		MaxClient: 5,            // 来自命令行 flag
		DbType:    "sqlite3",    // 来自 db.json
		DbSource:  "remlink.db", // 无父目录，避免测试创建目录
		AdminPass: "startup-pass",
		JwtSecret: "startup-jwt",
	})
	m.explicitFields = map[string]bool{"max_client": true}

	persistedConfig := ServerConfig{
		MaxClient: 100,
		DbType:    "mysql",
		DbSource:  "/var/remlink.db",
		AdminPass: "db-pass",
		JwtSecret: "db-jwt",
	}

	m.LoadPersisted(persistedConfig)

	got := m.Get()
	if got.MaxClient != 5 {
		t.Errorf("MaxClient = %d, want 5 (命令行 flag 应优先于 Engine)", got.MaxClient)
	}
	if got.DbType != "sqlite3" {
		t.Errorf("DbType = %s, want sqlite3 (db.json 应优先于 Engine)", got.DbType)
	}
	if got.DbSource != "remlink.db" {
		t.Errorf("DbSource = %s, want remlink.db (db.json 应优先于 Engine)", got.DbSource)
	}
	if got.AdminPass != "db-pass" {
		t.Errorf("AdminPass = %s, want db-pass (Engine 有值时应优先)", got.AdminPass)
	}
	if got.JwtSecret != "db-jwt" {
		t.Errorf("JwtSecret = %s, want db-jwt (Engine 有值时应优先)", got.JwtSecret)
	}
}

func TestHostInContainer(t *testing.T) {
	t.Setenv(inContainerKey, "on")
	if !NewHost().InContainer {
		t.Fatal("容器标志应为 true")
	}
	t.Setenv(inContainerKey, "off")
	if NewHost().InContainer {
		t.Fatal("容器标志应为 false")
	}
}

func TestLoggerLevelAndBroadcast(t *testing.T) {
	l := NewLogger()
	l.Init(&ServerConfig{LogLevel: "debug", LogPath: t.TempDir()})

	if l.Level() != LogLevelDebug {
		t.Fatalf("level = %d, want %d", l.Level(), LogLevelDebug)
	}
	l.SetLevel("error")
	if l.Level() != LogLevelError {
		t.Fatalf("level = %d, want %d", l.Level(), LogLevelError)
	}

	l.Info("ignored")
	select {
	case <-l.Syslog():
		t.Fatal("低于当前级别的日志不应广播")
	default:
	}

	l.Error("boom")
	select {
	case e := <-l.Syslog():
		if e.Level != "Error" {
			t.Fatalf("level = %s, want Error", e.Level)
		}
	default:
		t.Fatal("错误日志应广播")
	}
}

func TestNodeFieldsHiddenFromConfigMeta(t *testing.T) {
	visible := map[string]bool{}
	for _, item := range GetConfigMeta() {
		visible[fmt.Sprint(item["name"])] = true
	}
	for _, name := range []string{"node_id", "node_name", "node_admin_addr"} {
		if visible[name] {
			t.Errorf("config field %q should not be visible", name)
		}
	}
}

func TestLoadPersistedClusterKeepsStoredGlobalFields(t *testing.T) {
	m := NewConfig()
	explicit := map[string]bool{"server_dtls": true, "admin_addr": true, "node_id": true}
	m.Replace(&ServerConfig{ServerDTLS: false, AdminAddr: ":18800", NodeID: "node-a"}, explicit)

	stored := ServerConfig{ServerDTLS: true, AdminAddr: ":8800", NodeID: "stored-node"}
	m.LoadPersistedCluster(stored, map[string]bool{"admin_addr": true, "node_id": true})

	got := m.Get()
	if !got.ServerDTLS {
		t.Fatal("stored global field should override startup flag")
	}
	if got.AdminAddr != ":18800" {
		t.Fatalf("node-scoped field should use startup value, got %s", got.AdminAddr)
	}
	if got.NodeID != "node-a" {
		t.Fatalf("node ID should use startup value, got %s", got.NodeID)
	}
}
