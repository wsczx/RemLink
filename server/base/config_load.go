package base

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

func loadConfig(cmd *Command) (*ServerConfig, map[string]bool, error) {
	cfg := &ServerConfig{}
	if err := loadDbConfig(cfg); err != nil {
		return nil, nil, err
	}

	configValue := reflect.ValueOf(cfg).Elem()
	configType := configValue.Type()

	explicitFields := make(map[string]bool)
	for i := 0; i < configValue.NumField(); i++ {
		name := strings.SplitN(configType.Field(i).Tag.Get("json"), ",", 2)[0]
		if name == "" || name == "-" {
			continue
		}
		raw, explicit := cmd.readConfigRaw(name)
		if !explicit {
			continue
		}
		field := configValue.Field(i)
		if !field.CanSet() {
			continue
		}
		if err := setFieldValue(field, raw); err != nil {
			Warn("配置解析失败", name, err)
			continue
		}
		explicitFields[name] = true
	}

	applyDefaults(cfg, explicitFields)
	formatListenAddresses(cfg)
	return cfg, explicitFields, nil
}

func applyDefaults(cfg *ServerConfig, explicitFields map[string]bool) {
	configValue := reflect.ValueOf(cfg).Elem()
	configType := configValue.Type()
	for i := 0; i < configValue.NumField(); i++ {
		field := configValue.Field(i)
		name := configType.Field(i).Tag.Get("json")
		defaultValue := configMetas[name].defaultVal
		if defaultValue == "" || explicitFields[name] {
			continue
		}
		if defaultValue == "defaultPwd" {
			continue
		}
		if !field.IsZero() {
			continue
		}
		if err := setFieldValue(field, defaultValue); err != nil {
			Warn("设置默认值失败", name, err)
		}
	}
}

func loadDbConfig(cfg *ServerConfig) error {
	dbPath := filepath.Join("conf", "db.json")
	data, err := os.ReadFile(dbPath)
	if err != nil {
		if os.IsNotExist(err) {
			writeDbConfig(cfg)
			return nil
		}
		return fmt.Errorf("读取 db.json 失败: %w", err)
	}
	return parseDbConfig(cfg, data)
}

func parseDbConfig(cfg *ServerConfig, data []byte) error {
	var dbConfig struct {
		DbType   string `json:"db_type"`
		DbSource string `json:"db_source"`
	}
	if err := json.Unmarshal(data, &dbConfig); err != nil {
		return fmt.Errorf("解析 db.json 失败: %w", err)
	}
	if dbConfig.DbType != "" {
		cfg.DbType = dbConfig.DbType
	}
	if dbConfig.DbSource != "" {
		cfg.DbSource = dbConfig.DbSource
	}
	return nil
}

func writeDbConfig(cfg *ServerConfig) {
	if cfg.DbType == "" {
		cfg.DbType = "sqlite3"
	}
	if cfg.DbSource == "" {
		cfg.DbSource = "./conf/remlink.db"
	}
	dbConfig := struct {
		DbType   string `json:"db_type"`
		DbSource string `json:"db_source"`
	}{DbType: cfg.DbType, DbSource: cfg.DbSource}
	if data, err := json.MarshalIndent(dbConfig, "", "  "); err == nil {
		CreateDir("conf")
		if err := os.WriteFile(filepath.Join("conf", "db.json"), data, 0600); err != nil {
			fmt.Fprintf(os.Stderr, "[Warn] 写入 %s 失败: %v\n", "conf/db.json", err)
		}
	}
}

func FormatListenAddr(addr string) string {
	if addr == "" {
		return addr
	}
	if strings.Contains(addr, ":") {
		return addr
	}
	return ":" + addr
}

// v4 通配地址补成 :port，双栈监听
func normalizeListenAddress(addr string) string {
	if addr == "" {
		return addr
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "0.0.0.0" {
		return ":" + port
	}
	return addr
}

func formatListenAddresses(cfg *ServerConfig) {
	cfg.ServerAddr = normalizeListenAddress(FormatListenAddr(cfg.ServerAddr))
	cfg.ServerDTLSAddr = normalizeListenAddress(FormatListenAddr(cfg.ServerDTLSAddr))
	cfg.AdminAddr = normalizeListenAddress(FormatListenAddr(cfg.AdminAddr))
	cfg.AdvertiseDTLSAddr = FormatListenAddr(cfg.AdvertiseDTLSAddr)
}

func copyConfigField(target, source *ServerConfig, name string) reflect.Value {
	configValue := reflect.ValueOf(target).Elem()
	configType := configValue.Type()
	for i := 0; i < configValue.NumField(); i++ {
		if configType.Field(i).Tag.Get("json") == name {
			fieldValue := reflect.ValueOf(source).Elem().Field(i)
			configValue.Field(i).Set(fieldValue)
			return fieldValue
		}
	}
	return reflect.Value{}
}

func CreateDir(dir string) {
	if dir == "" || dir == "." {
		return
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		fmt.Fprintln(os.Stderr, "create dir err:", err)
	}
}
