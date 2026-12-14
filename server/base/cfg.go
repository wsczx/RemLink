package base

import (
	"fmt"
	"reflect"
	"sync/atomic"

	"github.com/wsczx/remlink/pkg/mask"
)

type Config struct {
	config         atomic.Pointer[ServerConfig]
	explicitFields map[string]bool
}

var config *Config

func NewConfig() *Config {
	m := &Config{}
	m.config.Store(&ServerConfig{})
	return m
}

func Cfg() *Config {
	if config == nil {
		config = NewConfig()
	}
	return config
}

func (m *Config) Get() *ServerConfig { return m.config.Load() }

func (m *Config) Replace(cfg *ServerConfig, explicitFields map[string]bool) {
	m.config.Store(cfg)
	m.explicitFields = explicitFields
}

func (m *Config) update(fn func(c *ServerConfig) error) error {
	for {
		old := m.config.Load()
		newCfg := *old
		if err := fn(&newCfg); err != nil {
			return err
		}
		if m.config.CompareAndSwap(old, &newCfg) {
			return nil
		}
	}
}

// 只用于纯字段赋值，可能失败时用 update
func (m *Config) Set(fn func(cfg *ServerConfig)) {
	m.update(func(c *ServerConfig) error { fn(c); return nil })
}

func (m *Config) SetField(name string, data any) (restart bool, err error) {
	field, found := m.FieldByName(name)
	if !found {
		return false, fmt.Errorf("未知配置项: %s", name)
	}
	if field.hidden {
		return false, fmt.Errorf("隐藏字段 %s 不能通过此 API 修改", name)
	}
	if field.readonly {
		return false, fmt.Errorf("只读字段 %s 不能通过此 API 修改", name)
	}
	if field.sensitive && fmt.Sprint(data) == mask.Placeholder {
		return false, fmt.Errorf("敏感配置 %s 未修改, 不能使用占位符", name)
	}
	restart = field.restart

	if err = m.update(func(c *ServerConfig) error {
		value := reflect.ValueOf(c).Elem().Field(field.index)
		if err := setFieldValue(value, data); err != nil {
			return fmt.Errorf("设置配置项 %s 失败: %w", name, err)
		}
		formatListenAddresses(c)
		if c.AdvertiseDTLSAddr == "" {
			c.AdvertiseDTLSAddr = c.ServerDTLSAddr
		}
		return nil
	}); err != nil {
		return false, err
	}

	cfg := m.Get()
	if name == "log_level" {
		Log().SetLevel(cfg.LogLevel)
	}
	if name == "log_path" {
		ReinitLog()
	}
	if name == "files_path" {
		m.InitDirs()
	}
	return restart, nil
}

func (m *Config) IsExplicit(name string) bool {
	if m == nil {
		return false
	}
	return m.explicitFields[name]
}

func (m *Config) IsSensitive(name string) bool {
	field, found := m.FieldByName(name)
	return found && field.sensitive
}

func (m *Config) SetForTest(cfg *ServerConfig) { m.config.Store(cfg) }

func GetCfg() *ServerConfig       { return Cfg().Get() }
func IsExplicit(name string) bool { return Cfg().IsExplicit(name) }

func UpdateCfg(fn func(cfg *ServerConfig)) { Cfg().Set(fn) }

func CompleteConfig(cfg *ServerConfig) { Cfg().Complete(cfg) }

func ResetAdminPassword() string { return Cfg().ResetAdminPassword() }

func DisableAdminOtp() { Cfg().DisableAdminOtp() }

func EnableFakeDNS() { Cfg().EnableFakeDNS() }

func GetConfigMeta() []map[string]any                 { return Cfg().SettingFields() }
func ConfigMetaFor(cfg ServerConfig) []map[string]any { return ConfigFields(&cfg) }

func SetConfigField(name string, data any) (restart bool, err error) {
	return Cfg().SetField(name, data)
}

func IsFieldSensitive(name string) bool { return Cfg().IsSensitive(name) }

func LoadPersistedConfig(persistedConfig ServerConfig) { Cfg().LoadPersisted(persistedConfig) }
func LoadPersistedClusterConfig(persistedConfig ServerConfig, nodeScoped map[string]bool) {
	Cfg().LoadPersistedCluster(persistedConfig, nodeScoped)
}

func GetSystemWarnings() []SystemWarning { return Cfg().Warnings() }

func SetCfgForTest(cfg *ServerConfig) { Cfg().SetForTest(cfg) }
