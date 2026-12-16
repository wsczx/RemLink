package base

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/wsczx/remlink/pkg/utils"
)

func (m *Config) InitDirs() {
	cfg := m.Get()
	dirs := []string{
		filepath.Join(cfg.FilesPath, ".keep"),
	}
	if cfg.DbType == "sqlite3" {
		dirs = append(dirs, cfg.DbSource)
	}
	if cfg.LogPath != "" {
		dirs = append(dirs, cfg.LogPath)
	}
	for _, path := range dirs {
		CreateDir(filepath.Dir(path))
	}
}

func (m *Config) Complete(cfg *ServerConfig) {
	if cfg.JwtSecret == "" {
		cfg.JwtSecret = jwtSecret()
	}

	generatedPassword := ""
	if cfg.AdminPass == "" {
		plainPassword, err := randomPassword(16)
		if err != nil {
			Error("生成管理员随机密码失败:", err)
		} else {
			passwordHash, hashError := utils.PasswordHash(plainPassword)
			if hashError != nil {
				Error("生成管理员密码哈希失败:", hashError)
			} else {
				cfg.AdminPass = passwordHash
				cfg.AdminTemp = true
				generatedPassword = plainPassword
			}
		}
	}
	if cfg.AdvertiseDTLSAddr == "" {
		cfg.AdvertiseDTLSAddr = cfg.ServerDTLSAddr
	}
	printAdminBanner(cfg, generatedPassword)
}

func printAdminBanner(cfg *ServerConfig, plainPassword string) {
	if plainPassword == "" {
		return
	}
	fmt.Fprintf(os.Stderr, "\n")
	fmt.Fprintf(os.Stderr, "========================================\n")
	fmt.Fprintf(os.Stderr, "  RemLink 首次启动 — 管理员账号信息\n")
	fmt.Fprintf(os.Stderr, "========================================\n")
	fmt.Fprintf(os.Stderr, "  用户名:      %s\n", cfg.AdminUser)
	fmt.Fprintf(os.Stderr, "  初始密码:    %s\n", plainPassword)
	fmt.Fprintf(os.Stderr, "  管理后台:    https://<服务器IP>%s\n", cfg.AdminAddr)
	fmt.Fprintf(os.Stderr, "========================================\n")
	fmt.Fprintf(os.Stderr, "  ⚠ 请立即登录修改密码！\n")
	fmt.Fprintf(os.Stderr, "  忘记密码时请停止服务后执行: remlink --reset-admin-password\n")
	fmt.Fprintf(os.Stderr, "========================================\n\n")
}

func (m *Config) ResetAdminPassword() string {
	plainPassword, err := randomPassword(16)
	if err != nil {
		Error("重置管理员密码失败（随机数不可用）:", err)
		return ""
	}
	passwordHash, err := utils.PasswordHash(plainPassword)
	if err != nil {
		Error("重置管理员密码失败（哈希）:", err)
		return ""
	}
	m.Set(func(c *ServerConfig) {
		c.AdminPass = passwordHash
		c.AdminTemp = true
	})
	return plainPassword
}

func (m *Config) DisableAdminOtp() {
	m.Set(func(c *ServerConfig) {
		c.AdminOtp = ""
	})
}

func (m *Config) EnableFakeDNS() {
	m.Set(func(c *ServerConfig) {
		c.ShowFakeDNS = true
	})
}

// 优先级：db.json > 显式参数 > Engine 配置 > 启动默认值
func (m *Config) LoadPersisted(persistedConfig ServerConfig) {
	m.loadPersisted(persistedConfig, nil)
}

// 集群配置由共享表统一维护，启动参数只允许覆盖本机字段
func (m *Config) LoadPersistedCluster(persistedConfig ServerConfig, nodeScoped map[string]bool) {
	m.loadPersisted(persistedConfig, nodeScoped)
}

func (m *Config) loadPersisted(persistedConfig ServerConfig, nodeScopedOnly map[string]bool) {
	m.Set(func(c *ServerConfig) {
		dbType, dbSource := c.DbType, c.DbSource
		initialConfig := *c

		*c = persistedConfig

		for name := range m.explicitFields {
			if nodeScopedOnly != nil && !nodeScopedOnly[name] {
				Warn("集群配置忽略启动参数覆盖:", name)
				continue
			}
			fieldValue := copyConfigField(c, &initialConfig, name)
			if !fieldValue.IsValid() {
				continue
			}
			if m.IsSensitive(name) {
				Info("命令行参数覆盖数据库配置:", name, "= ******(已隐藏)")
			} else {
				Info("命令行参数覆盖数据库配置:", name, "=", fmt.Sprint(fieldValue.Interface()))
			}
		}

		c.DbType, c.DbSource = dbType, dbSource

		if persistedConfig.JwtSecret == "" {
			c.JwtSecret = initialConfig.JwtSecret
		}
		if persistedConfig.AdminPass == "" {
			c.AdminPass = initialConfig.AdminPass
		}
		if persistedConfig.AdminOtp == "" {
			c.AdminOtp = initialConfig.AdminOtp
		}

		if c.AdminPass == "" || c.JwtSecret == "" {
			m.Complete(c)
		} else if c.AdvertiseDTLSAddr == "" {
			c.AdvertiseDTLSAddr = c.ServerDTLSAddr
		}
		formatListenAddresses(c)
	})
	m.InitDirs()
	ReinitLog()
}

func (m *Config) Warnings() []SystemWarning {
	cfg := m.Get()
	var warnings []SystemWarning
	if strings.Contains(cfg.Issuer, "XX公司") {
		warnings = append(warnings, SystemWarning{
			Code:       "initial_setup",
			Level:      "warning",
			Message:    InitialSetupWarning,
			ActionPath: "/admin/set/soft",
		})
	}
	if cfg.ClusterMode && strings.EqualFold(cfg.DbType, "sqlite3") {
		warnings = append(warnings, SystemWarning{
			Code:       "cluster_mode_sqlite",
			Level:      "error",
			Message:    "集群模式不支持 SQLite，请先切换到 MySQL/PostgreSQL 再启用 cluster_mode",
			ActionPath: "/admin/set/soft",
		})
	}
	if cfg.AdminTemp {
		warnings = append(warnings, SystemWarning{
			Code:       "admin_temp_password",
			Level:      "error",
			Message:    "管理员仍在使用首次生成或命令重置后的临时密码，请在系统设置 > 安全设置中立即修改管理员密码",
			ActionPath: "/admin/set/security",
		})
	}
	if cfg.GlobalNat || cfg.GlobalNat6 {
		if _, err := net.InterfaceByName(cfg.MasterDev); err != nil {
			interfaces := utils.GetPhysicalInterfaces()
			msg := "NAT配置错误：主网卡未正确配置，NAT转发规则无法生效，请在软件配置中修改 master_dev"
			if len(interfaces) > 0 {
				msg += fmt.Sprintf("（可用物理网卡: %s）", strings.Join(interfaces, ", "))
			}
			warnings = append(warnings, SystemWarning{
				Code:       "nat_interface_missing",
				Level:      "error",
				Message:    msg,
				ActionPath: "/admin/set/soft",
			})
		}
	}

	return warnings
}

func randomPassword(length int) (string, error) {
	const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	data := make([]byte, length)
	for i := range data {
		parsedNumber, err := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		if err != nil {
			return "", fmt.Errorf("crypto/rand 读取失败: %w", err)
		}
		data[i] = charset[parsedNumber.Int64()]
	}
	return string(data), nil
}

func jwtSecret() string {
	secret, err := utils.RandSecret(40, 60)
	if err != nil {
		Error("生成JWT密钥失败:", err)
	}
	return strings.Trim(secret, "=")
}
