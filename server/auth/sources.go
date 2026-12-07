package auth

import (
	"crypto/x509"
	"encoding/json"
)

// 认证域数据来源
type Sources struct {
	Users        Users
	Groups       Groups
	Providers    Providers
	Certificates Certificates
}

// 用户查询能力
type Users interface {
	Get(name string) (LoginUser, error)
	Label(username, nickname string) string // 用于日志展示的账号昵称
	UserNamesInGroups(groupNames []string) ([]string, error)
}

// 组查询能力
type Groups interface {
	Enabled(name string) (bool, error) // 组是否启用
	AuthProfile(name string) (json.RawMessage, error)
	SSOUseDefaultBrowser(name, ssoType string) (bool, error)
	GetGroupNames() []string                // 所有可用组名（用于组选择表单）
	ByName(name string) (*GroupInfo, error) // 取组基本信息
	HasAuthType(authProfile json.RawMessage, authType string) bool
}

// 认证源配置查询能力
type Providers interface {
	Config(name, typ string) (map[string]any, error)
	WXWorkConfig(name string) (*WXWorkConfig, error)
	FeishuConfig(name string) (*FeishuConfig, error)
	DingtalkConfig(name string) (*DingtalkConfig, error)
}

// 客户端证书信任查询
type Certificates interface {
	Trusted(cert *x509.Certificate, deviceID string) bool
}
