package auth

import (
	"crypto/x509"
	"encoding/json"
)

// Sources 是认证域需要的数据来源，由 app 构造时注入，零 dbdata 依赖
type Sources struct {
	Users        Users
	Groups       Groups
	Providers    Providers
	Certificates Certificates
}

// Users 是认证域需要的用户能力（与 admin 的 CRUD 接口完全分离）
type Users interface {
	Get(name string) (LoginUser, error)
	Label(username, nickname string) string // 用于日志展示的账号昵称
	UserNamesInGroups(groupNames []string) ([]string, error)
}

// Groups 是认证域需要的组能力（AuthProfile 用于构建认证管道）
type Groups interface {
	Enabled(name string) (bool, error) // 组是否启用
	AuthProfile(name string) (json.RawMessage, error)
	SSOUseDefaultBrowser(name, ssoType string) (bool, error)
	GetGroupNames() []string                // 所有可用组名（用于组选择表单）
	ByName(name string) (*GroupInfo, error) // 取组基本信息
	HasAuthType(authProfile json.RawMessage, authType string) bool
}

// Providers 是认证域需要的外部认证源配置能力
type Providers interface {
	Config(name, typ string) (map[string]any, error)
	WXWorkConfig(name string) (*WXWorkConfig, error)
	FeishuConfig(name string) (*FeishuConfig, error)
	DingtalkConfig(name string) (*DingtalkConfig, error)
}

// Certificates 是认证域需要的证书信任能力
type Certificates interface {
	Trusted(cert *x509.Certificate, deviceID string) bool
}
