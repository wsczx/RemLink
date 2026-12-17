package auth

import (
	"crypto/x509"
	"encoding/json"
)

// 认证域数据能力，生产实现由 dbdata.NewAuthData 装配
type Data struct {
	Users        Users
	Groups       Groups
	Providers    Providers
	Certificates Certificates
}

// 登录用户查询，生产实现：dbdata.Users
type Users interface {
	LoginUser(name string) (LoginUser, error)
	Label(username, nickname string) string // 用于日志展示的账号昵称
}

// 认证组查询，生产实现：dbdata.Groups
type Groups interface {
	Enabled(name string) (bool, error) // 组是否启用
	AuthProfile(name string) (json.RawMessage, error)
	SSOUseDefaultBrowser(name, ssoType string) (bool, error)
}

// 认证源配置查询，生产实现：dbdata.Providers
type Providers interface {
	Config(name, typ string) (map[string]any, error)
}

// 客户端证书信任查询，生产实现：dbdata.Certs
type Certificates interface {
	Trusted(cert *x509.Certificate, deviceID string) bool
}
