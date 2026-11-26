package auth

import (
	"encoding/json"
	"time"
)

// 认证域消费的用户快照
type LoginUser struct {
	Username     string     // 用户名，唯一标识
	Status       int8       // 1=正常
	Type         string     // 用户类型：local/ldap/radius/external 等
	LimitTime    *time.Time // 过期时间，nil 表示不过期
	Groups       []string
	OTPKey       string // OtpSecret
	PasswordHash string // bcrypt 摘要
	Nickname     string
	Phone        string
	Email        string
	ForcePwd     bool
	DisableOtp   bool
}

// 认证服务需要的组基本信息
type GroupInfo struct {
	Name        string
	AuthProfile json.RawMessage
}
