package auth

// 全部内置认证器工厂的显式列表
// 注册由 RegisterProviders 在 app.Init 阶段执行（须早于配置解析）；测试需自行调用完成装配
var providers = []struct {
	Name string
	New  func() Authenticator
}{
	{"admin", func() Authenticator { return &AdminAuth{} }},
	{"cert", func() Authenticator { return &CertAuth{} }},
	{"dingtalk", func() Authenticator { return &DingtalkAuth{} }},
	{"feishu", func() Authenticator { return &FeishuAuth{} }},
	{"forcepwd", func() Authenticator { return &ForcePwd{} }},
	{"ldap", func() Authenticator { return &LDAPAuth{} }},
	{"local", func() Authenticator { return &LocalAuth{} }},
	{"otp", func() Authenticator { return &OTPAuth{} }},
	{"radius", func() Authenticator { return &RADIUSAuth{} }},
	{"sms", func() Authenticator { return &SmsAuth{} }},
	{"wxwork", func() Authenticator { return &WXWorkAuth{} }},
}

// 将全部内置认证器工厂注册到 r。已注册的会被跳过
func RegisterProviders(r *ProviderRegistry) {
	for _, p := range providers {
		if r.IsRegistered(p.Name) {
			continue
		}
		r.Register(p.Name, p.New)
	}
}
