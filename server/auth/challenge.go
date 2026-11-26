package auth

// 保存 OTP 步骤状态
type OTPState struct {
	Code string // OTP动态码
	Sent bool   // 是否已发送过 OTP（防重复发送）
}

// 保存短信验证状态
type SMSState struct {
	Phone string
	Code  string
	Sent  bool
}

// 保存 RADIUS 挑战状态
type RADIUSState struct {
	State         []byte // Access-Challenge 服务端下发的 State，Resume 时须带回
	ChallengeCode string // 二次验证码
	ChallengeMsg  string // 服务端下发的挑战提示
}

// 保存 SSO 认证状态
type SSOState struct {
	Type             string // "wxwork"|"feishu"
	From             string // 来源标记："portal"|"web_auth" 等
	ClientIP         string // 发起登录的客户端地址，回调时校验来源防重放
	Authenticated    bool   // SSO 回调已完成，身份+部门在回调阶段校验
	UserID           string // SSO 返回的用户 ID
	Code             string // OAuth code（管道内 SSO 流程）
	WebAuthCompleted bool   // WebAuth 流程已完成
	WebAuthUsername  string
	WebAuthNickname  string // WebAuth 认证阶段的显示昵称，顺流携带避免反查
	WebAuthGroup     string
	Redirect         string // 登录成功后回跳地址（如 WebVPN 子域名 URL），空则回门户首页
}

// 标识认证挑战类型
type ChallengeType string

const (
	ChallengeOTP      ChallengeType = "otp"       // OTP 动态码输入
	ChallengeSSO      ChallengeType = "sso"       // SSO 重定向
	ChallengeRADIUS   ChallengeType = "radius"    // RADIUS Access-Challenge（二次验证提示）
	ChallengeSMS      ChallengeType = "sms"       // 短信验证码输入
	ChallengeForcePwd ChallengeType = "force_pwd" // 强制改密：原生客户端弹极简改密页 / WebAuth 内联表单
)

// 保存认证器返回的挑战内容
type ChallengeInfo struct {
	Type     ChallengeType  // 挑战类型
	Template string         // XML/HTML 模板名称（handler 层使用）
	Data     map[string]any // 模板数据
	Msg      string         // 挑战提示文案（如 RADIUS 服务端下发提示）
	Phone    string         // 手机号（SMS 挑战，脱敏由 handler 负责）
}
