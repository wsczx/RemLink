package auth

import (
	"crypto/tls"
	"strings"
	"time"
)

// 保存客户端连接信息
type ConnInfo struct {
	Username    string
	Nickname    string
	Password    string
	GroupName   string
	RemoteAddr  string
	UserAgent   string
	MacAddr     string
	DeviceID    string
	DeviceType  string
	PlatformVer string
	TLS         *tls.ConnectionState
}

// 保存认证所需的用户信息
type UserInfo struct {
	Username   string
	Nickname   string
	Type       string
	Groups     []string
	OtpSecret  string
	DisableOtp bool
	LimitTime  *time.Time
	Phone      string
	Email      string
	ForcePwd   bool // 强制改密
}

// 返回账号及昵称
func (u UserInfo) DisplayName() string {
	if u.Nickname == "" {
		return u.Username
	}
	return u.Username + "(" + u.Nickname + ")"
}

type AuthState string

const (
	StatePipeline    AuthState = "pipeline"
	StateSSOPending  AuthState = "sso-pending"
	StateSSODone     AuthState = "sso-done"
	StateSSOForcePwd AuthState = "sso-force-pwd"
	StateForcePwd    AuthState = "force-pwd"
	StateWebAuthDone AuthState = "webauth-done"
)

// 保存一次认证流程的上下文
type Context struct {
	*Data
	Conn     ConnInfo
	UserInfo *UserInfo
	Identity string // 身份断言（证书 CN 等），供管道末尾一致性检查

	OTP    *OTPState
	SMS    *SMSState
	RADIUS *RADIUSState
	SSO    *SSOState

	state         AuthState
	info          string
	passedSteps   []string
	stepIdx       int    // 管道暂停步号（Resume 断点），由域内在 StepPending 时记录
	challengeStep string // 挂起的步骤名，用于把挑战输入投递到对应认证器
}

func (c *Context) State() AuthState {
	if c == nil || c.state == "" {
		return StatePipeline
	}
	return c.state
}

func (c *Context) Transition(target AuthState) bool {
	if c == nil {
		return false
	}
	from := c.state
	if from == target {
		return true
	}
	if from == "" && target == StatePipeline {
		c.state = target
		return true
	}
	allowed := map[AuthState]map[AuthState]bool{
		"":               {StateSSOPending: true, StateSSODone: true},
		StatePipeline:    {StateSSOPending: true, StateWebAuthDone: true, StateSSOForcePwd: true, StateForcePwd: true},
		StateSSOPending:  {StateSSODone: true},
		StateSSODone:     {StateSSOForcePwd: true},
		StateSSOForcePwd: {StateSSODone: true},
		StateForcePwd:    {StatePipeline: true},
	}
	if !allowed[from][target] {
		return false
	}
	c.state = target
	return true
}

func (c *Context) SetInfo(s string) {
	c.info = s
}

// 保存连接快照
func (c *Context) SetConn(conn ConnInfo) {
	if c != nil {
		c.Conn = conn
	}
}

func (c *Context) SetUsername(username string) {
	if c != nil {
		c.Conn.Username = username
	}
}

func (c *Context) SetGroupName(name string) {
	if c != nil {
		c.Conn.GroupName = name
	}
}

func (c *Context) SetNickname(name string) {
	if c != nil {
		c.Conn.Nickname = name
	}
}

func (c *Context) SetRemoteAddr(addr string) {
	if c != nil {
		c.Conn.RemoteAddr = addr
	}
}

func (c *Context) SetTLS(state *tls.ConnectionState) {
	if c != nil {
		c.Conn.TLS = state
	}
}

func (c *Context) SetPassword(password string) {
	if c != nil {
		c.Conn.Password = password
	}
}

func (c *Context) AddPassedStep(name string) {
	c.passedSteps = append(c.passedSteps, name)
}

func (c *Context) LogInfo() string {
	// 多步认证优先展示完整流程
	if len(c.passedSteps) > 1 {
		return buildInfoFromSteps(c.passedSteps)
	}
	if c.info != "" {
		return c.info
	}
	return buildInfoFromSteps(c.passedSteps)
}

// 认证步骤的展示名称
var stepNameMap = map[string]string{
	"local":    "本地密码",
	"ldap":     "LDAP",
	"oidc":     "OIDC",
	"radius":   "RADIUS",
	"cert":     "证书",
	"otp":      "OTP",
	"sms":      "短信验证",
	"wxwork":   "企微",
	"feishu":   "飞书",
	"dingtalk": "钉钉",
	"admin":    "管理员认证",
}

func buildInfoFromSteps(steps []string) string {
	if len(steps) == 0 {
		return "认证成功"
	}
	names := make([]string, 0, len(steps))
	for _, s := range steps {
		if n, ok := stepNameMap[s]; ok {
			names = append(names, n)
		} else {
			names = append(names, s)
		}
	}
	return strings.Join(names, "+") + "认证通过"
}

func (c *Context) GetOTP() *OTPState {
	if c.OTP == nil {
		c.OTP = &OTPState{}
	}
	return c.OTP
}

func (c *Context) GetSMS() *SMSState {
	if c.SMS == nil {
		c.SMS = &SMSState{}
	}
	return c.SMS
}

func (c *Context) GetRADIUS() *RADIUSState {
	if c.RADIUS == nil {
		c.RADIUS = &RADIUSState{}
	}
	return c.RADIUS
}

func (c *Context) GetSSO() *SSOState {
	if c.SSO == nil {
		c.SSO = &SSOState{}
	}
	return c.SSO
}

// 回填已通过的步骤列表，供 Resume 从断点恢复
func (c *Context) SetPassedSteps(steps []string) {
	c.passedSteps = steps
}

func (c *Context) PassedSteps() []string {
	return c.passedSteps
}

func (c *Context) SetStepIdx(idx int) {
	c.stepIdx = idx
}

func (c *Context) StepIdx() int {
	return c.stepIdx
}

// 记录挂起的步骤名
func (c *Context) SetChallengeStep(name string) {
	c.challengeStep = name
}

// 挂起的步骤名
func (c *Context) ChallengeStep() string {
	return c.challengeStep
}
