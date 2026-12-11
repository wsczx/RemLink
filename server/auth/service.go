package auth

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"

	"github.com/wsczx/remlink/pkg/utils"
)

// 挑战输入：客户端本轮提交的凭据与本次连接信息
type ChallengeInput struct {
	Username    string
	Password    string
	HasPassword bool // 是否用本次密码覆盖已有密码（原生端每次提交都带密码）
	Phone       string
	Code        string // 通用验证码（门户单一输入框）
	OTPCode     string // 动态码 / RADIUS 二次挑战码
	SMSCode     string
	RemoteAddr  string
	TLS         *tls.ConnectionState
}

// 已验证的 SSO 身份
type SSOIdentity struct {
	UserID string // SSO 返回的用户 ID
	Type   string // SSO 类型："wxwork"|"feishu" 等
}

type WebAuthIdentity struct {
	Username string
	Nickname string
}

// SSO 回调会话摘要
type SSOInfo struct {
	Type     string
	From     string
	ClientIP string
	Group    string
	Redirect string
	UserID   string
}

// 开始 SSO 所需的请求信息
type SSORequest struct {
	Type     string
	From     string
	Redirect string
}

// 认证服务
type Service struct {
	sources *Sources
}

func NewService(sources *Sources) *Service {
	return &Service{sources: sources}
}

// 绑定认证服务数据源
// 上下文生命周期由调用方持有
func (s *Service) bind(ctx *Context) *Context {
	if ctx == nil {
		return nil
	}
	ctx.Sources = s.sources
	return ctx
}

// 新建认证上下文，并保存连接信息
func (s *Service) NewContext(conn *ConnInfo) *Context {
	ctx := &Context{Sources: s.sources}
	if conn != nil {
		ctx.Conn = *conn
	}
	return ctx
}

// 执行首次认证管道
func (s *Service) Authenticate(ctx *Context) *PipelineResult {
	return s.authenticate(s.bind(ctx), nil)
}

// 执行首次管道并注入已验证的 SSO 身份
func (s *Service) AuthenticateSSO(ctx *Context, id *SSOIdentity) *PipelineResult {
	return s.authenticate(s.bind(ctx), id)
}

func (s *Service) authenticate(ctx *Context, id *SSOIdentity) *PipelineResult {
	if ctx == nil {
		return &PipelineResult{Result: StepFail, Err: fmt.Errorf("认证会话已过期或无效")}
	}
	if id != nil {
		sso := ctx.GetSSO()
		sso.Type = id.Type
		sso.UserID = id.UserID
	}

	profile, err := s.profile(ctx.Conn.GroupName)
	if err != nil {
		return &PipelineResult{Result: StepFail, Err: err}
	}

	pipeline, err := GetPipeline(*profile, s.sources)
	if err != nil {
		return &PipelineResult{Result: StepFail, Err: err}
	}
	pipeline.insertForcePwd()

	// 管道含 otp 且首步非 local 时，提前加载用户信息供后续步骤共享
	if profile.HasStep("otp") && profile.Step[0].Type != "local" {
		s.loadUserInfo(ctx)
	}

	result, err := pipeline.Run(ctx)
	pr := s.pipelineResult(ctx, result, err, pipeline)
	pr.PrevStepIdx = -1
	return pr
}

// 应用挑战输入并从断点恢复管道
func (s *Service) Resume(ctx *Context, input ChallengeInput, id *SSOIdentity) *PipelineResult {
	ctx = s.bind(ctx)
	if ctx == nil {
		return &PipelineResult{Result: StepFail, Err: fmt.Errorf("认证会话已过期或无效")}
	}

	// 身份与连接来源以会话为准，恢复阶段不接受请求体重置
	input.Username = ""
	input.RemoteAddr = ""
	input.TLS = nil
	s.applyInput(ctx, input)
	if id != nil {
		sso := ctx.GetSSO()
		sso.Type = id.Type
		sso.UserID = id.UserID
	}

	// 断点期间用户可能已改密、禁用或过期，以数据库为准复核
	if err := s.reloadAndCheckUser(ctx); err != nil {
		return &PipelineResult{
			Result:      StepFail,
			Err:         err,
			CheckFailed: true,
		}
	}

	profile, err := s.profile(ctx.Conn.GroupName)
	if err != nil {
		return &PipelineResult{Result: StepFail, Err: err}
	}

	pipeline, err := GetPipeline(*profile, s.sources)
	if err != nil {
		return &PipelineResult{Result: StepFail, Err: err}
	}
	pipeline.insertForcePwd()

	prev := ctx.StepIdx()
	result, err := pipeline.Resume(ctx, prev)
	pr := s.pipelineResult(ctx, result, err, pipeline)
	pr.PrevStepIdx = prev
	return pr
}

// 是否已有挂起挑战断点；仅用于区分 OTP/SMS 的恢复提交
func (s *Service) HasPendingChallenge(ctx *Context) bool {
	return ctx != nil && (ctx.ChallengeStep() != "" || ctx.StepIdx() > 0 || len(ctx.PassedSteps()) > 0)
}

func (s *Service) PeerCert(ctx *Context) (*x509.Certificate, *tls.ConnectionState, bool) {
	if ctx == nil || ctx.Conn.TLS == nil || len(ctx.Conn.TLS.PeerCertificates) == 0 {
		return nil, nil, false
	}
	return ctx.Conn.TLS.PeerCertificates[0], ctx.Conn.TLS, true
}

// 从客户端证书提取身份与组名
func (s *Service) CertIdentity(cert *x509.Certificate) (user, group string, ok bool) {
	if cert == nil {
		return "", "", false
	}
	user = cert.Subject.CommonName
	if len(cert.Subject.OrganizationalUnit) == 0 {
		return "", "", false
	}
	group = cert.Subject.OrganizationalUnit[0]
	if user == "" || group == "" {
		return "", "", false
	}
	return user, group, true
}

// 重新加载用户信息（强制改密后调用，使 ForcePwd 标记以数据库为准）
func (s *Service) ReloadUser(ctx *Context) error {
	ctx = s.bind(ctx)
	if ctx == nil {
		return fmt.Errorf("认证会话已过期或无效")
	}
	s.reloadUserInfo(ctx)
	return nil
}

// 登记 SSO 待回调会话
func (s *Service) BeginSSO(ctx *Context, request *SSORequest) bool {
	ctx = s.bind(ctx)
	if ctx == nil || request == nil || !ctx.Transition(StateSSOPending) {
		return false
	}
	ctx.SSO = &SSOState{
		Type:     request.Type,
		From:     request.From,
		ClientIP: ctx.Conn.RemoteAddr,
		Redirect: request.Redirect,
	}
	return true
}

// 读取 SSO 待回调会话状态
func (s *Service) SSOPending(ctx *Context) (*SSOInfo, bool) {
	ctx = s.bind(ctx)
	if ctx == nil || ctx.SSO == nil {
		return nil, false
	}
	return &SSOInfo{
		Type:     ctx.SSO.Type,
		From:     ctx.SSO.From,
		ClientIP: ctx.SSO.ClientIP,
		Group:    ctx.Conn.GroupName,
		Redirect: ctx.SSO.Redirect,
	}, true
}

// 将已验证的 SSO 身份写入管道会话，不改变会话状态
func (s *Service) SetSSOIdentity(ctx *Context, identity *SSOIdentity) bool {
	ctx = s.bind(ctx)
	if ctx == nil || identity == nil {
		return false
	}
	sso := ctx.GetSSO()
	if identity.Type != "" {
		sso.Type = identity.Type
	}
	sso.UserID = identity.UserID
	return true
}

// 标记 SSO 回调完成，写入认证身份
func (s *Service) CompleteSSO(ctx *Context, identity *SSOIdentity) bool {
	ctx = s.bind(ctx)
	if ctx == nil || identity == nil {
		return false
	}
	if !ctx.Transition(StateSSODone) {
		return false
	}
	sso := ctx.GetSSO()
	if identity.Type != "" {
		sso.Type = identity.Type
	}
	sso.UserID = identity.UserID
	return true
}

// 将 SSO 会话标记为强制改密中
func (s *Service) BeginSSOForcePwd(ctx *Context) bool {
	ctx = s.bind(ctx)
	if ctx == nil {
		return false
	}
	return ctx.Transition(StateSSOForcePwd)
}

// 将管道会话标记为强制改密中
func (s *Service) BeginForcePwd(ctx *Context) bool {
	ctx = s.bind(ctx)
	if ctx == nil {
		return false
	}
	return ctx.Transition(StateForcePwd)
}

// 记录挑战上下文中的手机号（短信挑战用）
func (s *Service) SetSMSPhone(ctx *Context, phone string) {
	ctx = s.bind(ctx)
	if ctx == nil {
		return
	}
	ctx.GetSMS().Phone = phone
}

// 取回挑战上下文中的手机号（短信挑战用）
func (s *Service) SMSPhone(ctx *Context) string {
	ctx = s.bind(ctx)
	if ctx == nil || ctx.SMS == nil {
		return ""
	}
	return ctx.SMS.Phone
}

// 取回挑战上下文中的用户信息
func (s *Service) UserInfo(ctx *Context) (*UserInfo, bool) {
	ctx = s.bind(ctx)
	if ctx == nil || ctx.UserInfo == nil {
		return nil, false
	}
	return ctx.UserInfo, true
}

// 标记 WebAuth 流程已完成（供原生端凭 SSO token 直接建会话）
func (s *Service) MarkWebAuthDone(ctx *Context, identity *WebAuthIdentity) bool {
	ctx = s.bind(ctx)
	if ctx == nil || identity == nil || !ctx.Transition(StateWebAuthDone) {
		return false
	}
	sso := ctx.GetSSO()
	sso.WebAuthUser = identity.Username
	sso.WebAuthName = identity.Nickname
	sso.WebAuthGroup = ctx.Conn.GroupName
	if identity.Nickname != "" {
		ctx.Conn.Nickname = identity.Nickname
	}
	return true
}

// 读取 WebAuth 完成标记
func (s *Service) WebAuthDone(ctx *Context) (username, nickname, group string, ok bool) {
	ctx = s.bind(ctx)
	if ctx == nil || ctx.State() != StateWebAuthDone || ctx.SSO == nil {
		return "", "", "", false
	}
	return ctx.SSO.WebAuthUser, ctx.SSO.WebAuthName, ctx.SSO.WebAuthGroup, true
}

// 取出已通过 SSO 回调验证的身份
func (s *Service) SSOIdentity(ctx *Context) (user, group, ssoType string, ok bool) {
	ctx = s.bind(ctx)
	if ctx == nil || ctx.SSO == nil || (ctx.State() != StateSSODone && ctx.State() != StateSSOForcePwd) {
		return "", "", "", false
	}
	return ctx.SSO.UserID, ctx.Conn.GroupName, ctx.SSO.Type, true
}

// 返回组的 SSO 类型：认证管道中包含 SSO 步骤即返回该步骤类型
func (s *Service) SSOType(groupName string) string {
	profile, err := s.profile(groupName)
	if err != nil {
		return ""
	}
	for _, step := range profile.Step {
		if Registry.IsSSOType(step.Type) {
			return step.Type
		}
	}
	return ""
}

// 判断证书自动认证是否可行：首步必须为 cert，且后续不能出现需要交互的步骤
func (s *Service) CertAutoAuth(groupName string) bool {
	profile, err := s.profile(groupName)
	if err != nil {
		return false
	}
	if profile.Step[0].Type != "cert" {
		return false
	}
	for _, step := range profile.Step {
		switch step.Type {
		case "ldap", "local", "radius":
			return false
		}
	}
	return true
}

// 返回 SSO 浏览器模式（"external" 表示使用默认浏览器，否则为空）
func (s *Service) SSOBrowserMode(ssoType, groupName string) string {
	useDefaultBrowser, err := s.sources.Groups.SSOUseDefaultBrowser(groupName, ssoType)
	if err != nil {
		return ""
	}
	if useDefaultBrowser {
		return "external"
	}
	return ""
}

// 应用挑战输入到上下文
func (s *Service) applyInput(ctx *Context, input ChallengeInput) {
	if input.Username != "" {
		ctx.Conn.Username = input.Username
	}
	if input.HasPassword {
		ctx.Conn.Password = input.Password
	}
	if input.Phone != "" {
		ctx.GetSMS().Phone = input.Phone
	}
	if input.RemoteAddr != "" {
		ctx.Conn.RemoteAddr = input.RemoteAddr
	}
	if input.TLS != nil {
		ctx.Conn.TLS = input.TLS
	}
	s.applyCode(ctx, input)
}

// 验证码按当前挂起步骤投递；通用验证码写入全部位置
func (s *Service) applyCode(ctx *Context, input ChallengeInput) {
	if input.Code != "" {
		ctx.GetOTP().Code = input.Code
		ctx.GetRADIUS().ChallengeCode = input.Code
		ctx.GetSMS().Code = input.Code
		return
	}
	switch ctx.ChallengeStep() {
	case "otp":
		ctx.GetOTP().Code = input.OTPCode
	case "radius":
		ctx.GetRADIUS().ChallengeCode = input.OTPCode
	case "sms":
		ctx.GetSMS().Code = input.SMSCode
	}
}

// 将管道执行结果封装为 PipelineResult
func (s *Service) pipelineResult(ctx *Context, result StepResult, err error, pipeline *Pipeline) *PipelineResult {
	pr := &PipelineResult{
		Result: result,
		Err:    err,
		Info:   ctx.LogInfo(),
	}

	if result == StepPending {
		if c := pipeline.GetChallenger(); c != nil {
			pr.Challenge = c.Challenge()
			decorateChallenge(pr.Challenge, ctx)
		}
		idx := pipeline.ChallengeStep()
		ctx.SetStepIdx(idx)
		if idx >= 0 && idx < len(pipeline.Steps) {
			ctx.SetChallengeStep(pipeline.Steps[idx].Name())
		}
	}

	return pr
}

// 从中间态补齐挑战展示数据，避免 handler 触碰认证器中间态
func decorateChallenge(ch *ChallengeInfo, ctx *Context) {
	if ch == nil {
		return
	}
	if ch.Msg == "" && ctx.RADIUS != nil {
		ch.Msg = ctx.RADIUS.ChallengeMsg
	}
	if ch.Phone == "" && ctx.SMS != nil {
		ch.Phone = ctx.SMS.Phone
	}
}

// 加载用户信息到上下文（已加载则跳过，避免重复查库；查库失败静默忽略）
func (s *Service) loadUserInfo(ctx *Context) {
	if ctx.Conn.Username == "" || ctx.UserInfo != nil {
		return
	}
	if u, err := s.sources.Users.Get(ctx.Conn.Username); err == nil {
		ctx.UserInfo = loginUserToAuthInfo(ctx.Conn.Username, &u)
	}
}

// 重新加载用户信息到上下文（强制以数据库为准）
func (s *Service) reloadUserInfo(ctx *Context) {
	if ctx.Conn.Username == "" {
		return
	}
	if u, err := s.sources.Users.Get(ctx.Conn.Username); err == nil {
		ctx.UserInfo = loginUserToAuthInfo(ctx.Conn.Username, &u)
	}
}

// 重新加载并复核用户状态（停用或过期一律拒绝）
func (s *Service) reloadAndCheckUser(ctx *Context) error {
	if ctx.Conn.Username == "" {
		return nil
	}
	u, err := s.sources.Users.Get(ctx.Conn.Username)
	if err != nil {
		if utils.CheckErrNotFound(err) {
			// 本地无此用户（三方源未同步），无状态可复核
			return nil
		}
		return fmt.Errorf("查询用户失败: %w", err)
	}
	if u.Status != 1 {
		return fmt.Errorf("用户已被禁用")
	}
	if utils.IsExpired(u.LimitTime) {
		return fmt.Errorf("用户已过期")
	}
	ctx.UserInfo = loginUserToAuthInfo(ctx.Conn.Username, &u)
	return nil
}

func (s *Service) profile(groupName string) (*GroupAuthProfile, error) {
	g, err := s.group(groupName)
	if err != nil {
		return nil, err
	}
	return ParseAuthProfile(g.AuthProfile)
}

func (s *Service) group(name string) (*GroupInfo, error) {
	ok, err := s.sources.Groups.Enabled(name)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("用户组(%s)已禁用", name)
	}
	profile, err := s.sources.Groups.AuthProfile(name)
	if err != nil {
		return nil, err
	}
	return &GroupInfo{Name: name, AuthProfile: profile}, nil
}

func loginUserToAuthInfo(username string, u *LoginUser) *UserInfo {
	return &UserInfo{
		Username:   username,
		Nickname:   u.Nickname,
		Type:       u.Type,
		Groups:     u.Groups,
		OtpSecret:  u.OTPKey,
		DisableOtp: u.DisableOtp,
		LimitTime:  u.LimitTime,
		Phone:      u.Phone,
		Email:      u.Email,
		ForcePwd:   u.ForcePwd,
	}
}
