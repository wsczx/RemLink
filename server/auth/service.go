package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"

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

// SSO 回调会话摘要
type SSOInfo struct {
	Type          string
	From          string
	ClientIP      string
	Group         string
	Redirect      string
	Authenticated bool
	UserID        string
}

// 认证服务
type Service struct {
	sources *Sources
	store   *ChallengeStore
}

func NewService(sources *Sources) *Service {
	return &Service{sources: sources, store: NewChallengeStore(challengeTTL)}
}

// 登记挑战上下文（尚未跑管道），供后续取回连接信息（如客户端证书）
func (s *Service) NewChallenge(token string, conn *ConnInfo) {
	ctx := s.context(token, conn)
	s.store.Save(token, ctx)
}

// 首次认证：装上下文 → 跑管道 → 遇挑战存中间态
func (s *Service) Authenticate(token string, conn *ConnInfo) *PipelineResult {
	return s.authenticate(token, conn, nil)
}

// 首次认证（SSO 已验证身份）：装上下文 → 注入 SSO 身份 → 跑管道 → 遇挑战存中间态
func (s *Service) AuthenticateSSO(token string, conn *ConnInfo, id *SSOIdentity) *PipelineResult {
	return s.authenticate(token, conn, id)
}

func (s *Service) authenticate(token string, conn *ConnInfo, id *SSOIdentity) *PipelineResult {
	defer s.store.Lock(token)()
	ctx := s.context(token, conn)
	if id != nil {
		sso := ctx.GetSSO()
		sso.Type = id.Type
		sso.Authenticated = true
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
	s.settleChallenge(token, ctx, result, pr)
	return pr
}

// 从挂起状态恢复管道：取回中间态 → 应用输入 → 复核用户 → 从断点续跑
func (s *Service) Resume(token string, input ChallengeInput, id *SSOIdentity) *PipelineResult {
	defer s.store.Lock(token)()
	ctx, ok := s.store.Get(token)
	if !ok {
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
		sso.Authenticated = true
		sso.UserID = id.UserID
	}

	// 断点期间用户可能已改密、禁用或过期，以数据库为准复核
	if err := s.reloadAndCheckUser(ctx); err != nil {
		return &PipelineResult{
			Result:      StepFail,
			Err:         err,
			CheckFailed: true,
			Username:    ctx.Conn.Username,
			GroupName:   ctx.Conn.GroupName,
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
	s.settleChallenge(token, ctx, result, pr)
	return pr
}

// 是否存在挂起的挑战（用于区分首次认证与断点恢复）
func (s *Service) HasChallenge(token string) bool {
	_, ok := s.store.Get(token)
	return ok
}

func (s *Service) PeerCert(token string) (*x509.Certificate, *tls.ConnectionState, bool) {
	ctx, ok := s.store.Get(token)
	if !ok || ctx.Conn.TLS == nil || len(ctx.Conn.TLS.PeerCertificates) == 0 {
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
func (s *Service) ReloadUser(token string) error {
	ctx, ok := s.store.Get(token)
	if !ok {
		return fmt.Errorf("认证会话已过期或无效")
	}
	s.reloadUserInfo(ctx)
	return nil
}

// 登记 SSO 待回调会话
func (s *Service) BeginSSO(token, group, ssoType, from, clientIP, redirect string) {
	ctx := &Context{
		Sources: s.sources,
		Conn:    ConnInfo{GroupName: group},
		SSO: &SSOState{
			Type:     ssoType,
			From:     from,
			ClientIP: clientIP,
			Redirect: redirect,
		},
	}
	s.store.Save(token, ctx)
}

// 读取 SSO 待回调会话状态
func (s *Service) SSOPending(token string) (*SSOInfo, bool) {
	ctx, ok := s.store.Get(token)
	if !ok || ctx.SSO == nil {
		return nil, false
	}
	return &SSOInfo{
		Type:          ctx.SSO.Type,
		From:          ctx.SSO.From,
		ClientIP:      ctx.SSO.ClientIP,
		Group:         ctx.Conn.GroupName,
		Redirect:      ctx.SSO.Redirect,
		Authenticated: ctx.SSO.Authenticated,
	}, true
}

// 标记 SSO 回调完成，写入认证身份
func (s *Service) CompleteSSO(token, ssoType, group, userID, nickname string) bool {
	if token == "" {
		return false
	}
	ctx, ok := s.store.Get(token)
	if !ok {
		ctx = &Context{Sources: s.sources}
	}
	if group != "" {
		ctx.Conn.GroupName = group
	}
	sso := ctx.GetSSO()
	sso.Type = ssoType
	sso.Authenticated = true
	sso.UserID = userID
	if nickname != "" {
		ctx.Conn.Nickname = nickname
	}
	s.store.Save(token, ctx)
	return true
}

// 记录挑战上下文中的手机号（短信挑战用）
func (s *Service) SetSMSPhone(token, phone string) {
	ctx, ok := s.store.Get(token)
	if !ok {
		return
	}
	ctx.GetSMS().Phone = phone
	s.store.Save(token, ctx)
}

// 取回挑战上下文中的手机号（短信挑战用）
func (s *Service) SMSPhone(token string) string {
	ctx, ok := s.store.Get(token)
	if !ok || ctx.SMS == nil {
		return ""
	}
	return ctx.SMS.Phone
}

// 取回挑战上下文中的用户信息
func (s *Service) UserInfo(token string) (*UserInfo, bool) {
	ctx, ok := s.store.Get(token)
	if !ok || ctx.UserInfo == nil {
		return nil, false
	}
	return ctx.UserInfo, true
}

// 标记 WebAuth 流程已完成（供原生端凭 SSO token 直接建会话）
func (s *Service) MarkWebAuthDone(token, username, nickname, group string) bool {
	ctx, ok := s.store.Get(token)
	if !ok {
		return false
	}
	sso := ctx.GetSSO()
	sso.WebAuthCompleted = true
	sso.WebAuthUsername = username
	sso.WebAuthNickname = nickname
	sso.WebAuthGroup = group
	if nickname != "" {
		ctx.Conn.Nickname = nickname
	}
	s.store.Save(token, ctx)
	return true
}

// 读取 WebAuth 完成标记
func (s *Service) WebAuthDone(token string) (username, nickname, group string, ok bool) {
	ctx, found := s.store.Get(token)
	if !found || ctx.SSO == nil || !ctx.SSO.WebAuthCompleted {
		return "", "", "", false
	}
	return ctx.SSO.WebAuthUsername, ctx.SSO.WebAuthNickname, ctx.SSO.WebAuthGroup, true
}

// 取出已通过 SSO 回调验证的身份
func (s *Service) SSOIdentity(token string) (user, group, ssoType string, ok bool) {
	ctx, found := s.store.Get(token)
	if !found || ctx.SSO == nil || !ctx.SSO.Authenticated {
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

// 定时清理过期挑战，随 ctx 退出
func (s *Service) StartCleanup(ctx context.Context) {
	ticker := time.NewTicker(challengeTTL)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.store.Cleanup()
		}
	}
}

// 清理过期挑战，返回清理数量
func (s *Service) Cleanup() int {
	return s.store.Cleanup()
}

// 认证结束后处置挑战中间态：挂起则保留（供断点恢复），通过则保留供 MarkWebAuthDone，失败则清除
func (s *Service) settleChallenge(token string, ctx *Context, result StepResult, pr *PipelineResult) {
	if result == StepPending {
		pr.Token = s.challengeToken(token, ctx)
		return
	}
	if result == StepPass && token != "" {
		s.store.Save(token, ctx)
		return
	}
	if result == StepFail && token != "" {
		s.store.Delete(token)
	}
}

// 挑战 token：已有挑战态则沿用，否则生成新的并保存中间态
func (s *Service) challengeToken(token string, ctx *Context) string {
	if token != "" {
		if _, ok := s.store.Get(token); ok {
			s.store.Save(token, ctx)
			return token
		}
	}
	nt := utils.RandomHex(32)
	s.store.Save(nt, ctx)
	return nt
}

// 取回或新建上下文，并把本次连接信息合入
func (s *Service) context(token string, conn *ConnInfo) *Context {
	ctx, ok := s.store.Get(token)
	if !ok {
		ctx = &Context{}
	}
	ctx.Sources = s.sources
	if conn != nil {
		mergeConn(&ctx.Conn, conn)
	}
	return ctx
}

// 连接信息合入：非零字段覆盖，空值保留原值
func mergeConn(dst *ConnInfo, src *ConnInfo) {
	if src.Username != "" {
		dst.Username = src.Username
	}
	if src.Nickname != "" {
		dst.Nickname = src.Nickname
	}
	if src.Password != "" {
		dst.Password = src.Password
	}
	if src.GroupName != "" {
		dst.GroupName = src.GroupName
	}
	if src.RemoteAddr != "" {
		dst.RemoteAddr = src.RemoteAddr
	}
	if src.UserAgent != "" {
		dst.UserAgent = src.UserAgent
	}
	if src.MacAddr != "" {
		dst.MacAddr = src.MacAddr
	}
	if src.DeviceID != "" {
		dst.DeviceID = src.DeviceID
	}
	if src.DeviceType != "" {
		dst.DeviceType = src.DeviceType
	}
	if src.PlatformVer != "" {
		dst.PlatformVer = src.PlatformVer
	}
	if src.TLS != nil {
		dst.TLS = src.TLS
	}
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
		Result:    result,
		Err:       err,
		Username:  ctx.Conn.Username,
		GroupName: ctx.Conn.GroupName,
		Info:      ctx.LogInfo(),
	}

	if ctx.UserInfo != nil && ctx.UserInfo.LimitTime != nil {
		pr.LimitTime = ctx.UserInfo.LimitTime
	}

	if result == StepPending {
		if c := pipeline.GetChallenger(); c != nil {
			pr.Challenge = c.Challenge()
			decorateChallenge(pr.Challenge, ctx)
		}
		idx := pipeline.ChallengeStep()
		ctx.SetStepIdx(idx)
		ctx.SetPassedSteps(ctx.PassedSteps())
		if idx >= 0 && idx < len(pipeline.Steps) {
			ctx.SetChallengeStep(pipeline.Steps[idx].Name())
		}
		pr.State = PipelineState{StepIdx: idx, PassedSteps: ctx.PassedSteps()}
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
		ctx.SetUserInfo(loginUserToAuthInfo(ctx.Conn.Username, &u))
	}
}

// 重新加载用户信息到上下文（强制以数据库为准）
func (s *Service) reloadUserInfo(ctx *Context) {
	if ctx.Conn.Username == "" {
		return
	}
	if u, err := s.sources.Users.Get(ctx.Conn.Username); err == nil {
		ctx.SetUserInfo(loginUserToAuthInfo(ctx.Conn.Username, &u))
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
	ctx.SetUserInfo(loginUserToAuthInfo(ctx.Conn.Username, &u))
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
