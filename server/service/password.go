package service

import (
	"errors"
	"fmt"
	"time"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/utils"
)

const (
	ResetTokenPurpose = "portal_reset_password"
	// 密码重置令牌有效期（秒）
	ResetTokenTTL = 900
)

var (
	ErrResetTokenExpired = errors.New("重置链接已过期，请重新申请")
	ErrResetTokenInvalid = errors.New("无效的重置链接")
	ErrUserUnavailable   = errors.New("用户不存在或已停用")
	ErrExternalUser      = errors.New("外部认证用户请到对应身份源修改密码")
	ErrOldPassword       = errors.New("旧密码错误")
)

// 密码重置令牌解析后的业务声明
type ResetClaims struct {
	JTI    string
	UserID int
}

// 签发带 jti 的密码重置令牌；一次性由调用方标记保证
func (s *Service) IssueResetToken(user *dbdata.User) (string, error) {
	jti := fmt.Sprintf("%d_%d", user.Id, time.Now().UnixNano())
	token, err := s.tokenManager.Issue(map[string]any{
		"purpose": ResetTokenPurpose,
		"user_id": user.Id,
		"jti":     jti,
	}, time.Now().Unix()+ResetTokenTTL)
	if err != nil {
		return "", err
	}
	return token, nil
}

// 解析并校验密码重置令牌的用途与声明
// 令牌本身无效/过期返回 ErrResetTokenExpired；用途不符或缺 jti 返回 ErrResetTokenInvalid
func (s *Service) ParseResetClaims(token string) (ResetClaims, error) {
	data, err := s.tokenManager.Get(token)
	if err != nil {
		return ResetClaims{}, ErrResetTokenExpired
	}
	if purpose, _ := data["purpose"].(string); purpose != ResetTokenPurpose {
		return ResetClaims{}, ErrResetTokenInvalid
	}
	jti, _ := data["jti"].(string)
	if jti == "" {
		return ResetClaims{}, ErrResetTokenInvalid
	}
	userID, ok := data["user_id"].(float64)
	if !ok || userID < 1 {
		return ResetClaims{}, ErrResetTokenInvalid
	}
	return ResetClaims{JTI: jti, UserID: int(userID)}, nil
}

// 载入可自助改密的本地用户（要求启用且非外部认证）
func (s *Service) LocalPasswordUser(userID int) (*dbdata.User, error) {
	user := &dbdata.User{}
	if err := s.users.FindByID(userID, user); err != nil || user.Status != 1 {
		return nil, ErrUserUnavailable
	}
	if user.Type != "" && user.Type != "local" {
		return nil, ErrExternalUser
	}
	return user, nil
}

// 写入已哈希的口令并吊销该用户全部门户 JWT，返回吊销数
// 拆出哈希步骤是为了让调用方能在写库前插入一次性令牌标记
func (s *Service) CommitPassword(username, hashed string) (int, error) {
	if err := s.users.UpdatePassword(username, hashed); err != nil {
		return 0, err
	}
	return s.tokenManager.RevokeSubject(username)
}

// 校验本地口令
func (s *Service) VerifyLocalPassword(user *dbdata.User, password string) error {
	if password == "" || !utils.VerifyPassword(password, user.PinCode) {
		return fmt.Errorf("密码错误")
	}
	return nil
}

// 校验旧口令，写入新口令并吊销门户会话，返回吊销数
// 新口令的复杂度校验由调用方在解析请求时完成（需向用户回显具体策略要求）
func (s *Service) ChangeLocalPassword(user *dbdata.User, oldPwd, newPwd string) (int, error) {
	if oldPwd == "" || !utils.VerifyPassword(oldPwd, user.PinCode) {
		return 0, ErrOldPassword
	}
	hashed, err := utils.PasswordHash(newPwd)
	if err != nil {
		return 0, err
	}
	return s.CommitPassword(user.Username, hashed)
}

// 强制改密：写入新口令、吊销会话并重载认证上下文
func (s *Service) ForcePasswordChange(ctx *auth.Context, newPassword string) error {
	if ctx == nil || ctx.Conn.Username == "" {
		return fmt.Errorf("认证会话已过期或无效")
	}
	username := ctx.Conn.Username
	if err := utils.CheckPasswordPolicy(newPassword); err != nil {
		return err
	}
	hashed, err := utils.PasswordHash(newPassword)
	if err != nil {
		return err
	}
	n, err := s.CommitPassword(username, hashed)
	if err != nil {
		return err
	}
	if n > 0 {
		base.Info("强制改密，已吊销", n, "个有效会话:", username)
	}
	return s.authService.ReloadUser(ctx)
}
