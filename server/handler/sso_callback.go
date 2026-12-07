package handler

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
)

// 三端（原生 XML 回调 / WebAuth 回调 / 门户）共用
type ssoCallback interface {
	getUser(code string) (userID, name string, err error) // 用授权码获取 (用户ID, 昵称)
	checkDept(userID string) error                        // 部门过滤
	isBlocked(userID string) bool                         // 拒绝名单
	isAllowed(userID string) bool                         // 允许的用户名单
}

func (h *SSOHandler) CallbackFor(ssoType, groupName string) (ssoCallback, error) {
	resolve, ok := h.callbacks[ssoType]
	if !ok {
		return nil, fmt.Errorf("不支持的 SSO 类型: %s", ssoType)
	}
	return resolve(groupName)
}

var errSSOBlocked = errors.New("用户已被拒绝登录")

// 执行拒绝名单、允许的用户、部门过滤（回调共用）
// 允许的用户与允许部门是并集；两者都为空表示不限制
func ssoAuthorize(cb ssoCallback, userID string) error {
	if cb.isBlocked(userID) {
		return errSSOBlocked
	}
	if cb.isAllowed(userID) {
		return nil
	}
	if err := cb.checkDept(userID); err != nil {
		return err
	}
	return nil
}

// 处理 SSO 回调公共流程：参数校验 → state 校验（防重放/IP 绑定）→
// 换取用户 → 访问控制 → 完成登录
func (h *SSOHandler) ssoCallbackHandler(w http.ResponseWriter, r *http.Request, ssoType, name string) {
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")

	if code == "" || state == "" {
		base.Error(name + "认证回调缺少参数")
		http.Error(w, "缺少认证参数", http.StatusBadRequest)
		return
	}

	pending, groupname, ok := h.verifySAMLPending(w, r, state)
	if !ok {
		return
	}

	cb, err := h.CallbackFor(ssoType, groupname)
	if err != nil {
		base.Error("获取"+name+"配置失败", err)
		SAMLError(w, err)
		return
	}

	userID, _, err := cb.getUser(code)
	if err != nil {
		base.Error(name+"用户信息获取失败", err)
		SAMLError(w, err)
		return
	}

	// 部门过滤 + 拒绝名单：在回调阶段完成校验，避免后续管道绕过
	if err := ssoAuthorize(cb, userID); err != nil {
		base.Error(name+"访问控制校验失败:", err)
		SAMLError(w, err)
		return
	}

	h.finishSAMLOAuth(w, r, state, ssoType, userID, pending)
}

type wxworkSSOCallback struct {
	cfg *auth.WXWorkConfig
}

func (c *wxworkSSOCallback) getUser(code string) (string, string, error) {
	return c.cfg.GetUser(code)
}

func (c *wxworkSSOCallback) checkDept(userID string) error {
	allowedDepts := c.cfg.ParseDepartments()
	if len(allowedDepts) == 0 {
		return nil
	}
	ok, err := c.cfg.CheckUserDepartment(userID, allowedDepts)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("用户不在允许的部门范围内")
	}
	return nil
}

func (c *wxworkSSOCallback) isBlocked(userID string) bool {
	blocked := c.cfg.ParseBlockedUserIDs()
	return len(blocked) > 0 && c.cfg.CheckUserID(userID, blocked)
}

func (c *wxworkSSOCallback) isAllowed(userID string) bool {
	allowed := c.cfg.ParseAllowedUserIDs()
	return len(allowed) > 0 && c.cfg.CheckUserID(userID, allowed)
}

type feishuSSOCallback struct {
	cfg *auth.FeishuConfig
}

func (c *feishuSSOCallback) getUser(code string) (string, string, error) {
	return c.cfg.GetUser(code)
}

func (c *feishuSSOCallback) checkDept(userID string) error {
	allowedDepts := c.cfg.ParseDepartments()
	if len(allowedDepts) == 0 {
		return nil
	}
	accessToken, err := c.cfg.GetAppAccessToken()
	if err != nil {
		return err
	}
	ok, err := c.cfg.CheckUserDepartment(accessToken, userID, allowedDepts)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("用户不在允许的部门范围内")
	}
	return nil
}

func (c *feishuSSOCallback) isBlocked(userID string) bool {
	return c.cfg.CheckUserID(userID, c.cfg.ParseBlockedUserIDs()) != nil
}

func (c *feishuSSOCallback) isAllowed(userID string) bool {
	allowed := c.cfg.ParseAllowedUserIDs()
	return len(allowed) > 0 && c.cfg.CheckUserID(userID, allowed) == nil
}

type dingtalkSSOCallback struct {
	cfg   *auth.DingtalkConfig
	token string // getUser 时由 GetUser 返回，供 checkDept 使用
}

func (c *dingtalkSSOCallback) getUser(code string) (string, string, error) {
	userID, name, token, err := c.cfg.GetUser(code)
	c.token = token
	return userID, name, err
}

func (c *dingtalkSSOCallback) checkDept(userID string) error {
	allowed := c.cfg.ParseDepartments()
	if len(allowed) == 0 {
		return nil
	}
	ok, err := c.cfg.CheckUserDepartment(c.token, userID, allowed)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("用户不在允许的部门范围内")
	}
	return nil
}

func (c *dingtalkSSOCallback) isBlocked(userID string) bool {
	return c.cfg.CheckUserID(userID, c.cfg.ParseBlockedUserIDs()) != nil
}

func (c *dingtalkSSOCallback) isAllowed(userID string) bool {
	allowed := c.cfg.ParseAllowedUserIDs()
	return len(allowed) > 0 && c.cfg.CheckUserID(userID, allowed) == nil
}
