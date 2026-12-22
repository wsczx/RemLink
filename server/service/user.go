package service

import (
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/utils"
)

func sameGroups(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	counts := make(map[string]int, len(a))
	for _, group := range a {
		counts[group]++
	}
	for _, group := range b {
		counts[group]--
		if counts[group] < 0 {
			return false
		}
	}
	return true
}

// 补全默认口令并保存，返回明文口令与口令是否变更
// 新建未填口令时随机生成；修改未填时沿用原口令；显式填写视为变更
func (s *Service) storeUser(data *dbdata.User) (plainPwd string, pwdChanged bool, err error) {
	if data.PinCode == "" {
		var exist dbdata.User
		if data.Id > 0 && s.users.FindByID(data.Id, &exist) == nil {
			data.PinCode = exist.PinCode
		} else {
			data.PinCode = utils.RandomRunes(8)
			pwdChanged = true
		}
	} else {
		pwdChanged = true
	}
	plainPwd = data.PinCode

	if err := s.users.SetUser(data); err != nil {
		return "", false, err
	}
	return plainPwd, pwdChanged, nil
}

// 应用用户变更：刷新在线缓存、停用断线、必要时吊销门户 JWT
func (s *Service) ApplyUserChange(data *dbdata.User, pwdChanged bool) error {
	return s.applyUserChange(data, pwdChanged, false, false)
}

func (s *Service) applyUserChange(data *dbdata.User, pwdChanged, groupsChanged, policyChanged bool) error {
	if s.userResolver != nil {
		s.userResolver.Invalidate(data.Username)
	}
	s.sessionManager.UpdateUserLimitTime(data.Username, data.LimitTime)
	if data.Status != 1 {
		s.sessionManager.CloseUserSessions(data.Username, dbdata.UserLogoutAdmin)
	}
	// 组归属或个人策略变化会改变会话的有效配置，统一失效在线会话
	if groupsChanged || policyChanged {
		s.invalidateSessions(newOfflineList([]string{data.Username}, nil, nil), dbdata.UserLogoutUser)
	}
	if pwdChanged || groupsChanged || data.Status != 1 {
		s.revokeUserTokens([]string{data.Username}, "用户口令/状态变更吊销持久化失败:")
	}
	return nil
}

// 保存用户前预估将断开的连接数；与 SaveUser 的判定同源
func (s *Service) UserImpact(data *dbdata.User) int {
	var old dbdata.User
	if data.Id > 0 {
		if found, err := s.users.GetByID(data.Id); err == nil {
			old = *found
		}
	} else if err := s.users.GetByUsername(data.Username, &old); err != nil {
		return 0
	}
	if old.Id <= 0 {
		return 0
	}
	if !userSessionFieldsChanged(old.Groups, old.PolicyId, data.Groups, data.PolicyId) {
		return 0
	}
	return s.countSessions(newOfflineList([]string{data.Username}, nil, nil))
}

func userSessionFieldsChanged(oldGroups []string, oldPolicyID int, groups []string, policyID int) bool {
	return !sameGroups(oldGroups, groups) || oldPolicyID != policyID
}

// 单个删除：WebVPN 吊销同步落库（失败记录不阻断），JWT 与在线会话同步联动
func (s *Service) revokeUser(user *dbdata.User) error {
	if s.userResolver != nil {
		s.userResolver.Invalidate(user.Username)
	}
	s.revokeUserTokens([]string{user.Username}, "用户删除成功但会话吊销持久化失败:")
	s.sessionManager.CloseUserSessions(user.Username, dbdata.UserLogoutAdmin)
	return nil
}

// 失效用户缓存
func (s *Service) invalidateUserCache(usernames []string) {
	if s.userResolver == nil || len(usernames) == 0 {
		return
	}
	for _, username := range usernames {
		s.userResolver.Invalidate(username)
	}
}

// 吊销用户令牌并记录持久化失败
func (s *Service) revokeUserTokens(usernames []string, reason string) {
	if len(usernames) == 0 {
		return
	}
	if err := s.tokenManager.RevokeSubjects(usernames); err != nil {
		base.Error(reason, err)
	}
}

// 用户变更后刷新缓存与吊销状态
func (s *Service) refreshUserAuth(usernames []string, reason string) {
	s.invalidateUserCache(usernames)
	s.revokeUserTokens(usernames, reason)
}

// 批量删除后的统一联动：吊销阈值同步落库，避免停机时丢失
func (s *Service) RevokeDeletedUsers(usernames []string) {
	if len(usernames) == 0 {
		return
	}
	s.refreshUserAuth(usernames, "批量删除用户后会话吊销持久化失败:")
	for _, username := range usernames {
		s.sessionManager.CloseUserSessions(username, dbdata.UserLogoutAdmin)
	}
}

type AdminUserChange struct {
	PlainPwd   string
	PwdChanged bool
}

// 管理端用户保存编排
func (s *Service) SaveUser(data *dbdata.User) (*AdminUserChange, error) {
	var old dbdata.User
	if data.Id > 0 {
		if found, err := s.users.GetByID(data.Id); err == nil {
			old = *found
		}
	} else if err := s.users.GetByUsername(data.Username, &old); err != nil {
		old = dbdata.User{}
	}
	sessionFieldsChanged := old.Id > 0 && userSessionFieldsChanged(old.Groups, old.PolicyId, data.Groups, data.PolicyId)
	groupsChanged := old.Id > 0 && !sameGroups(old.Groups, data.Groups)

	plainPwd, pwdChanged, err := s.storeUser(data)
	if err != nil {
		return nil, err
	}
	if err := s.applyUserChange(data, pwdChanged, groupsChanged, sessionFieldsChanged); err != nil {
		return nil, err
	}
	return &AdminUserChange{PlainPwd: plainPwd, PwdChanged: pwdChanged}, nil
}

// 管理端删除用户编排
func (s *Service) DeleteUser(id int) (*dbdata.User, error) {
	user, err := s.users.GetByID(id)
	if err != nil {
		return nil, err
	}
	if err := s.users.Delete(id); err != nil {
		return nil, err
	}
	if err := s.revokeUser(user); err != nil {
		return nil, err
	}
	return user, nil
}

// 管理端批量删除用户编排
func (s *Service) DeleteUsers(ids []int) (usernames []string, affected int, err error) {
	users, err := s.users.ByIDs(ids)
	if err != nil {
		return nil, 0, err
	}
	for _, user := range users {
		usernames = append(usernames, user.Username)
	}
	rows, err := s.users.DeleteUsers(ids)
	if err != nil {
		return nil, 0, err
	}
	s.RevokeDeletedUsers(usernames)
	return usernames, int(rows), nil
}

// 踢出用户全部会话
func (s *Service) KickUser(username string) error {
	_, err := s.tokenManager.RevokeSubject(username)
	return err
}
