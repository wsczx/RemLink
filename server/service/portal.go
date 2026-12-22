package service

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/utils"
)

// 按用户名载入门户登录用户，返回 (用户, 记录是否存在, error)
// 记录不存在不是错误：外部认证用户首次登录时由 ResolvePortalUser 投影
func (s *Service) LoadPortalUser(username string) (*dbdata.User, bool, error) {
	user := &dbdata.User{}
	if err := s.users.GetByUsername(username, user); err != nil {
		if utils.CheckErrNotFound(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("用户查询失败")
	}
	switch user.Status {
	case 1:
		return user, true, nil
	case 2:
		return nil, true, fmt.Errorf("用户已过期")
	default:
		return nil, true, fmt.Errorf("用户不存在或已停用")
	}
}

// 按用户名加载可登录的活跃用户，用于认证入口身份闸门
func (s *Service) ActiveUserByUsername(username string) (*dbdata.User, error) {
	user, exists, err := s.LoadPortalUser(username)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("用户不存在")
	}
	return user, nil
}

// 按手机号加载可登录的活跃用户
func (s *Service) ActiveUserByPhone(phone string) (*dbdata.User, error) {
	user := &dbdata.User{}
	if err := s.users.GetByPhone(phone, user); err != nil {
		return nil, err
	}
	if user.Status != 1 {
		return nil, fmt.Errorf("用户已停用")
	}
	return user, nil
}

// 按用户类型筛出可登录的候选组
// 外部认证类型只匹配对应认证方式；本地用户只匹配含 local 的组；
// 用户不存在（外部用户首登）时允许匹配 ldap/radius 组
func (s *Service) PortalCandidateGroups(user *dbdata.User, userExists bool) []string {
	groups, err := s.groups.GetAllGroups()
	if err != nil {
		base.Error("用户门户获取用户组失败:", err)
		return nil
	}

	groupMap := make(map[string]json.RawMessage, len(groups))
	for _, g := range groups {
		groupMap[g.Name] = g.AuthProfile
	}

	candidateNames := user.Groups
	if !userExists || len(candidateNames) == 0 {
		candidateNames = make([]string, 0, len(groups))
		for _, g := range groups {
			candidateNames = append(candidateNames, g.Name)
		}
	}

	names := make([]string, 0, len(candidateNames))
	for _, name := range candidateNames {
		profile := groupMap[name]
		switch user.Type {
		case "ldap":
			if s.groups.HasAuthType(profile, "ldap") {
				names = append(names, name)
			}
		case "radius":
			if s.groups.HasAuthType(profile, "radius") {
				names = append(names, name)
			}
		default:
			if !userExists || user.Type == "external" {
				if s.groups.HasAuthType(profile, "ldap") || s.groups.HasAuthType(profile, "radius") {
					names = append(names, name)
				}
			} else if user.Type == "" || user.Type == "local" {
				if s.groups.HasAuthType(profile, "local") {
					names = append(names, name)
				}
			} else if s.groups.HasAuthType(profile, user.Type) {
				names = append(names, name)
			}
		}
	}
	return names
}

type PortalLoginPrecheck struct {
	User       *dbdata.User
	UserExists bool
	Groups     []string
}

// 载入用户并计算候选组；不存在时给出空壳对象供管道尝试外部认证
func (s *Service) PreparePortalLogin(username string) (*PortalLoginPrecheck, error) {
	user, exists, err := s.LoadPortalUser(username)
	if err != nil {
		return nil, err
	}
	if !exists {
		user = &dbdata.User{Username: username}
	}
	return &PortalLoginPrecheck{
		User:       user,
		UserExists: exists,
		Groups:     s.PortalCandidateGroups(user, exists),
	}, nil
}

// 外部用户首次登录时写入 DB 投影
func (s *Service) ProjectExternalUser(username, userType string, groups []string) (*dbdata.User, error) {
	user := &dbdata.User{
		Type:     userType,
		Username: username,
		Groups:   groups,
		Status:   1,
	}
	if err := s.users.SetUser(user); err != nil {
		return nil, err
	}
	if s.userResolver != nil {
		s.userResolver.Invalidate(username)
	}
	return user, nil
}

// 按认证组推断外部身份类型
func (s *Service) externalUserType(groupName string) string {
	var group dbdata.Group
	if err := s.groups.GetByName(groupName, &group); err != nil {
		return "external"
	}
	profile, err := auth.ParseAuthProfile(group.AuthProfile)
	if err != nil {
		return "external"
	}
	for _, step := range profile.Step {
		if step.Type == "local" || step.Type == "otp" || step.Type == "sms" ||
			step.Type == "cert" || step.Type == "force_pwd" {
			continue
		}
		if step.Type != "" {
			return step.Type
		}
	}
	return "external"
}

// 解析门户登录用户，外部用户首次登录写入真实身份类型的 DB 投影
func (s *Service) ResolvePortalUser(username, group string, user *dbdata.User, userExists bool) (*dbdata.User, error) {
	if userExists {
		return user, nil
	}
	return s.ProjectExternalUser(username, s.externalUserType(group), []string{group})
}

// 按 SSO 回调身份解析用户事实，外部用户使用认证组投影
func (s *Service) ResolveSSOUser(username, ssoType, group string) (*dbdata.User, error) {
	user, exists, err := s.LoadPortalUser(username)
	if err != nil {
		return nil, err
	}
	if group == "" {
		return nil, fmt.Errorf("认证会话数据异常")
	}
	if !exists {
		return s.ProjectExternalUser(username, ssoType, []string{group})
	}
	if !slices.Contains(user.Groups, group) {
		user.Groups = append(user.Groups, group)
		if err := s.users.SetUser(user); err != nil {
			return nil, err
		}
		if s.userResolver != nil {
			s.userResolver.Invalidate(username)
		}
		if _, err := s.tokenManager.RevokeSubject(username); err != nil {
			return nil, err
		}
	}
	return user, nil
}

// 从门户令牌解析当前用户，用户事实只来自 DB
func (s *Service) CurrentPortalUser(token string) (*dbdata.User, bool) {
	data, err := s.tokenManager.Get(token)
	if err != nil {
		return nil, false
	}
	username, ok := data["portal_user"].(string)
	if !ok || username == "" {
		return nil, false
	}
	user := &dbdata.User{}
	if err := s.users.GetByUsername(username, user); err != nil || user.Status != 1 || user.IsExpired() {
		return nil, false
	}
	return user, true
}
