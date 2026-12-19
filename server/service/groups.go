package service

import (
	"fmt"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/dbdata"
)

// 返回启用组名
func (s *Service) GroupNames() []string {
	return s.groups.GetGroupNamesNormal()
}

// 返回用户所属且客户端可见的启用组，顺序与全部可见组一致
func (s *Service) VisibleGroups(user *dbdata.User) []string {
	allowed := make(map[string]struct{}, len(user.Groups))
	for _, g := range user.Groups {
		allowed[g] = struct{}{}
	}
	groups := []string{}
	for _, g := range s.GroupNames() {
		if _, ok := allowed[g]; ok {
			groups = append(groups, g)
		}
	}
	return groups
}

// 判断是否存在证书认证组
func (s *Service) HasCertGroup() bool {
	return s.groups.AnyGroupHasCertAuth()
}

// 查找用户组
func (s *Service) GroupByName(name string) (*dbdata.Group, error) {
	return s.groups.FindByName(name)
}

// 查找 SSO 组
func (s *Service) SSOGroup(ssoType string) (string, error) {
	groups, err := s.groups.GetAllGroups()
	if err != nil {
		return "", fmt.Errorf("获取用户组失败")
	}
	// 纯 SSO 组优先于 SSO+OTP 组
	for _, group := range groups {
		profile, err := auth.ParseAuthProfile(group.AuthProfile)
		if err == nil && len(profile.Step) == 1 && profile.Step[0].Type == ssoType {
			return group.Name, nil
		}
	}
	for _, group := range groups {
		if s.groups.HasAuthType(group.AuthProfile, ssoType) {
			return group.Name, nil
		}
	}
	return "", fmt.Errorf("未找到可用的第三方登录配置")
}

// 读取企微 SSO 配置
func (s *Service) WeworkConfig(group string) (*dbdata.AuthWXwork, error) {
	return s.groups.GetAuthWework(group)
}

// 读取飞书 SSO 配置
func (s *Service) FeishuConfig(group string) (*dbdata.AuthFeishu, error) {
	return s.groups.GetAuthFeishu(group)
}

// 读取钉钉 SSO 配置
func (s *Service) DingtalkConfig(group string) (*dbdata.AuthDingtalk, error) {
	return s.groups.GetAuthDingtalk(group)
}

func (s *Service) OidcConfig(group string) (*dbdata.AuthOIDC, error) {
	return s.groups.GetAuthOidc(group)
}

// 返回认证源名称
func (s *Service) ProviderNames(typ string) []string {
	return s.providers.NamesByType(typ)
}

// 解析认证源配置
func (s *Service) ProviderConfig(name, typ string) (map[string]any, error) {
	return s.providers.ResolveConfig(name, typ)
}

// 返回已配置的 SSO 类型
func (s *Service) SSOEnabledTypes() []string {
	var types []string
	for _, typ := range []string{"wxwork", "feishu", "dingtalk", "oidc"} {
		if _, err := s.SSOGroup(typ); err == nil {
			types = append(types, typ)
		}
	}
	return types
}
