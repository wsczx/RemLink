package service

import (
	"fmt"
	"strings"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/dbdata"
)

// 返回启用组名
func (s *Service) GroupNames() []string {
	return s.groups.GetGroupNamesNormal()
}

// 返回指定用户名实际关联、且启用且对客户端可见的组名。
//
// 用途：OpenConnect 原生客户端在 init（组选择）阶段就会拿到组列表，
// 不像 WebAuth 网页那样能「先输用户名、再按归属过滤组」。
// 客户端可在 init XML 的 <auth><username> 里带上用户名，
// 服务端据此只返回该账号实际授权的组，避免用户从全部组里手工挑一个。
//
// 返回语义：
//   - 用户存在且有可见组 → 返回其所属组名（顺序与 GroupNames 一致）
//   - 用户不存在 / 用户名为空 / 无所属可见组 → 返回空切片，调用方应退回全部组
//     （不能因此报错：用户名可能拼错，应让后续认证给出准确错误）
func (s *Service) GroupNamesForUser(username string) []string {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil
	}
	var user dbdata.User
	if err := s.users.GetByUsername(username, &user); err != nil {
		return nil
	}
	if len(user.Groups) == 0 {
		return nil
	}
	allowed := make(map[string]struct{}, len(user.Groups))
	for _, g := range user.Groups {
		allowed[g] = struct{}{}
	}
	var names []string
	for _, n := range s.groups.GetGroupNamesNormal() {
		if _, ok := allowed[n]; ok {
			names = append(names, n)
		}
	}
	return names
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
		if dbdata.Groups.HasAuthType(group.AuthProfile, ssoType) {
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

// 返回认证源名称
func (s *Service) ProviderNames(typ string) []string {
	return dbdata.Providers.NamesByType(typ)
}

// 解析认证源配置
func (s *Service) ProviderConfig(name, typ string) (map[string]any, error) {
	return dbdata.Providers.ResolveConfig(name, typ)
}

// 返回已配置的 SSO 类型
func (s *Service) SSOEnabledTypes() []string {
	var types []string
	for _, typ := range []string{"wxwork", "feishu", "dingtalk"} {
		if _, err := s.SSOGroup(typ); err == nil {
			types = append(types, typ)
		}
	}
	return types
}
