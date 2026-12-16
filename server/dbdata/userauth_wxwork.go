package dbdata

import (
	"fmt"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
)

// 企业微信认证配置（嵌入共享 WXWorkConfig）
type AuthWXwork struct {
	db *DB
	auth.WXWorkConfig
}

// 从企业微信同步用户到本地数据库
func (a *AuthWXwork) SaveUsers(g *Group) ([]string, error) {
	accessToken, err := a.GetAccessToken()
	if err != nil {
		return nil, fmt.Errorf("获取企微 access_token 失败: %w", err)
	}

	needOTP := Groups.HasAuthType(g.AuthProfile, "otp")
	blocked := a.ParseBlockedUserIDs()
	isBlocked := func(id string) bool { return a.CheckUserID(id, blocked) }

	departments := a.ParseDepartments()
	if len(departments) == 0 {
		base.Debug("企微未配置允许部门，同步权限范围内全部用户")
		departments = []int{1}
	}
	remote := make(map[string]RemoteUser)
	for _, deptID := range departments {
		users, err := a.GetDepartmentUsers(accessToken, deptID)
		if err != nil {
			base.Error("获取部门成员失败", deptID, err)
			continue
		}
		for _, u := range users {
			if _, exists := remote[u.UserID]; exists {
				continue
			}
			if isBlocked(u.UserID) {
				remote[u.UserID] = RemoteUser{ID: u.UserID, Name: u.Name}
				continue
			}
			name, mobile, email := a.GetUserDetail(accessToken, u.UserID)
			remote[u.UserID] = RemoteUser{ID: u.UserID, Name: name, Phone: mobile, Email: email}
		}
	}

	// 补拉「允许的用户」中不在允许部门内的用户，保证名单用户同步入库
	if allowed := a.ParseAllowedUserIDs(); len(allowed) > 0 {
		for _, uid := range allowed {
			if _, exists := remote[uid]; exists {
				continue
			}
			if isBlocked(uid) {
				continue
			}
			name, mobile, email := a.GetUserDetail(accessToken, uid)
			if name == "" && mobile == "" && email == "" {
				continue
			}
			remote[uid] = RemoteUser{ID: uid, Name: name, Phone: mobile, Email: email}
		}
	}
	if len(remote) == 0 {
		return nil, fmt.Errorf("企微拉取到的用户列表为空（可能部门配置错误、access_token 权限不足或应用可见范围未覆盖），组: %s", g.Name)
	}

	return syncExternalUsers(a.db, g, "wxwork", "企微", remote, needOTP, isBlocked, false)
}

// 从组的 AuthProfile 中获取企微认证配置
func (st *GroupStore) GetAuthWework(groupName string) (*AuthWXwork, error) {
	groupData := &Group{}
	if err := st.database().Get("Name", groupName, groupData); err != nil {
		return nil, fmt.Errorf("用户组错误: %w", err)
	}
	return st.ResolveWxworkConfig(groupData)
}

// 从 Group 的 AuthProfile 解析企微配置
func (st *GroupStore) ResolveWxworkConfig(g *Group) (*AuthWXwork, error) {
	cfg, err := resolveProviderConfigMap(g, "wxwork", "企微")
	if err != nil {
		return nil, err
	}

	result := &AuthWXwork{db: st.database()}
	if err := auth.GetProviderConfigFromMap(cfg, &result.WXWorkConfig); err != nil {
		return nil, err
	}
	if result.CorpID == "" || result.AgentID == "" || result.Secret == "" {
		return nil, fmt.Errorf("企微配置不完整")
	}
	return result, nil
}

// 同步所有企业微信认证源用户（按各企微认证源的 sync_users 独立控制）
func (st *GroupStore) SyncWXworkUsers() []string {
	return syncExternalUsersBySource(st.database(), extSyncSource{
		authType: "wxwork",
		name:     "企微",
		resolve: func(db *DB, g *Group) (bool, func(*Group) ([]string, error), error) {
			cfg, err := st.ResolveWxworkConfig(g)
			if err != nil {
				return false, nil, err
			}
			return cfg.SyncUsers, cfg.SaveUsers, nil
		},
	})
}
