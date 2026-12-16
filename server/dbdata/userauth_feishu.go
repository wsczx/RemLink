package dbdata

import (
	"fmt"
	"strings"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
)

// 飞书认证配置（嵌入共享 FeishuConfig）
type AuthFeishu struct {
	db *DB
	auth.FeishuConfig
}

// 从飞书同步用户到本地数据库
func (a *AuthFeishu) SaveUsers(g *Group) ([]string, error) {
	accessToken, err := a.GetAppAccessToken()
	if err != nil {
		return nil, fmt.Errorf("获取飞书 access_token 失败: %w", err)
	}

	needOTP := Groups.HasAuthType(g.AuthProfile, "otp")
	blocked := a.ParseBlockedUserIDs()
	isBlocked := func(id string) bool { return a.CheckUserID(id, blocked) != nil }

	remote := make(map[string]RemoteUser)
	if departments := a.ParseDepartments(); len(departments) > 0 {
		for _, deptID := range departments {
			users, err := a.GetDepartmentUsers(accessToken, deptID)
			if err != nil {
				base.Error("获取飞书部门成员失败", deptID, err)
				continue
			}
			for _, u := range users {
				if _, exists := remote[u.UserID]; !exists {
					remote[u.UserID] = RemoteUser{ID: u.UserID, Name: u.Name, Phone: u.Mobile, Email: u.Email}
				}
			}
		}
	} else {
		base.Debug("飞书未配置允许部门，同步权限范围内全部用户")
		users, err := a.GetAllUsers(accessToken)
		if err != nil {
			return nil, fmt.Errorf("获取飞书全部用户失败: %w", err)
		}
		for _, u := range users {
			if _, exists := remote[u.UserID]; !exists {
				remote[u.UserID] = RemoteUser{ID: u.UserID, Name: u.Name, Phone: u.Mobile, Email: u.Email}
			}
		}
	}

	// 补拉「允许的用户」中不在部门树内的用户，保证名单用户同步入库
	if allowed := a.ParseAllowedUserIDs(); len(allowed) > 0 {
		for _, uid := range allowed {
			if _, exists := remote[uid]; exists {
				continue
			}
			if isBlocked(uid) {
				continue
			}
			info, err := a.GetUserDetail(accessToken, uid)
			if err != nil {
				base.Warn("补拉允许的用户失败:", uid, err)
				continue
			}
			key := info.Data.UserID
			if key == "" {
				key = info.Data.OpenID
			}
			if key == "" {
				continue
			}
			remote[key] = RemoteUser{ID: key, Name: info.Data.Name, Phone: info.Data.Mobile, Email: info.Data.Email}
		}
	}

	for id, ru := range remote {
		if isBlocked(id) {
			continue
		}
		if detail, derr := a.GetUserDetail(accessToken, id); derr == nil {
			if detail.Data.Mobile != "" {
				ru.Phone = detail.Data.Mobile
			}
			if detail.Data.Email != "" {
				ru.Email = detail.Data.Email
			}
		} else {
			base.Debug("飞书获取用户明细失败:", id, derr)
		}
		ru.Phone = strings.TrimPrefix(ru.Phone, "+86")
		remote[id] = ru
	}
	if len(remote) == 0 {
		return nil, fmt.Errorf("飞书拉取到的用户列表为空（可能部门配置错误、access_token 权限不足或应用可见范围未覆盖），组: %s", g.Name)
	}

	return syncExternalUsers(a.db, g, "feishu", "飞书", remote, needOTP, isBlocked, false)
}

// 从组的 AuthProfile 中获取飞书认证配置
func (st *GroupStore) GetAuthFeishu(groupName string) (*AuthFeishu, error) {
	groupData := &Group{}
	if err := st.database().Get("Name", groupName, groupData); err != nil {
		return nil, fmt.Errorf("用户组错误: %w", err)
	}
	return st.ResolveFeishuConfig(groupData)
}

// 从 Group 的 AuthProfile 解析飞书配置
func (st *GroupStore) ResolveFeishuConfig(g *Group) (*AuthFeishu, error) {
	cfg, err := resolveProviderConfigMap(g, "feishu", "飞书")
	if err != nil {
		return nil, err
	}

	result := &AuthFeishu{db: st.database()}
	if err := auth.GetProviderConfigFromMap(cfg, &result.FeishuConfig); err != nil {
		return nil, err
	}
	if result.AppID == "" || result.AppSecret == "" {
		return nil, fmt.Errorf("飞书配置不完整")
	}
	return result, nil
}

// 同步所有飞书认证源用户（按各飞书认证源的 sync_users 独立控制）
func (st *GroupStore) SyncFeishuUsers() []string {
	return syncExternalUsersBySource(st.database(), extSyncSource{
		authType: "feishu",
		name:     "飞书",
		resolve: func(db *DB, g *Group) (bool, func(*Group) ([]string, error), error) {
			cfg, err := st.ResolveFeishuConfig(g)
			if err != nil {
				return false, nil, err
			}
			return cfg.SyncUsers, cfg.SaveUsers, nil
		},
	})
}
