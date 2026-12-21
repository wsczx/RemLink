package service

import (
	"bytes"
	"reflect"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
)

// 判断用户组是否包含指定认证方式
func (s *Service) GroupHasAuthType(group, authType string) bool {
	data, err := s.groups.FindByName(group)
	if err != nil {
		return false
	}
	return s.groups.HasAuthType(data.AuthProfile, authType)
}

// 保存组并联动：证书缓存失效、旧 NAT 清理、外部用户同步
func (s *Service) SaveGroup(v *dbdata.Group) error {
	oldName := v.Name
	var old dbdata.Group
	if v.Id > 0 {
		if err := s.groups.FindByID(v.Id, &old); err == nil && old.Id > 0 {
			oldName = old.Name
		}
	}
	oldExisted := old.Id > 0
	list := s.groupSaveOfflineList(oldExisted, &old, v, oldName)
	if err := s.groups.SetGroup(v); err != nil {
		return err
	}
	s.invalidateSessions(list, dbdata.UserLogoutGroup)

	// 组配置变化后成员 Token 中固化的组信息可能过期，统一在 service 触发撤回
	affected := usersInGroup(s.users, oldName)
	base.SafeGo(func() {
		s.refreshUserAuth(affected, "用户组变更吊销持久化失败:")
	})
	s.groups.InvalidateCertAuthCache()
	if (old.ClientCidr != "" || old.ClientCidr6 != "") &&
		(old.ClientCidr != v.ClientCidr || old.ClientCidr6 != v.ClientCidr6 || old.OutDev != v.OutDev) {
		s.sessionManager.RemoveGroupNAT(old.ClientCidr, old.ClientCidr6, old.OutDev)
	}
	s.groups.SyncExternalUsersForOTP(v)
	return nil
}

func (s *Service) groupSaveOfflineList(oldExisted bool, old, v *dbdata.Group, oldName string) offlineList {
	if !oldExisted || !groupSessionFieldsChanged(old, v) {
		return newOfflineList(nil, nil, nil)
	}
	return newOfflineList(nil, []string{oldName}, nil)
}

// 保存用户组前预估将断开的连接数
func (s *Service) GroupImpact(v *dbdata.Group) int {
	old := &dbdata.Group{}
	oldExisted := false
	if v.Id > 0 {
		if err := s.groups.FindByID(v.Id, old); err == nil && old.Id > 0 {
			oldExisted = true
		}
	}
	oldName := v.Name
	if oldExisted {
		oldName = old.Name
	}
	return s.countSessions(s.groupSaveOfflineList(oldExisted, old, v, oldName))
}

func groupSessionFieldsChanged(old, v *dbdata.Group) bool {
	return old.Name != v.Name ||
		old.Status != v.Status ||
		old.PolicyId != v.PolicyId ||
		!bytes.Equal(old.AuthProfile, v.AuthProfile) ||
		!reflect.DeepEqual(old.SplitDns, v.SplitDns) ||
		old.ClientCidr != v.ClientCidr ||
		old.ClientStart != v.ClientStart ||
		old.ClientEnd != v.ClientEnd ||
		old.ClientGateway != v.ClientGateway ||
		old.ClientCidr6 != v.ClientCidr6 ||
		old.OutDev != v.OutDev
}

// 删除用户组并执行联动清理；g 为删除前查出的组
func (s *Service) DeleteGroup(g *dbdata.Group) error {
	if err := s.groups.Delete(g.Id); err != nil {
		return err
	}
	s.groups.InvalidateCertAuthCache()
	s.sessionManager.RemoveGroupNAT(g.ClientCidr, g.ClientCidr6, g.OutDev)
	affected := usersInGroup(s.users, g.Name)
	base.SafeGo(func() {
		s.refreshUserAuth(affected, "用户组变更吊销持久化失败:")
	})
	if err := s.users.RemoveGroupFromUsers(g.Name); err != nil {
		base.Error(err)
	}
	return nil
}

func usersInGroup(users *dbdata.Users, group string) []string {
	rows, err := users.InGroups([]string{group})
	if err != nil {
		base.Error("查询组成员失败:", group, err)
		return nil
	}
	names := make([]string, 0, len(rows))
	for _, user := range rows {
		names = append(names, user.Username)
	}
	return names
}
