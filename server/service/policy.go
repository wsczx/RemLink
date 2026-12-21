package service

import (
	"github.com/wsczx/remlink/dbdata"
)

// 保存策略并按字段粒度失效在线会话
func (s *Service) SavePolicy(v *dbdata.Policy) error {
	changed := s.policyChangedForSessions(v)
	if err := s.policies.SetPolicy(v); err != nil {
		return err
	}
	if changed {
		s.invalidateSessions(s.policyOfflineList(v.Id), dbdata.UserLogoutPolicy)
	}
	return nil
}

// 已存在的策略是否发生会影响会话的字段变化；新建策略无人引用，不触发失效
func (s *Service) policyChangedForSessions(v *dbdata.Policy) bool {
	if v.Id <= 0 {
		return false
	}
	old := &dbdata.Policy{}
	if s.policies.FindByID(v.Id, old) != nil {
		return false
	}
	return policyChanged(old, v)
}

// 实际使用指定策略的在线会话目标：命中策略的组、个人策略命中该策略的用户；
// 挂了其它个人策略的用户在使用组策略的会话中不受影响
func (s *Service) policyOfflineList(policyID int) offlineList {
	allGroups, err := s.groups.GetAllGroups()
	if err != nil {
		return newOfflineList(nil, nil, nil)
	}
	var users []dbdata.User
	if err := s.users.FindAll(&users); err != nil {
		return newOfflineList(nil, nil, nil)
	}
	groupNames, personal, others := usersAndGroupsOfPolicy(allGroups, users, policyID)
	return newOfflineList(personal, groupNames, others)
}

func usersAndGroupsOfPolicy(groups []dbdata.Group, users []dbdata.User, policyID int) (groupNames, personal, others []string) {
	for _, g := range groups {
		if g.PolicyId == policyID {
			groupNames = append(groupNames, g.Name)
		}
	}
	for _, u := range users {
		if u.PolicyId == policyID {
			personal = append(personal, u.Username)
		} else if u.PolicyId > 0 {
			others = append(others, u.Username)
		}
	}
	return
}

// 保存策略前预估将断开的连接数
func (s *Service) PolicyImpact(v *dbdata.Policy) int {
	if !s.policyChangedForSessions(v) {
		return 0
	}
	return s.countSessions(s.policyOfflineList(v.Id))
}

// 批量应用组策略并关闭受影响组会话
func (s *Service) ApplyGroupPolicy(ids []int, policyID int) (int, error) {
	count, err := s.groups.SetPolicy(ids, policyID)
	if err != nil {
		return count, err
	}
	s.invalidateSessions(s.groupOfflineList(ids), dbdata.UserLogoutPolicy)
	return count, nil
}

func (s *Service) groupOfflineList(ids []int) offlineList {
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		if g, err := s.groups.GetByID(id); err == nil {
			names = append(names, g.Name)
		}
	}
	// 组内挂个人策略的用户不受组策略变化影响
	var users []dbdata.User
	personal := make([]string, 0)
	if err := s.users.FindAll(&users); err == nil {
		for _, u := range users {
			if u.PolicyId > 0 {
				personal = append(personal, u.Username)
			}
		}
	}
	return newOfflineList(nil, names, personal)
}

// 批量应用策略到组前预估将断开的连接数
func (s *Service) ApplyGroupImpact(ids []int) int {
	return s.countSessions(s.groupOfflineList(ids))
}

// 批量应用用户策略并关闭受影响用户会话
func (s *Service) ApplyUserPolicy(ids []int, policyID int) (int, error) {
	users, err := s.users.ByIDs(ids)
	if err != nil {
		return 0, err
	}
	count, err := s.users.SetPolicy(ids, policyID)
	if err != nil {
		return count, err
	}
	names := make([]string, 0, len(users))
	for _, u := range users {
		names = append(names, u.Username)
	}
	s.invalidateSessions(newOfflineList(names, nil, nil), dbdata.UserLogoutPolicy)
	return count, nil
}

// 批量应用策略到用户前预估将断开的连接数
func (s *Service) ApplyUserImpact(ids []int) int {
	users, err := s.users.ByIDs(ids)
	if err != nil {
		return 0
	}
	names := make([]string, 0, len(users))
	for _, u := range users {
		names = append(names, u.Username)
	}
	return s.countSessions(newOfflineList(names, nil, nil))
}

// 策略字段变化会断开受影响的在线会话
func policyChanged(old, next *dbdata.Policy) bool {
	if old == nil || next == nil {
		return true
	}

	networkChanged := old.AllowLan != next.AllowLan ||
		!valDataEqual(old.ClientDns, next.ClientDns) ||
		old.PreferIPv6 != next.PreferIPv6

	routeChanged := !valDataEqual(old.RouteInclude, next.RouteInclude) ||
		!valDataEqual(old.RouteExclude, next.RouteExclude) ||
		old.DsExcludeDomains != next.DsExcludeDomains ||
		old.DsIncludeDomains != next.DsIncludeDomains ||
		!linkAclEqual(old.LinkAcl, next.LinkAcl)

	trafficChanged := old.Bandwidth != next.Bandwidth ||
		old.BandwidthUp != next.BandwidthUp ||
		old.TrafficQuota != next.TrafficQuota ||
		old.TrafficReset != next.TrafficReset

	fakeDNSChanged := old.EnableFakeDNS != next.EnableFakeDNS ||
		old.FakeDNSUpstream != next.FakeDNSUpstream ||
		old.FakeDNSInclude != next.FakeDNSInclude ||
		old.FakeDNSExclude != next.FakeDNSExclude

	domainFilterChanged := old.DomainAllow != next.DomainAllow ||
		old.DomainDeny != next.DomainDeny

	dtlsChanged := old.DisableDTLS != next.DisableDTLS

	return networkChanged || routeChanged ||
		trafficChanged || fakeDNSChanged || domainFilterChanged || dtlsChanged ||
		old.Status != next.Status
}

func valDataEqual(a, b []dbdata.ValData) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Val != b[i].Val || a[i].IpMask != b[i].IpMask {
			return false
		}
	}
	return true
}

func linkAclEqual(a, b []dbdata.GroupLinkAcl) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Action != b[i].Action ||
			a[i].Protocol != b[i].Protocol ||
			a[i].Val != b[i].Val ||
			a[i].Port != b[i].Port {
			return false
		}
	}
	return true
}

// 删除策略并关闭引用策略的在线会话
func (s *Service) DeletePolicy(id int) error {
	list := s.policyOfflineList(id)
	if err := s.policies.Delete(id); err != nil {
		return err
	}
	s.invalidateSessions(list, dbdata.UserLogoutPolicy)
	return nil
}

// 将用户组移出指定策略
func (s *Service) ClearGroupPolicy(ids []int, policyID int) (int, error) {
	count, err := s.groups.ClearPolicy(ids, policyID)
	if err == nil && count > 0 {
		s.invalidateSessions(s.policyOfflineList(policyID), dbdata.UserLogoutPolicy)
	}
	return count, err
}

// 将用户移出指定策略
func (s *Service) ClearUserPolicy(ids []int, policyID int) (int, error) {
	count, err := s.users.ClearPolicy(ids, policyID)
	if err == nil && count > 0 {
		s.invalidateSessions(s.policyOfflineList(policyID), dbdata.UserLogoutPolicy)
	}
	return count, err
}
