package service

import (
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
)

// 保存策略并按字段粒度失效在线会话
func (s *Service) SavePolicy(v *dbdata.Policy) error {
	old := &dbdata.Policy{}
	found := false
	if v.Id > 0 {
		found = s.policies.FindByID(v.Id, old) == nil
	}
	if err := s.policies.SetPolicy(v); err != nil {
		return err
	}
	if found && !policyChanged(old, v) {
		return nil
	}
	s.invalidatePolicySessions(v.Id)
	return nil
}

// 断开引用指定策略的在线会话；查询同步完成，关闭会话异步执行
func (s *Service) invalidatePolicySessions(policyID int) {
	groupNames := make([]string, 0)
	groups, err := s.groups.GetAllGroups()
	if err == nil {
		for _, g := range groups {
			if g.PolicyId == policyID {
				groupNames = append(groupNames, g.Name)
			}
		}
	}
	usernames := make([]string, 0)
	var users []dbdata.User
	if err := s.users.FindAll(&users); err == nil {
		for _, u := range users {
			if u.PolicyId == policyID {
				usernames = append(usernames, u.Username)
			}
		}
	}
	base.SafeGo(func() {
		for _, name := range groupNames {
			s.sessionManager.CloseGroupSessions(name, dbdata.UserLogoutReconn)
		}
		for _, name := range usernames {
			s.sessionManager.CloseUserSessions(name, dbdata.UserLogoutReconn)
		}
	})
}

// 批量应用组策略并关闭受影响组会话
func (s *Service) ApplyGroupPolicy(ids []int, policyID int) (int, error) {
	count, err := s.groups.SetPolicy(ids, policyID)
	if err != nil {
		return count, err
	}
	groupNames := make([]string, 0, len(ids))
	for _, id := range ids {
		if g, err := s.groups.GetByID(id); err == nil {
			groupNames = append(groupNames, g.Name)
		}
	}
	base.SafeGo(func() {
		for _, name := range groupNames {
			s.sessionManager.CloseGroupSessions(name, dbdata.UserLogoutReconn)
		}
	})
	return count, nil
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
	usernames := make([]string, 0, len(users))
	for _, u := range users {
		usernames = append(usernames, u.Username)
	}
	base.SafeGo(func() {
		for _, name := range usernames {
			s.sessionManager.CloseUserSessions(name, dbdata.UserLogoutReconn)
		}
	})
	return count, nil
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

	return networkChanged || routeChanged ||
		trafficChanged || fakeDNSChanged || domainFilterChanged ||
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
	if err := s.policies.Delete(id); err != nil {
		return err
	}
	s.invalidatePolicySessions(id)
	return nil
}

// 将用户组移出指定策略
func (s *Service) ClearGroupPolicy(ids []int, policyID int) (int, error) {
	count, err := s.groups.ClearPolicy(ids, policyID)
	if err == nil && count > 0 {
		s.invalidatePolicySessions(policyID)
	}
	return count, err
}

// 将用户移出指定策略
func (s *Service) ClearUserPolicy(ids []int, policyID int) (int, error) {
	count, err := s.users.ClearPolicy(ids, policyID)
	if err == nil && count > 0 {
		s.invalidatePolicySessions(policyID)
	}
	return count, err
}
