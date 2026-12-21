package service

import (
	"github.com/wsczx/remlink/base"
)

type offlineList struct {
	users     map[string]struct{}
	groups    map[string]struct{}
	skipUsers map[string]struct{}
}

func newOfflineList(users, groups, skip []string) offlineList {
	t := offlineList{
		users:     make(map[string]struct{}, len(users)),
		groups:    make(map[string]struct{}, len(groups)),
		skipUsers: make(map[string]struct{}, len(skip)),
	}
	for _, name := range users {
		t.users[name] = struct{}{}
	}
	for _, name := range groups {
		t.groups[name] = struct{}{}
	}
	for _, name := range skip {
		t.skipUsers[name] = struct{}{}
	}
	return t
}

func (t offlineList) empty() bool {
	return len(t.users) == 0 && len(t.groups) == 0
}

func (s *Service) invalidateSessions(list offlineList, code uint8) {
	if list.empty() {
		return
	}
	base.SafeGo(func() {
		for name := range list.groups {
			s.sessionManager.CloseGroupSessions(name, list.skipUsers, code)
		}
		for name := range list.users {
			s.sessionManager.CloseUserSessions(name, code)
		}
	})
}

// 名单里的会话数；同一会话命中用户名或组名只计一次
func (s *Service) countSessions(list offlineList) int {
	if list.empty() {
		return 0
	}
	return s.sessionManager.CountSessions(func(username, group string) bool {
		if _, byUser := list.users[username]; byUser {
			return true
		}
		_, byGroup := list.groups[group]
		_, skip := list.skipUsers[username]
		return byGroup && !skip
	})
}
