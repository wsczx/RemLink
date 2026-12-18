package service

import (
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
)

type sessionTargets struct {
	users         map[string]struct{}
	groups        map[string]struct{}
	personalUsers map[string]struct{}
}

func newSessionTargets(users, groups, personal []string) sessionTargets {
	t := sessionTargets{
		users:         make(map[string]struct{}, len(users)),
		groups:        make(map[string]struct{}, len(groups)),
		personalUsers: make(map[string]struct{}, len(personal)),
	}
	for _, name := range users {
		t.users[name] = struct{}{}
	}
	for _, name := range groups {
		t.groups[name] = struct{}{}
	}
	for _, name := range personal {
		t.personalUsers[name] = struct{}{}
	}
	return t
}

func (t sessionTargets) empty() bool {
	return len(t.users) == 0 && len(t.groups) == 0
}

func (s *Service) closeTargets(t sessionTargets) {
	if t.empty() {
		return
	}
	base.SafeGo(func() {
		for name := range t.groups {
			s.sessionManager.CloseGroupSessions(name, t.personalUsers, dbdata.UserLogoutReconn)
		}
		for name := range t.users {
			s.sessionManager.CloseUserSessions(name, dbdata.UserLogoutReconn)
		}
	})
}

// 目标会话数；同一会话命中用户名或组名只计一次
func (s *Service) countSessions(t sessionTargets) int {
	if t.empty() {
		return 0
	}
	return s.sessionManager.CountSessions(func(username, group string) bool {
		if _, byUser := t.users[username]; byUser {
			return true
		}
		_, byGroup := t.groups[group]
		_, skip := t.personalUsers[username]
		return byGroup && !skip
	})
}
