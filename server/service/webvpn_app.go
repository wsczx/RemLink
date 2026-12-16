package service

import "github.com/wsczx/remlink/dbdata"

// 保存 WebVPN 应用并吊销授权范围变化影响的用户会话
func (s *Service) SaveWebVpnApp(app *dbdata.WebVpnApp) error {
	var old dbdata.WebVpnApp
	oldUsers, oldGroups := app.Users, app.Groups
	if app.Id > 0 {
		if err := s.webVPNManager.GetApp(app.Id, &old); err == nil {
			oldUsers, oldGroups = old.Users, old.Groups
		}
	}
	if err := s.webVPNManager.SetApp(app); err != nil {
		return err
	}
	return s.revokeWebVpnAppUsers(oldUsers, oldGroups, app.Users, app.Groups)
}

// 删除 WebVPN 应用并吊销原授权范围内的用户会话
func (s *Service) DeleteWebVpnApp(id int) error {
	var old dbdata.WebVpnApp
	if err := s.webVPNManager.GetApp(id, &old); err != nil {
		return err
	}
	if err := s.webVPNManager.DelApp(id); err != nil {
		return err
	}
	return s.revokeWebVpnAppUsers(old.Users, old.Groups, nil, nil)
}

func (s *Service) revokeWebVpnAppUsers(oldUsers, oldGroups, newUsers, newGroups []string) error {
	keepUsers := make(map[string]bool, len(newUsers))
	for _, username := range newUsers {
		keepUsers[username] = true
	}
	keepGroups := make(map[string]bool, len(newGroups))
	for _, group := range newGroups {
		keepGroups[group] = true
	}

	seen := make(map[string]bool)
	var usernames []string
	add := func(username string) {
		if username == "" || seen[username] || keepUsers[username] {
			return
		}
		seen[username] = true
		usernames = append(usernames, username)
	}
	for _, username := range oldUsers {
		add(username)
	}
	for _, group := range oldGroups {
		if group == "" || keepGroups[group] {
			continue
		}
		for _, username := range s.webVPNManager.UsernamesOfGroup(group) {
			add(username)
		}
	}
	return s.tokenManager.RevokeSubjects(usernames)
}
