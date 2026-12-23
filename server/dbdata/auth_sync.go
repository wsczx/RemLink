package dbdata

import (
	"errors"
	"fmt"
	"runtime/debug"
	"slices"

	"github.com/wsczx/remlink/pkg/utils"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/security"
	"github.com/xlzd/gotp"
)

// 外部认证源拉取到的用户
// 各认证源（企微/飞书/钉钉/LDAP）把自有结构转换为此形式后交给 syncUsers
type RemoteUser struct {
	ID    string
	Name  string
	Phone string
	Email string
}

// 将外部认证源用户同步到本地库（四源共用）
// needOTP 决定 DisableOtp；isBlocked 为拒绝名单判断（LDAP 传 nil）
// fillEmptyOnly=true 仅填本地空字段（LDAP），false 远端有值即覆盖（三方源语义）
// 拉取为空的检查由各源自行完成（各源判据不同）
func syncUsers(users *Users, g *Group, userType, sourceName string,
	remote map[string]RemoteUser, needOTP bool,
	isBlocked func(string) bool, fillEmptyOnly bool) ([]string, error) {

	synced := make(map[string]struct{}, len(remote))
	changed := make([]string, 0)
	var errs []error
	var added, updated, skipped int

	for _, ru := range remote {
		synced[ru.ID] = struct{}{}

		if isBlocked != nil && isBlocked(ru.ID) {
			base.Debug(sourceName, "同步跳过拒绝用户:", ru.ID)
			skipped++
			continue
		}

		u := &User{}
		err := users.GetByUsername(ru.ID, u)

		if err != nil {
			if !utils.CheckErrNotFound(err) {
				errs = append(errs, fmt.Errorf("查询用户 %s: %w", ru.ID, err))
				continue
			}

			u = &User{
				Type:       userType,
				Username:   ru.ID,
				Nickname:   ru.Name,
				Phone:      ru.Phone,
				Email:      ru.Email,
				Groups:     []string{g.Name},
				DisableOtp: !needOTP,
				OtpSecret:  security.EncryptedString(gotp.RandomSecret(32)),
				Status:     1,
			}

			if err := users.Insert(u); err != nil {
				if isDuplicateRowErr(err) {
					skipped++
					continue
				}
				errs = append(errs, fmt.Errorf("新增用户 %s: %w", ru.ID, err))
				continue
			}

			changed = append(changed, ru.ID)
			added++
			continue
		}

		if u.Type != userType {
			base.Warn("已存在本地同名用户:", ru.ID)
			skipped++
			continue
		}

		// 只在实际发生变化时保存
		modified := false

		if u.Nickname != ru.Name {
			u.Nickname = ru.Name
			modified = true
		}

		if u.DisableOtp != !needOTP {
			u.DisableOtp = !needOTP
			modified = true
		}

		if needOTP && u.OtpSecret == "" {
			u.OtpSecret = security.EncryptedString(gotp.RandomSecret(32))
			modified = true
		}

		if fillEmptyOnly {
			if u.Email == "" && ru.Email != "" {
				u.Email = ru.Email
				modified = true
			}
			if u.Phone == "" && ru.Phone != "" {
				u.Phone = ru.Phone
				modified = true
			}
		} else {
			if ru.Email != "" && u.Email != ru.Email {
				u.Email = ru.Email
				modified = true
			}
			if ru.Phone != "" && u.Phone != ru.Phone {
				u.Phone = ru.Phone
				modified = true
			}
		}

		if !slices.Contains(u.Groups, g.Name) {
			u.Groups = append(u.Groups, g.Name)
			modified = true
		}

		if !modified {
			continue
		}

		if err := users.Save(u); err != nil {
			errs = append(errs, fmt.Errorf("更新用户 %s: %w", ru.ID, err))
			continue
		}

		changed = append(changed, ru.ID)
		updated++
	}

	base.Info(sourceName+"用户同步完成，组:", g.Name,
		" 新增:", added, " 更新:", updated, " 跳过:", skipped)

	removed, err := removeAbsentUsers(
		users, g, userType, sourceName, synced, isBlocked,
	)
	if err != nil {
		errs = append(errs, err)
	}

	return append(changed, removed...), errors.Join(errs...)
}

// 清理失联用户：从组中移除；无其他组时删除
func removeAbsentUsers(users *Users, g *Group, userType, sourceName string,
	synced map[string]struct{}, isBlocked func(string) bool) ([]string, error) {

	var usersList []User
	changed := make([]string, 0)
	var errs []error

	if err := users.engine().FindWhere(&usersList, 0, 0, "type = ?", userType); err != nil {
		return nil, fmt.Errorf("查询本地%s用户失败: %w", sourceName, err)
	}

	for i := range usersList {
		u := &usersList[i]

		groupIndex := slices.Index(u.Groups, g.Name)
		if groupIndex < 0 {
			continue
		}

		_, exists := synced[u.Username]
		blocked := isBlocked != nil && isBlocked(u.Username)

		if exists && !blocked {
			continue
		}

		u.Groups = slices.Delete(u.Groups, groupIndex, groupIndex+1)

		if len(u.Groups) == 0 {
			if _, err := users.sql().ID(u.Id).Delete(&User{}); err != nil {
				errs = append(errs, fmt.Errorf("删除用户 %s: %w", u.Username, err))
				continue
			}
			base.Info("成功删除本地"+sourceName+"用户:", u.Username)
		} else {
			if err := users.engine().Save(u); err != nil {
				errs = append(errs, fmt.Errorf("移除用户组 %s (%s): %w",
					u.Username, g.Name, err))
				continue
			}
			base.Info("成功从组 '"+g.Name+"' 移除用户:", u.Username)
		}

		changed = append(changed, u.Username)
	}

	return changed, errors.Join(errs...)
}

// 从组的 AuthProfile 中解析指定认证步骤的 Provider 配置
// 四类外部认证源（企微/飞书/钉钉/LDAP）共用；各源仅需提供目标结构与完整性校验
func resolveProviderConfig(db *DB, g *Group, stepType, name string) (map[string]any, error) {
	profile, err := auth.ParseAuthProfile(g.AuthProfile)
	if err != nil {
		return nil, fmt.Errorf("解析认证配置: %w", err)
	}

	for _, step := range profile.Step {
		if step.Type != stepType {
			continue
		}
		if step.Provider == "" {
			return nil, fmt.Errorf("%s步骤未设置 Provider", name)
		}

		config, err := db.Providers.ResolveConfig(step.Provider, stepType)
		if err != nil {
			return nil, fmt.Errorf("解析%s Provider %q: %w", name, step.Provider, err)
		}
		return config, nil
	}

	return nil, fmt.Errorf("认证配置中未找到%s步骤", name)
}

// 外部认证源的同步入口描述（驱动 syncSourceUsers）
type syncSource struct {
	authType string
	name     string
	resolve  func(g *Group) (enabled bool, save func(*Group) ([]string, error), err error)
}

func syncGroupUsers(src syncSource, g *Group) (names []string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("同步 panic: %v\n%s", r, debug.Stack())
		}
	}()

	enabled, save, err := src.resolve(g)
	if err != nil {
		return nil, fmt.Errorf("解析配置: %w", err)
	}
	if !enabled {
		return nil, nil
	}
	if save == nil {
		return nil, fmt.Errorf("同步函数为空")
	}

	return save(g)
}

// 遍历所有组，对配置了该认证源且开启 sync_users 的组执行用户同步
func syncSourceUsers(db *DB, src syncSource) (changed []string) {
	groups, err := db.Groups.GetAllGroups()
	if err != nil {
		base.Error("获取所有组失败:", err)
		return nil
	}

	for i := range groups {
		g := &groups[i]

		if !db.Groups.HasAuthType(g.AuthProfile, src.authType) {
			continue
		}

		names, err := syncGroupUsers(src, g)
		if err != nil {
			base.Error(src.name+"用户同步失败:", g.Name, err)
			continue
		}

		if len(names) == 0 {
			continue
		}

		changed = append(changed, names...)
		base.Info(src.name+"用户组同步成功:", g.Name)
	}

	return changed
}
