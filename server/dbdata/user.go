package dbdata

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/security"
	"github.com/wsczx/remlink/pkg/utils"
	"github.com/xlzd/gotp"
)

// 用户与设备映射的存储入口
type Users struct{ *table[User] }

// 按条件分页查询
func (st *Users) FindPage(page, pageSize int, where string, args ...any) ([]User, int, error) {
	var dest []User
	var count int
	var err error
	if where != "" {
		count = st.engine().CountWhere(&User{}, where, args...)
		err = st.engine().FindWhere(&dest, pageSize, page, where, args...)
	} else {
		count = st.engine().Count(&User{})
		err = st.engine().Find(&dest, pageSize, page)
	}
	if dest == nil {
		dest = []User{}
	}
	return dest, count, err
}

// 创建绑定指定 DB 的存储入口
func NewUsers(db *DB) *Users {
	return &Users{table: &table[User]{db: db}}
}

func (u *User) IsExpired() bool {
	return utils.IsExpired(u.LimitTime)
}

// 插入数据库前加密密码
func (u *User) BeforeInsert() {
	if base.GetCfg().EncryptionPassword && !utils.IsBcryptHash(u.PinCode) {
		hashedPassword, err := utils.PasswordHash(u.PinCode)
		if err != nil {
			base.Error(err)
		}
		u.PinCode = hashedPassword
	}
}

// 更新数据库前加密密码
func (u *User) BeforeUpdate() {
	if !utils.IsBcryptHash(u.PinCode) && base.GetCfg().EncryptionPassword {
		hashedPassword, err := utils.PasswordHash(u.PinCode)
		if err != nil {
			base.Error(err)
		}
		u.PinCode = hashedPassword
	}
}

// 认证模块使用的用户信息
func (u *User) ToAuthInfo() *auth.UserInfo {
	return &auth.UserInfo{
		Username:   u.Username,
		Nickname:   u.Nickname,
		Type:       u.Type,
		Groups:     u.Groups,
		OtpSecret:  u.OtpSecret.String(),
		DisableOtp: u.DisableOtp,
		LimitTime:  u.LimitTime,
		Phone:      u.Phone,
		Email:      u.Email,
		ForcePwd:   u.ForcePwd,
	}
}

func (st *Users) SetUser(v *User) error {
	var err error
	if v.Username == "" || len(v.Groups) == 0 {
		return errors.New("用户名或组错误")
	}

	planPass := v.PinCode

	if planPass == "" {
		planPass = utils.RandomRunes(8)
	}
	v.PinCode = planPass

	if v.Id == 0 && v.OtpSecret == "" {
		v.OtpSecret = security.EncryptedString(gotp.RandomSecret(32))
	}

	ng := []string{}
	groups := st.db.Groups.GetGroupNames()
	for _, g := range v.Groups {
		if slices.Contains(groups, g) {
			ng = append(ng, g)
		}
	}
	if len(ng) == 0 {
		return errors.New("用户名或组错误")
	}
	v.Groups = ng

	if v.PolicyId > 0 {
		var policy Policy
		if err := st.engine().Get("Id", v.PolicyId, &policy); err != nil {
			return errors.New("引用的策略不存在")
		}
		if policy.Status != 1 {
			return errors.New("引用的策略已停用，请选择启用的策略")
		}
	}

	// 检查用户名是否重复
	var exist User
	err = st.engine().Get("Username", v.Username, &exist)
	if err == nil {
		if v.Id == 0 || exist.Id != v.Id {
			return errors.New("用户名已存在")
		}
	}

	var old User
	isUpdate := v.Id > 0 && st.engine().Get("Id", v.Id, &old) == nil

	if isUpdate {
		v.TrafficUsed = old.TrafficUsed
		v.TrafficResetAt = old.TrafficResetAt
		v.CreatedAt = old.CreatedAt
		if v.OtpSecret == "" {
			v.OtpSecret = old.OtpSecret
		}
	}

	v.UpdatedAt = time.Now()
	if v.Id > 0 {
		err = st.engine().Save(v)
	} else {
		err = st.engine().Insert(v)
	}

	return err
}

// 从所有用户的组列表中移除已删除的组
func (st *Users) RemoveGroupFromUsers(groupName string) error {
	var users []User
	if err := st.engine().Find(&users, 0, 0); err != nil {
		return err
	}
	for i := range users {
		if !slices.Contains(users[i].Groups, groupName) {
			continue
		}
		if idx := slices.Index(users[i].Groups, groupName); idx >= 0 {
			users[i].Groups = slices.Delete(users[i].Groups, idx, idx+1)
		}
		if err := st.engine().Save(&users[i]); err != nil {
			return err
		}
	}
	return nil
}

// 返回所有"Groups 字段包含 groups 中任一组名"的用户
func (st *Users) InGroups(groups []string) ([]User, error) {
	if len(groups) == 0 {
		return nil, nil
	}
	want := make(map[string]bool, len(groups))
	for _, g := range groups {
		want[g] = true
	}
	var allUsers []User
	if err := st.engine().Find(&allUsers, 0, 0); err != nil {
		return nil, err
	}
	var matched []User
	for _, u := range allUsers {
		for _, g := range u.Groups {
			if want[g] {
				matched = append(matched, u)
				break
			}
		}
	}
	return matched, nil
}

// 用户维度聚合统计
type UserStats struct {
	Total    int
	Local    int
	External int
	Active   int
	Disable  int
}

// 在不分页、不全量加载对象的前提下，对当前筛选条件做聚合统计
// 用 SQL 的 COUNT + CASE WHEN 在数据库侧完成统计，避免把全表用户载入内存
// 外部用户 = 所有非本地用户类型（ldap/radius/wxwork/dingtalk/feishu/external 均算外部）
func (st *Users) StatsWhere(where string, args ...any) (UserStats, error) {
	var s UserStats
	t := st.engine().QuoteIdent("type")
	u := st.engine().QuoteIdent("user")
	sql := fmt.Sprintf(`SELECT
		COUNT(*) AS %s,
		SUM(CASE WHEN %s = 'local' THEN 1 ELSE 0 END) AS %s,
		SUM(CASE WHEN %s = 'ldap' THEN 1 ELSE 0 END) AS %s,
		SUM(CASE WHEN %s != 'local' THEN 1 ELSE 0 END) AS %s,
		SUM(CASE WHEN status = 1 THEN 1 ELSE 0 END) AS %s,
		SUM(CASE WHEN status != 1 THEN 1 ELSE 0 END) AS %s
		FROM %s`,
		st.engine().QuoteIdent("total"), t, st.engine().QuoteIdent("local"),
		t, st.engine().QuoteIdent("ldap"),
		t, st.engine().QuoteIdent("external"),
		st.engine().QuoteIdent("active"), st.engine().QuoteIdent("disable"), u)
	if where != "" {
		sql += " WHERE " + where
	}
	if _, err := st.sql().SQL(sql, args...).Get(&s); err != nil {
		return s, err
	}
	return s, nil
}

// 返回引用了指定策略的用户数量
func (st *Users) CountByPolicy(policyId int) int {
	return st.engine().CountWhere(&User{}, "policy_id=?", policyId)
}

// 按 ID 加载用户
func (st *Users) FindByID(id int, dest *User) error {
	return st.engine().Get("Id", id, dest)
}

// 按 ID 加载用户，返回指针
func (st *Users) GetByID(id int) (*User, error) {
	var u User
	if err := st.FindByID(id, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

// 按用户名加载用户
func (st *Users) GetByUsername(name string, dest *User) error {
	return st.engine().Get("Username", name, dest)
}

// 按手机号加载用户
func (st *Users) GetByPhone(phone string, dest *User) error {
	return st.engine().Get("Phone", phone, dest)
}

// 返回全量用户列表
func (st *Users) FindAll(dest *[]User) error {
	return st.engine().Find(dest, 0, 0)
}

// 返回用户总行数
func (st *Users) Count() int {
	return st.engine().Count(&User{})
}

// 批量把用户改挂到指定策略
func (st *Users) SetPolicy(ids []int, policyID int) (int, error) {
	count := 0
	for _, id := range ids {
		u, err := st.GetByID(id)
		if err != nil {
			continue
		}
		u.PolicyId = policyID
		if err := st.Save(u); err != nil {
			return count, fmt.Errorf("更新用户 %s 失败: %w", u.Username, err)
		}
		count++
	}
	return count, nil
}

// 批量把当前引用指定策略的用户移出该策略
func (st *Users) ClearPolicy(ids []int, policyID int) (int, error) {
	count := 0
	for _, id := range ids {
		u, err := st.GetByID(id)
		if err != nil || u.PolicyId != policyID {
			continue
		}
		u.PolicyId = 0
		if err := st.Save(u); err != nil {
			return count, fmt.Errorf("移出用户 %s 失败: %w", u.Username, err)
		}
		count++
	}
	return count, nil
}

func (st *Users) ResetUserTraffic(username string) error {
	_, err := st.UpdateColumns("username=?", []string{"traffic_used", "traffic_reset_at"}, &User{}, username)
	return err
}
func (st *Users) ByIDs(ids []int) ([]User, error) {
	users, err := st.FindIn("id", ids)
	if err != nil {
		return nil, err
	}
	return users, nil
}

// 批量插入用户记录
func (st *Users) InsertBatch(v any) error {
	return st.engine().InsertBatch(v)
}

// 插入单条用户记录
func (st *Users) Insert(u *User) error {
	return st.engine().Insert(u)
}

// 保存用户记录（新增或更新）
func (st *Users) Save(u *User) error {
	return st.engine().Save(u)
}

// 按主键删除记录
func (st *Users) Delete(id int) error {
	return st.engine().Delete(&User{Id: id})
}

func (st *Users) DeleteUsers(ids []int) (int64, error) {
	return st.engine().DeleteWhere(&User{}, "id IN (?)", ids)
}

// 更新密码并清除强制改密标记
func (st *Users) UpdatePassword(username, hashed string) error {
	_, err := st.UpdateColumns("username = ?", []string{"pin_code", "change_pwd"}, &User{PinCode: hashed, ForcePwd: false}, username)
	return err
}

// 重置二次验证密钥并启用二次验证
func (st *Users) ResetOTP(username, secret string) error {
	_, err := st.UpdateColumns("username = ?", []string{"otp_secret", "disable_otp"}, &User{OtpSecret: security.EncryptedString(secret), DisableOtp: false}, username)
	return err
}

func (st *Users) SetForcePwd(username string, force bool) error {
	_, err := st.UpdateColumns("username = ?", []string{"change_pwd"}, &User{ForcePwd: force}, username)
	return err
}
