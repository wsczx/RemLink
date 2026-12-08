// LDAP Provider 配置类型及 LDAP 通用操作

package auth

import (
	"crypto/tls"
	"fmt"
	"net"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap"
	"github.com/wsczx/remlink/base"
)

var (
	// IP:Port 格式正则（IPv4），validateAddr 和 RADIUS 校验共用
	ipPortRe = regexp.MustCompile(`^(\d{1,2}|1\d\d|2[0-4]\d|25[0-5])\.(\d{1,2}|1\d\d|2[0-4]\d|25[0-5])\.(\d{1,2}|1\d\d|2[0-4]\d|25[0-5])\.(\d{1,2}|1\d\d|2[0-4]\d|25[0-5])\:([0-9]|[1-9]\d{1,3}|[1-5]\d{4}|6[0-5]{2}[0-3][0-5])$`)
	// DN 格式正则（LDAP Distinguished Name）
	dnRe = regexp.MustCompile(`^(?:(?:CN|cn|OU|ou|DC|dc)\=[^,'"]+,)*(?:CN|cn|OU|ou|DC|dc)\=[^,'"]+$`)
	// Domain:Port 格式正则
	domainPortRe = regexp.MustCompile(`^([a-zA-Z0-9][-a-zA-Z0-9]{0,62}\.)+[A-Za-z]{2,18}\:([0-9]|[1-9]\d{1,3}|[1-5]\d{4}|6[0-5]{2}[0-3][0-5])$`)
)

type LDAPConfig struct {
	Addr               string `json:"addr"`
	Tls                bool   `json:"tls"`
	Ldaps              bool   `json:"ldaps"`
	BindName           string `json:"bind_name"`
	BindPwd            string `json:"bind_pwd"`
	Domain             string `json:"domain"`  // 域名，如 abc.com；未填 BaseDn 时自动推导
	BaseDn             string `json:"base_dn"` // 手动指定时优先于域名推导
	ObjectClass        string `json:"object_class"`
	SearchAttr         string `json:"search_attr"`
	AllowedGroups      string `json:"allowed_groups"`      // 允许的组 DN，分号分隔，留空不限制
	MemberOf           string `json:"member_of"`           // 旧字段，兼容读取
	AllowedDepartments string `json:"allowed_departments"` // 允许的 OU/部门 DN，分号分隔，留空不限制
	AllowedUserIDs     string `json:"allowed_userids"`     // 允许的用户 ID，逗号分隔，留空不限制
	BlockedUserIDs     string `json:"blocked_userids"`     // 拒绝的用户 ID，逗号分隔
	SyncUserStatus     bool   `json:"sync_user_status"`
	EnableOtp          bool   `json:"enable_otp"` // 同步用户时启用 OTP
	SyncUsers          bool   `json:"sync_users"` // 定时自动同步用户
	TlsVerify          bool   `json:"tls_verify"`
}

// 填充 LDAP 默认值
func (c *LDAPConfig) Defaults() {
	if c.ObjectClass == "" {
		c.ObjectClass = "person"
	}
}

// 返回实际搜索根：手动 BaseDn 优先，否则由域名推导
func (c *LDAPConfig) ResolvedBaseDN() string {
	if strings.TrimSpace(c.BaseDn) != "" {
		return strings.TrimSpace(c.BaseDn)
	}
	return domainToBaseDN(c.Domain)
}

// 将 abc.com 转为 DC=abc,DC=com
func domainToBaseDN(domain string) string {
	parts := strings.Split(strings.TrimSpace(domain), ".")
	dcs := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			dcs = append(dcs, "DC="+p)
		}
	}
	return strings.Join(dcs, ",")
}

// 验证 LDAP 配置参数
func (c *LDAPConfig) Validate() error {
	if !validateAddr(c.Addr) {
		return fmt.Errorf("LDAP 服务器地址格式有误")
	}
	if c.BindName == "" {
		return fmt.Errorf("管理员 DN 不能为空")
	}
	if c.BindPwd == "" {
		return fmt.Errorf("管理员密码不能为空")
	}
	baseDN := c.ResolvedBaseDN()
	if baseDN == "" || !validateDN(baseDN) {
		return fmt.Errorf("base DN 格式有误（填域名如 abc.com，或手动指定 BaseDN）")
	}
	if c.ObjectClass == "" {
		return fmt.Errorf("用户对象类不能为空")
	}
	if c.SearchAttr == "" {
		return fmt.Errorf("用户唯一 ID 不能为空")
	}
	for _, group := range c.ParseAllowedGroups() {
		if !validateDN(group) {
			return fmt.Errorf("允许的组 DN 格式有误: %s", group)
		}
	}
	for _, dept := range c.ParseAllowedDepartments() {
		if !validateDN(dept) {
			return fmt.Errorf("允许的部门 DN 格式有误: %s", dept)
		}
		if !strings.EqualFold(dept, baseDN) &&
			!strings.HasSuffix(strings.ToLower(dept), ","+strings.ToLower(baseDN)) {
			return fmt.Errorf("允许的部门 %s 不在 BaseDN %s 之下", dept, baseDN)
		}
	}
	return nil
}

// 建立 LDAP 连接
func (c *LDAPConfig) Connect() (*ldap.Conn, error) {
	// 默认不校验服务端证书；TlsVerify 开启后校验防中间人
	tlsCfg := &tls.Config{
		InsecureSkipVerify: !c.TlsVerify,
	}
	if host, _, err := net.SplitHostPort(c.Addr); err == nil {
		tlsCfg.ServerName = host
	} else {
		tlsCfg.ServerName = c.Addr
	}

	var l *ldap.Conn
	var err error
	if c.Ldaps {
		// LDAPS 直连 TLS 握手（适配 AD 2025 / 自定义 LDAPS 端口）
		l, err = ldap.DialTLS("tcp", c.Addr, tlsCfg)
		if err != nil {
			return nil, fmt.Errorf("LDAP LDAPS 连接失败: %w", err)
		}
	} else {
		l, err = ldap.Dial("tcp", c.Addr)
		if err != nil {
			return nil, fmt.Errorf("LDAP 连接失败: %w", err)
		}
		if c.Tls {
			// 在已建立的明文连接上升级加密（OpenLDAP / 旧版 AD）
			if err := l.StartTLS(tlsCfg); err != nil {
				l.Close()
				return nil, fmt.Errorf("LDAP TLS 连接失败: %w", err)
			}
		}
	}

	if err := l.Bind(c.BindName, c.BindPwd); err != nil {
		l.Close()
		return nil, fmt.Errorf("LDAP 管理员 DN/密码错误: %w", err)
	}

	return l, nil
}

// 构建 LDAP 搜索过滤器
func (c *LDAPConfig) SearchFilter(username string) string {
	f := "(objectClass=" + c.ObjectClass + ")"
	if username != "" {
		f += "(" + c.SearchAttr + "=" + ldap.EscapeFilter(username) + ")"
	} else {
		f += "(" + c.SearchAttr + "=*)"
	}
	return "(&" + f + ")"
}

// 解析允许的组 DN 列表，兼容旧 member_of 字段
func (c *LDAPConfig) ParseAllowedGroups() []string {
	if c.AllowedGroups != "" {
		return parseDNs(c.AllowedGroups)
	}
	return parseDNs(c.MemberOf)
}

// 解析允许的部门（OU/部门 DN）列表
func (c *LDAPConfig) ParseAllowedDepartments() []string {
	return parseDNs(c.AllowedDepartments)
}

// 解析允许的用户 ID 列表
func (c *LDAPConfig) ParseAllowedUserIDs() []string {
	return parseNames(c.AllowedUserIDs)
}

// 解析拒绝的用户 ID 列表
func (c *LDAPConfig) ParseBlockedUserIDs() []string {
	return parseNames(c.BlockedUserIDs)
}

// 按组 DN 取 member 属性；本地域组成员关系在组对象而非用户 memberOf
func (c *LDAPConfig) ResolveGroupMembers(l *ldap.Conn, groupDN string) ([]string, error) {
	searchRequest := ldap.NewSearchRequest(
		groupDN,
		ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 30, false,
		"(objectClass=*)",
		[]string{"member"},
		nil,
	)
	sr, err := l.Search(searchRequest)
	if err != nil {
		return nil, err
	}
	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("未找到组对象: %s", groupDN)
	}
	return sr.Entries[0].GetAttributeValues("member"), nil
}

// 保存名单与允许组成员的预解析结果，登录和同步共用
type LDAPAccess struct {
	searchAttr    string
	blockedUsers  []string
	allowedUsers  []string
	allowedDepts  []string
	allowedGroups []string
	memberDNs     map[string]struct{}
}

// 预解析名单与允许组成员 DN
func (c *LDAPConfig) NewLDAPAccess(l *ldap.Conn) (*LDAPAccess, error) {
	a := &LDAPAccess{
		searchAttr:    c.SearchAttr,
		blockedUsers:  c.ParseBlockedUserIDs(),
		allowedUsers:  c.ParseAllowedUserIDs(),
		allowedDepts:  c.ParseAllowedDepartments(),
		allowedGroups: c.ParseAllowedGroups(),
		memberDNs:     make(map[string]struct{}),
	}
	for _, groupDN := range a.allowedGroups {
		dns, err := c.ResolveGroupMembers(l, groupDN)
		if err != nil {
			// 单个组解析失败不影响其他组，仍可用用户 memberOf 判定
			base.Warn("LDAP 允许组解析失败，跳过组成员查询:", groupDN, err)
			continue
		}
		for _, dn := range dns {
			a.memberDNs[strings.ToLower(dn)] = struct{}{}
		}
	}
	return a, nil
}

// 按部门 → 组 → 用户逐层收窄，每层留空则跳过
func (a *LDAPAccess) Allow(entry *ldap.Entry) bool {
	id := entry.GetAttributeValue(a.searchAttr)
	if slices.Contains(a.blockedUsers, id) {
		return false
	}
	if len(a.allowedDepts) > 0 {
		inDept := false
		for _, deptDN := range a.allowedDepts {
			if strings.EqualFold(entry.DN, deptDN) ||
				strings.HasSuffix(strings.ToLower(entry.DN), ","+strings.ToLower(deptDN)) {
				inDept = true
				break
			}
		}
		if !inDept {
			return false
		}
	}

	if len(a.allowedGroups) > 0 {
		_, inGroup := a.memberDNs[strings.ToLower(entry.DN)]
		if !inGroup {
			userGroups := entry.GetAttributeValues("memberOf")
			for _, groupDN := range a.allowedGroups {
				if slices.ContainsFunc(userGroups, func(dn string) bool { return strings.EqualFold(dn, groupDN) }) {
					inGroup = true
					break
				}
			}
		}
		if !inGroup {
			return false
		}
	}

	if len(a.allowedUsers) > 0 && !slices.Contains(a.allowedUsers, id) {
		return false
	}
	return true
}

// 搜索 LDAP 用户
func (c *LDAPConfig) SearchUsers(l *ldap.Conn, username string, attributes []string) (*ldap.SearchResult, error) {
	filter := c.SearchFilter(username)
	pagingControl := ldap.NewControlPaging(100)

	searchRequest := ldap.NewSearchRequest(
		c.ResolvedBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 30, false,
		filter,
		attributes,
		[]ldap.Control{pagingControl},
	)

	return l.SearchWithPaging(searchRequest, 100)
}

// LDAP 目录树节点，用于配置页选择部门或组
type LDAPDirectory struct {
	DN       string           `json:"dn"`
	Name     string           `json:"name"`
	Type     string           `json:"type"`
	Children []*LDAPDirectory `json:"children"`
}

// 拉取 BaseDN 下的 OU 与组，按 DN 层级组装成树
func (c *LDAPConfig) SearchDirectories(l *ldap.Conn) ([]*LDAPDirectory, error) {
	filter := "(|(objectClass=organizationalUnit)(objectClass=group)(objectClass=posixGroup))"
	searchRequest := ldap.NewSearchRequest(
		c.ResolvedBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 30, false,
		filter, []string{"ou", "cn"}, nil,
	)
	sr, err := l.Search(searchRequest)
	if err != nil {
		return nil, err
	}
	return buildDirectoryTree(sr), nil
}

func buildDirectoryTree(sr *ldap.SearchResult) []*LDAPDirectory {
	nodes := make(map[string]*LDAPDirectory)
	for _, entry := range sr.Entries {
		name := entry.GetAttributeValue("ou")
		typ := "ou"
		if name == "" {
			name = entry.GetAttributeValue("cn")
			typ = "group"
		}
		nodes[strings.ToLower(entry.DN)] = &LDAPDirectory{
			DN:       entry.DN,
			Name:     name,
			Type:     typ,
			Children: []*LDAPDirectory{},
		}
	}

	var roots []*LDAPDirectory
	for key, node := range nodes {
		parentKey := parentDN(key)
		if parent := nodes[parentKey]; parent != nil && parent != node {
			parent.Children = append(parent.Children, node)
		} else {
			roots = append(roots, node)
		}
	}
	sortDirectories(roots)
	return roots
}

// 入参 dn 已转为小写，父 DN 可直接用作 map 键
func parentDN(dn string) string {
	if _, after, ok := strings.Cut(dn, ","); ok {
		return after
	}
	return ""
}

func sortDirectories(nodes []*LDAPDirectory) {
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
	for _, n := range nodes {
		sortDirectories(n.Children)
	}
}

func validateAddr(addr string) bool {
	return ipPortRe.MatchString(addr) || domainPortRe.MatchString(addr)
}

func validateDN(dn string) bool {
	return dnRe.MatchString(dn)
}

// 检查 LDAP 账号状态（AD/LDAP 通用）
func CheckAccountStatus(sr *ldap.SearchResult) error {
	const (
		ACCOUNTDISABLE = 2
		LOCKOUT        = 16
		// AD 中 accountExpires 为此值时表示"永不过期"
		accountNeverExpires = 9223372036854775807
	)

	for _, attr := range sr.Entries[0].Attributes {
		switch attr.Name {
		case "userAccountControl":
			if len(attr.Values) > 0 {
				val, err := strconv.ParseInt(attr.Values[0], 10, 64)
				if err != nil {
					continue
				}
				if (val & LOCKOUT) != 0 {
					return fmt.Errorf("账号已被锁定")
				}
				if (val & ACCOUNTDISABLE) != 0 {
					return fmt.Errorf("账号已禁用")
				}
			}
		case "accountExpires":
			if len(attr.Values) > 0 {
				val, err := strconv.ParseInt(attr.Values[0], 10, 64)
				if err != nil {
					continue
				}
				if val > 0 && val < accountNeverExpires {
					expireTime := time.Unix((val-116444736000000000)/10000000, 0)
					if expireTime.Before(time.Now()) {
						return fmt.Errorf("账号已过期(%s)", expireTime.Format("2006-01-02 15:04:05"))
					}
				}
			}
		case "shadowExpire":
			if len(attr.Values) > 0 {
				val, err := strconv.ParseInt(attr.Values[0], 10, 64)
				if err != nil {
					continue
				}
				switch {
				case val == -1:
					return nil
				case val == 1:
					return fmt.Errorf("账号已停用")
				case val > 1:
					expireTime := time.Unix(val*86400, 0)
					t := time.Date(expireTime.Year(), expireTime.Month(), expireTime.Day(), 23, 59, 59, 0, time.Local)
					if t.Before(time.Now()) {
						return fmt.Errorf("账号已过期(%s)", t.Format("2006-01-02"))
					}
					return nil
				default:
					return fmt.Errorf("shadowExpire 值异常: %d", val)
				}
			}
		}
	}
	return nil
}
