// LDAP Provider 配置类型及 LDAP 通用操作

package auth

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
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

const ldapTimeout = 10 * time.Second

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
	UserFilter         string `json:"user_filter"`         // 自定义用户过滤规则，填写后替代四个简单筛选字段
	SyncUserStatus     bool   `json:"sync_user_status"`
	EnableOtp          bool   `json:"enable_otp"` // 同步用户时启用 OTP
	SyncUsers          bool   `json:"sync_users"` // 定时自动同步用户
	TlsVerify          bool   `json:"tls_verify"`
	CaCert             string `json:"ca_cert"` // 自定义 CA 证书（PEM），校验自签 LDAP 服务端证书时使用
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
	if strings.TrimSpace(c.UserFilter) != "" {
		filled := func(v string) bool { return strings.TrimSpace(v) != "" }
		if filled(c.AllowedGroups) || filled(c.MemberOf) || filled(c.AllowedDepartments) ||
			filled(c.AllowedUserIDs) || filled(c.BlockedUserIDs) {
			return fmt.Errorf("填写自定义用户过滤规则后，不允许再填写允许组/允许部门/允许用户/拒绝用户")
		}
		uf := strings.TrimSpace(c.UserFilter)
		if strings.Count(uf, "(") != strings.Count(uf, ")") {
			return fmt.Errorf("自定义用户过滤规则括号不匹配")
		}
		if strings.Contains(uf, "%(") {
			return fmt.Errorf("自定义用户过滤规则不支持 %%() 占位符，用户名条件系统自动追加，无需填写")
		}
		if _, err := ldap.CompileFilter("(&(objectClass=" + c.ObjectClass + ")" +
			uf + "(" + c.SearchAttr + "=*))"); err != nil {
			return fmt.Errorf("自定义用户过滤规则语法有误: %w", err)
		}
	} else {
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
	}
	return nil
}

// 解析自定义 CA 证书为根证书池，兼容 PEM 与 Base64 编码的 DER（Windows 导出的 .cer）
func (c *LDAPConfig) caCertPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	raw := strings.TrimSpace(c.CaCert)
	if pool.AppendCertsFromPEM([]byte(raw)) {
		return pool, nil
	}
	// Windows 证书管理器导出的 Base64 .cer 无 PEM 头尾
	if der, err := base64.StdEncoding.DecodeString(raw); err == nil {
		if cert, err := x509.ParseCertificate(der); err == nil {
			pool.AddCert(cert)
			return pool, nil
		}
	}
	return nil, fmt.Errorf("LDAP CA 证书格式有误，须为 PEM 或 Base64 编码的 DER")
}

// 建立 LDAP 连接
func (c *LDAPConfig) Connect() (*ldap.Conn, error) {
	// 默认不校验服务端证书；TlsVerify 开启后校验防中间人
	tlsCfg := &tls.Config{
		InsecureSkipVerify: !c.TlsVerify,
	}
	if c.TlsVerify && strings.TrimSpace(c.CaCert) != "" {
		pool, err := c.caCertPool()
		if err != nil {
			return nil, err
		}
		tlsCfg.RootCAs = pool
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

	// Bind/Search 超时，避免服务端不响应时永久阻塞
	l.SetTimeout(ldapTimeout)

	if err := l.Bind(c.BindName, c.BindPwd); err != nil {
		l.Close()
		return nil, fmt.Errorf("LDAP 管理员 DN/密码错误: %w", err)
	}

	return l, nil
}

// 构建 LDAP 搜索过滤器
func (c *LDAPConfig) SearchFilter(username string) string {
	f := "(objectClass=" + c.ObjectClass + ")"
	if uf := strings.TrimSpace(c.UserFilter); uf != "" {
		// 自定义过滤规则原样 AND 进搜索条件
		f += uf
	}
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

const (
	// AD 递归成员匹配 OID
	adChainMatchOID = "1.2.840.113556.1.4.1941"
)

const ldapPageSize = 100

// 组的直接成员：DN 形式（member/uniqueMember）与 UID 形式（memberUid，posixGroup）
type groupMembers struct {
	dns  []string
	uids []string
}

// 分页查询，避免 AD 默认 1000 条上限静默截断
func (c *LDAPConfig) searchPaged(l *ldap.Conn, req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	req.Controls = []ldap.Control{ldap.NewControlPaging(ldapPageSize)}
	return l.SearchWithPaging(req, ldapPageSize)
}

// 一次查询取所有组的直接成员映射，兼容 OpenLDAP/AD
func (c *LDAPConfig) allGroupMembers(l *ldap.Conn) (map[string]groupMembers, error) {
	filter := "(|(objectClass=group)(objectClass=groupOfNames)(objectClass=posixGroup)(objectClass=groupOfUniqueNames))"
	req := ldap.NewSearchRequest(
		c.ResolvedBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 30, false,
		filter, []string{"member", "uniqueMember", "memberUid"}, nil,
	)
	sr, err := c.searchPaged(l, req)
	if err != nil {
		return nil, err
	}
	out := make(map[string]groupMembers, len(sr.Entries))
	for _, e := range sr.Entries {
		out[strings.ToLower(e.DN)] = groupMembers{
			dns:  append(e.GetAttributeValues("member"), e.GetAttributeValues("uniqueMember")...),
			uids: e.GetAttributeValues("memberUid"),
		}
	}
	return out, nil
}

// 广度优先展开组的全部成员（含嵌套子组），去重防循环；DN 与 UID 分开返回
func expandGroupMembers(groups map[string]groupMembers, root string) ([]string, []string) {
	visited := map[string]struct{}{}
	dnSet := map[string]struct{}{}
	uidSet := map[string]struct{}{}
	queue := []string{root}
	for len(queue) > 0 {
		next := make([]string, 0)
		for _, dn := range queue {
			if _, seen := visited[dn]; seen {
				continue
			}
			visited[dn] = struct{}{}
			members := groups[dn]
			for _, member := range members.dns {
				lower := strings.ToLower(member)
				dnSet[lower] = struct{}{}
				if _, isGroup := groups[lower]; isGroup {
					next = append(next, lower)
				}
			}
			for _, uid := range members.uids {
				uidSet[strings.ToLower(uid)] = struct{}{}
			}
		}
		queue = next
	}
	dns := make([]string, 0, len(dnSet))
	for dn := range dnSet {
		dns = append(dns, dn)
	}
	uids := make([]string, 0, len(uidSet))
	for uid := range uidSet {
		uids = append(uids, uid)
	}
	return dns, uids
}

// AD 用 OID 一次查所有允许组的嵌套成员
func (c *LDAPConfig) adNestedMembers(l *ldap.Conn, groupDNs []string) ([]string, error) {
	parts := make([]string, 0, len(groupDNs))
	for _, dn := range groupDNs {
		parts = append(parts, "(memberOf:"+adChainMatchOID+":="+ldap.EscapeFilter(dn)+")")
	}
	filter := "(&(objectClass=" + c.ObjectClass + ")(|" + strings.Join(parts, "") + "))"
	req := ldap.NewSearchRequest(
		c.ResolvedBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 30, false,
		filter, []string{"distinguishedName"}, nil,
	)
	sr, err := c.searchPaged(l, req)
	if err != nil {
		return nil, err
	}
	dns := make([]string, 0, len(sr.Entries))
	for _, e := range sr.Entries {
		dns = append(dns, e.DN)
	}
	return dns, nil
}

// 按 DN 直接查一层成员，不挑 objectClass，作为非标准组对象的兜底
func (c *LDAPConfig) resolveGroupMembersDirect(l *ldap.Conn, groupDN string) (groupMembers, error) {
	req := ldap.NewSearchRequest(
		groupDN,
		ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 30, false,
		"(objectClass=*)", []string{"member", "uniqueMember", "memberUid"}, nil,
	)
	sr, err := l.Search(req)
	if err != nil {
		return groupMembers{}, err
	}
	if len(sr.Entries) == 0 {
		return groupMembers{}, fmt.Errorf("未找到组对象: %s", groupDN)
	}
	e := sr.Entries[0]
	return groupMembers{
		dns:  append(e.GetAttributeValues("member"), e.GetAttributeValues("uniqueMember")...),
		uids: e.GetAttributeValues("memberUid"),
	}, nil
}

// 保存名单与允许组成员的预解析结果，登录和同步共用
type LDAPAccess struct {
	searchAttr    string
	blockedUsers  []string
	allowedUsers  []string
	allowedDepts  []string
	allowedGroups []string
	memberDNs     map[string]struct{}
	memberUIDs    map[string]struct{}
	customFilter  bool // 自定义过滤规则已在 LDAP 搜索层完成筛选
}

func (a *LDAPAccess) addGroupMembers(m groupMembers) {
	for _, dn := range m.dns {
		a.memberDNs[strings.ToLower(dn)] = struct{}{}
	}
	for _, uid := range m.uids {
		a.memberUIDs[strings.ToLower(uid)] = struct{}{}
	}
}

// 预解析名单与允许组成员
func (c *LDAPConfig) NewLDAPAccess(l *ldap.Conn) (*LDAPAccess, error) {
	a := &LDAPAccess{
		searchAttr:    c.SearchAttr,
		blockedUsers:  c.ParseBlockedUserIDs(),
		allowedUsers:  c.ParseAllowedUserIDs(),
		allowedDepts:  c.ParseAllowedDepartments(),
		allowedGroups: c.ParseAllowedGroups(),
		memberDNs:     make(map[string]struct{}),
		memberUIDs:    make(map[string]struct{}),
		customFilter:  strings.TrimSpace(c.UserFilter) != "",
	}
	if a.customFilter || len(a.allowedGroups) == 0 {
		return a, nil
	}
	// AD：一次 OID 查询取所有允许组的全部嵌套成员
	if dns, err := c.adNestedMembers(l, a.allowedGroups); err != nil {
		base.Debug("LDAP 递归组查询失败，回退批量展开:", err)
	} else if len(dns) > 0 {
		for _, dn := range dns {
			a.memberDNs[strings.ToLower(dn)] = struct{}{}
		}
		return a, nil
	}
	// 回退：一次取所有组关系，逐个允许组展开
	groups, err := c.allGroupMembers(l)
	if err != nil {
		// 批量查询失败时逐组直接查一层，避免全部允许组失效
		base.Warn("LDAP 组关系查询失败，回退逐组查询:", err)
		for _, groupDN := range a.allowedGroups {
			m, err := c.resolveGroupMembersDirect(l, groupDN)
			if err != nil {
				base.Warn("LDAP 允许组解析失败:", groupDN, err)
				continue
			}
			a.addGroupMembers(m)
		}
		return a, nil
	}
	for _, groupDN := range a.allowedGroups {
		root := strings.ToLower(groupDN)
		var members groupMembers
		if _, ok := groups[root]; ok {
			dns, uids := expandGroupMembers(groups, root)
			members = groupMembers{dns: dns, uids: uids}
		} else {
			// 非标准 objectClass 的组：按 DN 直接查一层
			base.Debug("LDAP 组未命中标准 objectClass，回退按 DN 直接查成员:", groupDN)
			m, err := c.resolveGroupMembersDirect(l, groupDN)
			if err != nil {
				base.Warn("LDAP 允许组解析失败:", groupDN, err)
				continue
			}
			members = m
		}
		a.addGroupMembers(members)
	}
	return a, nil
}

// 按部门 → 组 → 用户逐层收窄，每层留空则跳过
func (a *LDAPAccess) Allow(entry *ldap.Entry) bool {
	id := entry.GetAttributeValue(a.searchAttr)
	if slices.Contains(a.blockedUsers, id) {
		return false
	}
	if a.customFilter {
		return true // 筛选已在 LDAP 搜索层按 UserFilter 完成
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
			_, inGroup = a.memberUIDs[strings.ToLower(id)]
		}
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
