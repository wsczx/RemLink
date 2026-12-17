package session

// 判断连接使用的策略快照是否已经过期
type PolicyRuntime struct {
	policies Policies
}

func NewPolicyRuntime(policies Policies) *PolicyRuntime {
	return &PolicyRuntime{policies: policies}
}

// 查询当前策略版本
func (r *PolicyRuntime) Version(username, group string) string {
	if r == nil || r.policies == nil {
		return ""
	}
	policy, err := r.policies.SessionPolicy(username, group)
	if err != nil || policy == nil {
		return ""
	}
	return policy.PolicyVersion
}

// 判断连接快照是否过期
func (r *PolicyRuntime) Outdated(username string, settings *ConnSettings) bool {
	if r == nil || settings == nil || settings.PolicyVersion == "" {
		return false
	}
	dbVersion := r.Version(username, settings.GroupName)
	return dbVersion != "" && dbVersion != settings.PolicyVersion
}
