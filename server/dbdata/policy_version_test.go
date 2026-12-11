package dbdata

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestPolicyVersionChanges(t *testing.T) {
	ast := assert.New(t)
	now := time.Now()
	g := &Group{Id: 1, UpdatedAt: now}
	p := &Policy{Id: 2, UpdatedAt: now}
	u := &User{Id: 3, UpdatedAt: now, Status: 1, Groups: []string{"g1"}, PolicyId: 4}

	first := policyVersion(g, p, u)
	ast.NotEmpty(first)
	ast.Equal(first, policyVersion(g, p, u))

	p.UpdatedAt = now.Add(time.Nanosecond)
	ast.NotEqual(first, policyVersion(g, p, u))

	g.UpdatedAt = now.Add(2 * time.Nanosecond)
	ast.NotEqual(first, policyVersion(g, p, u))

	u.Status = 0
	ast.NotEqual(first, policyVersion(g, p, u))
	u.Status = 1
	u.Groups = []string{"g2"}
	ast.NotEqual(first, policyVersion(g, p, u))
	u.Groups = []string{"g1"}
	u.PolicyId = 5
	ast.NotEqual(first, policyVersion(g, p, u))
}
