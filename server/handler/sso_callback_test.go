package handler

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

type testSSOCallback struct {
	deptErr error
	blocked bool
	allowed bool
}

func (c *testSSOCallback) getUser(string) (string, string, error) { return "alice", "Alice", nil }
func (c *testSSOCallback) checkDept(string) error                 { return c.deptErr }
func (c *testSSOCallback) isBlocked(string) bool                  { return c.blocked }
func (c *testSSOCallback) isAllowed(string) bool                  { return c.allowed }

func TestSSOAuthorizeAllowUsersBypassesDepartment(t *testing.T) {
	cb := &testSSOCallback{deptErr: errors.New("dept denied"), allowed: true}
	assert.NoError(t, ssoAuthorize(cb, "alice"))

	cb.allowed = false
	assert.Error(t, ssoAuthorize(cb, "alice"))

	cb.blocked = true
	assert.ErrorIs(t, ssoAuthorize(cb, "alice"), errSSOBlocked)
}
