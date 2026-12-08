package auth

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRADIUSAuth_Name(t *testing.T) {
	assert.Equal(t, "radius", (&RADIUSAuth{}).Name())
}

func TestRADIUSAuth_EmptyUsernamePending(t *testing.T) {
	a := &RADIUSAuth{}
	ctx := &Context{
		Conn: ConnInfo{Username: "", Password: "pw", GroupName: "g1"},
	}
	r, err := a.Authenticate(ctx)
	assert.Equal(t, StepPending, r)
	assert.NoError(t, err)
}

func TestRADIUSAuth_EmptyPasswordPending(t *testing.T) {
	a := &RADIUSAuth{}
	ctx := &Context{
		Conn: ConnInfo{Username: "alice", Password: "", GroupName: "g1"},
	}
	r, err := a.Authenticate(ctx)
	assert.Equal(t, StepPending, r)
	assert.NoError(t, err)
}

func TestRADIUSAuth_Challenge(t *testing.T) {
	a := &RADIUSAuth{}
	c := a.Challenge()
	assert.NotNil(t, c)
	assert.Equal(t, ChallengeRADIUS, c.Type)
	assert.Equal(t, "radius_challenge", c.Template)
}
