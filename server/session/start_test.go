package session

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/base"
)

func TestStartStopsOnPoolInitFailure(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{Ipv4CIDR: "invalid"})
	m := NewSessionManager(nil)
	ctx := t.Context()

	err := Start(ctx, m)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "IP池初始化失败")
}
