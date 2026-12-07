package app

import (
	"embed"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/service"
	"github.com/wsczx/remlink/session"
)

// 验证两个 App 的会话管理器与编排服务实例互不干扰
func TestAppInstancesIsolated(t *testing.T) {
	a1 := New(embed.FS{})
	a2 := New(embed.FS{})

	a1.sessions = session.NewSessionManager(nil)
	a2.sessions = session.NewSessionManager(nil)

	obs1 := &countingEvents{}
	a1.sessions.SetEvents(obs1)
	// a2 不设 events

	s1 := a1.sessions.Add(&session.Session{Username: "user-a"})
	assert.Nil(t, a2.sessions.Token2Sess(s1.Token), "App1 的会话不应出现在 App2 的会话表")
	assert.Len(t, obs1.added, 1, "App1 的 events 应收到通知")

	// 两个 Service 实例持有不同的 sessions，互不覆盖
	a1.serviceSvc = service.New(nil, a1.sessions)
	a2.serviceSvc = service.New(nil, a2.sessions)
	assert.NotNil(t, a1.serviceSvc)
	assert.NotNil(t, a2.serviceSvc)
	assert.NotSame(t, a1.serviceSvc, a2.serviceSvc, "两个 App 的 Service 必须是不同实例")
}

type countingEvents struct {
	added  []string
	closed []string
}

func (o *countingEvents) Added(token, _ string) { o.added = append(o.added, token) }
func (o *countingEvents) Closed(token string)   { o.closed = append(o.closed, token) }
