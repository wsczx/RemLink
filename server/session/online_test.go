package session

import (
	"fmt"
	"net"
	"testing"
)

type batchUsersStub struct {
	batchCalls int
	getCalls   int
}

func (s *batchUsersStub) Get(name string) (SessionUser, error) {
	s.getCalls++
	return SessionUser{Nickname: name}, nil
}

func (s *batchUsersStub) GetMany(names []string) (map[string]SessionUser, error) {
	s.batchCalls++
	out := make(map[string]SessionUser)
	for _, name := range names {
		out[name] = SessionUser{Nickname: name}
	}
	return out, nil
}

func TestListOnlineUsesBatchUsers(t *testing.T) {
	users := &batchUsersStub{}
	m := NewSessionManager(&Sources{Users: users})
	for i := 0; i < 3; i++ {
		sess := &Session{
			Username: fmt.Sprintf("user-%d", i),
			Group:    "group",
			IsActive: true,
		}
		sess.CSess = &ConnSession{IpAddr: net.ParseIP("10.0.0.2")}
		m.Add(sess)
	}

	rows := m.ListOnline("", "", false)
	if len(rows) != 3 {
		t.Fatalf("expected 3 online sessions, got %d", len(rows))
	}
	if users.batchCalls != 1 {
		t.Fatalf("expected one batch user query, got %d", users.batchCalls)
	}
	if users.getCalls != 0 {
		t.Fatalf("expected no per-session user query, got %d", users.getCalls)
	}
}
