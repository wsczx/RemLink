package session

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

type recordingEvents struct {
	added   []string
	nodeIDs []string
	closed  []string
}

func (o *recordingEvents) Added(token, nodeID string) {
	o.added = append(o.added, token)
	o.nodeIDs = append(o.nodeIDs, nodeID)
}
func (o *recordingEvents) Closed(token string) { o.closed = append(o.closed, token) }

func TestSessionEvents(t *testing.T) {
	obs := &recordingEvents{}
	m := NewSessionManager(testSources(), "node-test")
	m.SetEvents(obs)

	s := m.Add(&Session{})
	assert.Equal(t, []string{s.Token}, obs.added)
	assert.Equal(t, []string{"node-test"}, obs.nodeIDs)

	m.CloseSess(s.Token)
	assert.Equal(t, []string{s.Token}, obs.closed)
}
