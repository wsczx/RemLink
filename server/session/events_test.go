package session

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

type recordingEvents struct {
	added  []string
	closed []string
}

func (o *recordingEvents) Added(token string) {
	o.added = append(o.added, token)
}
func (o *recordingEvents) Closed(token string) { o.closed = append(o.closed, token) }

func TestSessionEvents(t *testing.T) {
	obs := &recordingEvents{}
	m := NewSessionManager(testSources())
	m.SetEvents(obs)

	s := m.Add(&Session{})
	assert.Equal(t, []string{s.Token}, obs.added)

	m.CloseSess(s.Token)
	assert.Equal(t, []string{s.Token}, obs.closed)
}
