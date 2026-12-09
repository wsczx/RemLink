package auth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestChallengeSaveKeepsAbsoluteTTL(t *testing.T) {
	store := NewChallengeStore(20 * time.Millisecond)
	store.Save("token", &Context{})
	time.Sleep(10 * time.Millisecond)
	store.Save("token", &Context{})
	time.Sleep(15 * time.Millisecond)
	_, ok := store.Get("token")
	assert.False(t, ok, "重试不能刷新挑战绝对有效期")
}
