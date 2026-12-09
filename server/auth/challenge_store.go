package auth

import (
	"sync"
	"sync/atomic"
	"time"
)

// 挑战中间态的有效期，与 handler 侧认证会话一致
const challengeTTL = 5 * time.Minute

// 挑战中间态存储：token → 认证上下文
// token 由调用方提供（handler 会话 id），域内不假设会话语义
// 存放内容：连接信息、用户信息、各认证器中间态（OTP/SMS/RADIUS/SSO）、管道断点
type ChallengeStore struct {
	mu     sync.Mutex
	items  map[string]*challengeItem
	locks  sync.Map // token → *challengeLock，串行化同一 token 的恢复
	lockMu sync.Mutex
	ttl    time.Duration
}

type challengeItem struct {
	ctx       *Context
	createdAt time.Time
}

func NewChallengeStore(ttl time.Duration) *ChallengeStore {
	return &ChallengeStore{items: make(map[string]*challengeItem), ttl: ttl}
}

// 保存挑战上下文，顺带清除过期条目
func (s *ChallengeStore) Save(token string, ctx *Context) {
	if token == "" || ctx == nil {
		return
	}
	s.mu.Lock()
	if old, ok := s.items[token]; ok {
		old.ctx = ctx
	} else {
		s.items[token] = &challengeItem{ctx: ctx, createdAt: time.Now()}
	}
	s.removeExpiredLocked()
	s.mu.Unlock()
}

// 取出挑战上下文，已过期则删除
func (s *ChallengeStore) Get(token string) (*Context, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	it, ok := s.items[token]
	if !ok {
		return nil, false
	}
	if time.Since(it.createdAt) > s.ttl {
		delete(s.items, token)
		return nil, false
	}
	return it.ctx, true
}

// 删除挑战上下文
func (s *ChallengeStore) Delete(token string) {
	s.mu.Lock()
	delete(s.items, token)
	s.mu.Unlock()
}

type challengeLock struct {
	mu   sync.Mutex
	refs atomic.Int32
}

// 串行化同一 token 的认证恢复，释放后移除锁条目
func (s *ChallengeStore) Lock(token string) func() {
	if token == "" {
		return func() {}
	}
	s.lockMu.Lock()
	v, _ := s.locks.LoadOrStore(token, &challengeLock{})
	l := v.(*challengeLock)
	l.refs.Add(1)
	s.lockMu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		s.lockMu.Lock()
		if l.refs.Add(-1) == 0 {
			s.locks.CompareAndDelete(token, l)
		}
		s.lockMu.Unlock()
	}
}

// 清除过期挑战，返回清除数量
func (s *ChallengeStore) Cleanup() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.removeExpiredLocked()
}

func (s *ChallengeStore) removeExpiredLocked() int {
	n := 0
	for k, v := range s.items {
		if time.Since(v.createdAt) > s.ttl {
			delete(s.items, k)
			n++
		}
	}
	return n
}
