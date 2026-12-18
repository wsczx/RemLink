package webvpn

import (
	"sync"
	"time"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
)

type userCacheEntry struct {
	user   *dbdata.User
	expire time.Time
}

type UserResolver struct {
	mu        sync.Mutex
	users     *dbdata.Users
	cache     map[string]*userCacheEntry
	ttl       time.Duration
	maxSize   int
	minClean  time.Duration
	lastClean time.Time
}

func NewUserResolver(users *dbdata.Users) *UserResolver {
	if users == nil {
		base.Fail("webvpn user store unbound")
	}
	return &UserResolver{
		users:    users,
		cache:    make(map[string]*userCacheEntry),
		ttl:      60 * time.Second,
		maxSize:  1000,
		minClean: time.Minute,
	}
}

// 校验令牌时效后按用户名读取 Engine 用户
func (r *UserResolver) Resolve(username string, claims map[string]any) *dbdata.User {
	if username == "" {
		return nil
	}
	issued := jwtInt64(claims, "webvpn_issued")
	if issued <= 0 {
		issued = jwtInt64(claims, "iat")
	}
	if issued > 0 {
		if max := r.maxLifetime(); max > 0 && time.Since(time.Unix(issued, 0)) > max {
			return nil
		}
	}

	user := r.Cached(username)
	if user == nil || user.Status != 1 || user.IsExpired() {
		return nil
	}
	return user
}

// 读缓存或回查用户表
func (r *UserResolver) Cached(username string) *dbdata.User {
	if username == "" {
		return nil
	}
	r.mu.Lock()
	if entry, ok := r.cache[username]; ok && entry.expire.After(time.Now()) {
		user := entry.user
		r.mu.Unlock()
		return user
	}
	r.mu.Unlock()

	user := &dbdata.User{}
	if err := r.users.GetByUsername(username, user); err != nil || user.Status != 1 {
		r.store(username, nil)
		return nil
	}
	r.store(username, user)
	return user
}

// 仅查询用户表，不写缓存
func (r *UserResolver) LoadUser(username string) *dbdata.User {
	if username == "" {
		return nil
	}
	user := &dbdata.User{}
	if err := r.users.GetByUsername(username, user); err != nil || user.Status != 1 {
		return nil
	}
	return user
}

// 清除单个用户的缓存
func (r *UserResolver) Invalidate(username string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	delete(r.cache, username)
	r.mu.Unlock()
}

// 清空全部缓存
func (r *UserResolver) Reset() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.cache = make(map[string]*userCacheEntry)
	r.mu.Unlock()
}

func (r *UserResolver) store(username string, user *dbdata.User) {
	now := time.Now()
	r.mu.Lock()
	r.cache[username] = &userCacheEntry{user: user, expire: now.Add(r.ttl)}
	if len(r.cache) > r.maxSize && now.Sub(r.lastClean) >= r.minClean {
		r.lastClean = now
		for key, entry := range r.cache {
			if !entry.expire.After(now) {
				delete(r.cache, key)
			}
		}
	}
	r.mu.Unlock()
}

func (r *UserResolver) maxLifetime() time.Duration {
	minutes := base.GetCfg().WebVpnSessionMaxLifetime
	if minutes <= 0 {
		minutes = sessionMaxLifetimeDefaultMin
	}
	return time.Duration(minutes) * time.Minute
}
