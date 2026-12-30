package proxy

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"sync"
	"time"
)

// ---- Split-Pool Bounded SessionCookieManager (Owner 256 / Guest 768) ----

type cookieSessionEntry struct {
	key        string
	jar        *ProxyCookieJar
	refCount   int
	lastActive time.Time
	seq        uint64
}

type sessionPool struct {
	entries map[string]*cookieSessionEntry
	maxSize int
	seq     uint64
}

func newSessionPool(maxSize int) *sessionPool {
	return &sessionPool{
		entries: make(map[string]*cookieSessionEntry),
		maxSize: maxSize,
	}
}

func (sp *sessionPool) touch(e *cookieSessionEntry, now time.Time) {
	sp.seq++
	e.lastActive = now
	e.seq = sp.seq
}

func (sp *sessionPool) evictIdle(now time.Time) {
	for k, e := range sp.entries {
		if e.refCount == 0 && now.Sub(e.lastActive) > CookieSessionIdleExpiry {
			delete(sp.entries, k)
		}
	}
	for len(sp.entries) >= sp.maxSize {
		var oldestKey string
		var oldestSeq uint64
		found := false
		for k, e := range sp.entries {
			if e.refCount != 0 {
				continue
			}
			if !found || e.seq < oldestSeq {
				found = true
				oldestKey = k
				oldestSeq = e.seq
			}
		}
		if !found {
			return
		}
		delete(sp.entries, oldestKey)
	}
}

// SessionCookieManager manages per-principal cookie jars across two isolated pools:
//   - ownerPool (256 reserved slots): public/capability floods can NEVER evict owner sessions.
//   - guestPool (768 slots): capability and public visitor sessions.
//
// Enforces CookieSessionIdleExpiry (2h) and strict maxSize hard cap (if all slots are actively
// pinned with refCount > 0, returns an untracked ephemeral jar rather than breaching maxSize).
type SessionCookieManager struct {
	mu        sync.Mutex
	ownerPool *sessionPool
	guestPool *sessionPool
}

func NewSessionCookieManager(maxSessions int) *SessionCookieManager {
	ownerCap := OwnerCookieSessionCap
	guestCap := GuestCookieSessionCap
	if maxSessions > 0 && maxSessions < MaxCookieSessions {
		ownerCap = maxSessions / 4
		if ownerCap < 1 {
			ownerCap = 1
		}
		guestCap = maxSessions - ownerCap
		if guestCap < 1 {
			guestCap = 1
		}
	}
	return &SessionCookieManager{
		ownerPool: newSessionPool(ownerCap),
		guestPool: newSessionPool(guestCap),
	}
}

func (m *SessionCookieManager) poolForPrefix(prefix string) *sessionPool {
	if prefix == "owner" || strings.HasPrefix(prefix, "owner:") {
		return m.ownerPool
	}
	return m.guestPool
}

func newServerCookieToken() string {
	var b [24]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func (m *SessionCookieManager) AcquireOrMint(prefix, requestedToken string) (key string, token string, jar *ProxyCookieJar) {
	return m.acquireOrMintAt(prefix, requestedToken, time.Now())
}

func (m *SessionCookieManager) acquireOrMintAt(prefix, requestedToken string, now time.Time) (key string, token string, jar *ProxyCookieJar) {
	m.mu.Lock()
	defer m.mu.Unlock()

	sp := m.poolForPrefix(prefix)
	if requestedToken != "" {
		candKey := prefix + ":" + requestedToken
		if e, ok := sp.entries[candKey]; ok {
			if e.refCount == 0 && now.Sub(e.lastActive) > CookieSessionIdleExpiry {
				delete(sp.entries, candKey)
			} else {
				e.refCount++
				sp.touch(e, now)
				return candKey, requestedToken, e.jar
			}
		}
	}

	sp.evictIdle(now)
	token = newServerCookieToken()
	key = prefix + ":" + token
	jar = NewProxyCookieJar()
	if len(sp.entries) >= sp.maxSize {
		// Hard cap enforced: all slots are actively held; return an ephemeral untracked jar.
		return "", "", jar
	}
	e := &cookieSessionEntry{
		key:      key,
		jar:      jar,
		refCount: 1,
	}
	sp.touch(e, now)
	sp.entries[key] = e
	return key, token, jar
}

func (m *SessionCookieManager) Release(key string) {
	if key == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	sp := m.poolForPrefix(key)
	if e, ok := sp.entries[key]; ok {
		if e.refCount > 0 {
			e.refCount--
		}
		sp.touch(e, time.Now())
	}
}

// DeleteByPrefix deletes all jars matching prefix (e.g. "cap:<jti>:" on capability revocation).
func (m *SessionCookieManager) DeleteByPrefix(prefix string) {
	if prefix == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, sp := range []*sessionPool{m.ownerPool, m.guestPool} {
		for k := range sp.entries {
			if strings.HasPrefix(k, prefix) {
				delete(sp.entries, k)
			}
		}
	}
}
