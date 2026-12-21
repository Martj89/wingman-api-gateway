package gateway

import (
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Limits protect the models behind the gateway from runaway clients. They apply
// per user, so additional keys do not raise them. Zero disables a limit.
type Limits struct {
	PerMinute    int   // requests per minute; the same number may arrive as one burst
	Concurrent   int   // requests in flight at the same time, streams included
	MaxBodyBytes int64 // size of a request body
}

// limiterPrune: above this many users, idle entries are dropped.
const limiterPrune = 256

type userState struct {
	bucket   *rate.Limiter
	inflight int
}

type limiter struct {
	limits Limits
	mu     sync.Mutex
	users  map[string]*userState
}

func newLimiter(l Limits) *limiter { return &limiter{limits: l, users: map[string]*userState{}} }

// acquire admits one request of a user. release must be called when it is done.
// If it is refused, retry says how long the client should wait.
func (l *limiter) acquire(user string, now time.Time) (release func(), retry time.Duration, reason string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.users[user]
	if s == nil {
		if len(l.users) >= limiterPrune {
			l.prune(now)
		}
		s = &userState{}
		if l.limits.PerMinute > 0 {
			s.bucket = rate.NewLimiter(rate.Limit(float64(l.limits.PerMinute)/60), l.limits.PerMinute)
		}
		l.users[user] = s
	}
	if l.limits.Concurrent > 0 && s.inflight >= l.limits.Concurrent {
		return nil, time.Second, "concurrency_limit_exceeded"
	}
	if s.bucket != nil {
		r := s.bucket.ReserveN(now, 1)
		if d := r.DelayFrom(now); d > 0 {
			r.CancelAt(now) // refused requests do not use up the budget
			return nil, d, "rate_limit_exceeded"
		}
	}
	s.inflight++
	return func() {
		l.mu.Lock()
		s.inflight--
		l.mu.Unlock()
	}, 0, ""
}

// prune drops users without running requests whose bucket has refilled: a new
// entry would behave exactly the same. The caller holds the lock.
func (l *limiter) prune(now time.Time) {
	for u, s := range l.users {
		if s.inflight == 0 && (s.bucket == nil || s.bucket.TokensAt(now) >= float64(s.bucket.Burst())) {
			delete(l.users, u)
		}
	}
}
