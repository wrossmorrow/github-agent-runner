package sessionhub

import (
	"sync"
	"time"
)

// DefaultClosedRetention is how long a closed session record (and its stored
// transcript) is kept before eviction: closed archives are immutable and
// already persisted by the sink's durable store, so in-memory records are
// only retained briefly to serve late delta no-op responses.
const DefaultClosedRetention = 1 * time.Hour

// Event kinds delivered to live watchers.
const (
	// EventTranscript carries newly appended transcript lines.
	EventTranscript = "transcript"
	// EventMetadata carries a turns/resource_summary metadata update
	// (e.g. from a quiet delta tick with an empty chunk).
	EventMetadata = "metadata"
)

// Event is one live-watcher notification for a session. For
// EventTranscript, Lines holds the newly appended transcript lines (only
// lines produced by the accepted delta — never previously seen content). For
// EventMetadata, Metadata holds the updated snapshot.
type Event struct {
	Kind     string
	Lines    []string
	Metadata ArchiveMetadata
}

// SessionState is an immutable snapshot of a session's stored state.
type SessionState struct {
	Initialized bool
	Closed      bool
	Transcript  []byte
	Metadata    ArchiveMetadata
}

// session holds the mutable state for one session. mu serializes all state
// mutations (archive replaces and delta appends) so overlapping delta ticks
// never interleave bytes.
type session struct {
	mu          sync.Mutex
	initialized bool
	closed      bool
	closedAt    time.Time
	transcript  []byte
	meta        ArchiveMetadata
	watchers    map[chan Event]struct{}
}

// Store keeps per-session transcript state for the internal API. It is safe
// for concurrent use.
//
// Retention: records are evicted lazily once a session has been closed for
// longer than Store.ClosedRetention (DefaultClosedRetention when unset), so
// a long-running hub does not grow without bound. Active sessions are kept
// indefinitely (they hold their live transcript bytes), and unknown session
// IDs are never recorded (see lookup).
type Store struct {
	mu       sync.RWMutex
	sessions map[string]*session
	// ClosedRetention is how long closed session records are retained before
	// eviction. Zero or negative means DefaultClosedRetention.
	ClosedRetention time.Duration
}

// NewStore builds an empty session store.
func NewStore() *Store {
	return &Store{sessions: map[string]*session{}}
}

// closedRetention returns the effective closed-session retention period.
func (s *Store) closedRetention() time.Duration {
	if s.ClosedRetention > 0 {
		return s.ClosedRetention
	}
	return DefaultClosedRetention
}

// get returns the session record for id, creating it on first use. Closed
// records older than the retention period are evicted first.
func (s *Store) get(id string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if ok && sess.expired(s.closedRetention()) {
		delete(s.sessions, id)
		ok = false
	}
	if !ok {
		sess = &session{watchers: map[chan Event]struct{}{}}
		s.sessions[id] = sess
	}
	return sess
}

// expired reports whether the session is closed and its closed record has
// aged out of the retention window.
func (sess *session) expired(retention time.Duration) bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.closed && !sess.closedAt.IsZero() && time.Since(sess.closedAt) > retention
}

// lookup returns the session record for id without creating it. Expired
// closed records are evicted (lazily, on read) rather than returned.
func (s *Store) lookup(id string) (*session, bool) {
	retention := s.closedRetention()
	s.mu.RLock()
	sess, ok := s.sessions[id]
	s.mu.RUnlock()
	if ok && sess.expired(retention) {
		// Slow path: upgrade to the write lock and evict if it is still the
		// same expired record.
		s.mu.Lock()
		if cur, still := s.sessions[id]; still && cur == sess && sess.expired(retention) {
			delete(s.sessions, id)
			s.mu.Unlock()
			return nil, false
		}
		s.mu.Unlock()
	}
	return sess, ok
}

// State snapshots the session state.
func (s *Store) State(id string) SessionState {
	sess, ok := s.lookup(id)
	if !ok {
		return SessionState{}
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return SessionState{
		Initialized: sess.initialized,
		Closed:      sess.closed,
		Transcript:  append([]byte(nil), sess.transcript...),
		Metadata:    sess.meta,
	}
}

// Subscribe registers a live watcher for session id. Events are delivered on
// the returned channel; when the channel is full (slow consumer) events are
// dropped rather than blocking producers. Cancel deregisters the watcher.
func (s *Store) Subscribe(id string) (<-chan Event, func()) {
	sess := s.get(id)
	ch := make(chan Event, 256)
	sess.mu.Lock()
	sess.watchers[ch] = struct{}{}
	sess.mu.Unlock()
	var once sync.Once
	cancel := func() {
		once.Do(func() {
			sess.mu.Lock()
			delete(sess.watchers, ch)
			sess.mu.Unlock()
			close(ch)
		})
	}
	return ch, cancel
}

// broadcast delivers ev to all watchers of the session. The caller must hold
// sess.mu.
func (sess *session) broadcast(ev Event) {
	for ch := range sess.watchers {
		select {
		case ch <- ev:
		default: // slow consumer: drop rather than block the delta path
		}
	}
}

// applyArchive implements POST /internal/archive replace semantics for one
// session: an active upload stores (or replaces) the full transcript and
// metadata; the final closed upload is authoritative and supplants any
// delta-appended content, after which the session never reopens.
func (s *Store) applyArchive(id string, meta ArchiveMetadata, transcript []byte) {
	sess := s.get(id)
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.closed {
		// Final closed archive is authoritative: later uploads (e.g. a late
		// active snapshot from an older client) never reopen or mutate it.
		return
	}
	if meta.SessionID == "" {
		meta.SessionID = id
	}
	sess.initialized = true
	sess.transcript = append([]byte(nil), transcript...)
	sess.meta = meta
	if meta.Status == "closed" {
		sess.closed = true
		sess.closedAt = time.Now()
	}
}
