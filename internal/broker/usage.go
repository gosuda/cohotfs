package broker

import (
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/proxy"
	"github.com/gosuda/cohotfs/internal/store"
)

const usageDateFormatUTC = "2006-01-02"

// UsageTracker enforces per-(profile, host) sliding-window RPM limits and UTC
// daily request caps persisted atomically to usage.json.
type UsageTracker struct {
	usagePath string
	nowFunc   func() time.Time

	mu         sync.Mutex
	rpmWindows map[string][]time.Time
	counters   map[string]store.UsageCounter
	onSaveErr  func(error)

	saveMu sync.Mutex
}

var _ proxy.UsageLimiter = (*UsageTracker)(nil)

// NewUsageTracker creates a UsageTracker and loads persisted daily counters
// from usagePath if non-empty.
func NewUsageTracker(usagePath string, nowFunc func() time.Time) (*UsageTracker, error) {
	if nowFunc == nil {
		nowFunc = time.Now
	}

	counters := make(map[string]store.UsageCounter)
	if usagePath != "" {
		loaded, err := store.LoadUsage(usagePath)
		if err != nil {
			return nil, fmt.Errorf("broker: load usage %q: %w", usagePath, err)
		}
		if loaded != nil && loaded.Counters != nil {
			maps.Copy(counters, loaded.Counters)
		}
	}

	return &UsageTracker{
		usagePath:  usagePath,
		nowFunc:    nowFunc,
		rpmWindows: make(map[string][]time.Time),
		counters:   counters,
	}, nil
}

// SetSaveErrorHandler installs an optional callback invoked if atomic
// persistence to usage.json fails.
func (t *UsageTracker) SetSaveErrorHandler(fn func(error)) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.onSaveErr = fn
	t.mu.Unlock()
}

// Allow checks whether a request for (profile, host) is within limits.RPM and
// limits.DailyRequests. Rejected requests never consume quota. When a daily
// limit is active and usagePath is configured, the incremented counter is
// persisted atomically under a separate save lock without holding t.mu across fsync.
func (t *UsageTracker) Allow(profile, host string, limits policy.LimitsConfig) (bool, string) {
	if t == nil {
		return true, ""
	}
	if limits.RPM <= 0 && limits.DailyRequests <= 0 {
		return true, ""
	}

	key := usageCounterKey(profile, host)
	now := t.nowFunc().UTC()
	today := now.Format(usageDateFormatUTC)
	cutoff := now.Add(-time.Minute)

	t.mu.Lock()
	var pruned []time.Time
	if limits.RPM > 0 {
		win := t.rpmWindows[key]
		idx := 0
		for idx < len(win) && !win[idx].After(cutoff) {
			idx++
		}
		if idx > 0 {
			pruned = append(win[:0], win[idx:]...)
		} else {
			pruned = win
		}
		t.rpmWindows[key] = pruned
		if len(pruned) >= limits.RPM {
			t.mu.Unlock()
			return false, "rpm_limit_exceeded"
		}
	}

	var daily store.UsageCounter
	if limits.DailyRequests > 0 {
		daily = t.counters[key]
		if daily.DateUTC != today {
			daily = store.UsageCounter{
				DateUTC:  today,
				Requests: 0,
			}
		}
		if daily.Requests >= int64(limits.DailyRequests) {
			t.mu.Unlock()
			return false, "daily_limit_exceeded"
		}
	}

	if limits.RPM > 0 {
		t.rpmWindows[key] = append(pruned, now)
	}

	shouldSave := false
	var errHandler func(error)
	if limits.DailyRequests > 0 {
		daily.DateUTC = today
		daily.Requests++
		t.counters[key] = daily
		shouldSave = t.usagePath != ""
		errHandler = t.onSaveErr
	}
	t.mu.Unlock()

	if shouldSave {
		if err := t.Flush(); err != nil && errHandler != nil {
			errHandler(err)
		}
	}

	return true, ""
}

// Flush atomically persists all tracked daily counters to usagePath under
// saveMu so disk writes are strictly serialized without holding t.mu across fsync.
func (t *UsageTracker) Flush() error {
	if t == nil || t.usagePath == "" {
		return nil
	}
	t.saveMu.Lock()
	defer t.saveMu.Unlock()

	t.mu.Lock()
	snap := &store.UsageFile{
		Counters: maps.Clone(t.counters),
	}
	t.mu.Unlock()

	return store.SaveUsage(t.usagePath, snap)
}

// Snapshot returns a defensive copy of the current daily usage counters.
func (t *UsageTracker) Snapshot() store.UsageFile {
	if t == nil {
		return store.UsageFile{Counters: make(map[string]store.UsageCounter)}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return store.UsageFile{
		Counters: maps.Clone(t.counters),
	}
}

func usageCounterKey(profile, host string) string {
	normHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return profile + ":" + normHost
}
