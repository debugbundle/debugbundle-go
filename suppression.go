package debugbundle

import (
	"container/list"
	"sync"
	"time"
)

const (
	suppressionWindow    = 30 * time.Second
	loopWindow           = 2 * time.Second
	loopThreshold        = 10
	resetAfterSilence    = 60 * time.Second
	maxSuppressionStates = 2_048
)

type suppressionAggregate struct {
	Fingerprint  string
	Suppressed   int
	FirstSeenAt  time.Time
	LastSeenAt   time.Time
	WindowMillis int64
	LoopMode     bool
}

type suppressionState struct {
	fingerprint     string
	windowStarted   time.Time
	firstSeen       time.Time
	lastSeen        time.Time
	delivered       int
	suppressed      int
	loopMode        bool
	recentSeen      []time.Time
	lastAggregateAt time.Time
	lruElem         *list.Element
}

type suppressionTracker struct {
	mu                sync.Mutex
	states            map[string]*suppressionState
	order             *list.List
	maxStates         int
	overflowCount     int
	overflowFirstSeen time.Time
	overflowLastSeen  time.Time
}

func newSuppressionTracker() *suppressionTracker {
	return newSuppressionTrackerWithLimit(maxSuppressionStates)
}

func newSuppressionTrackerWithLimit(limit int) *suppressionTracker {
	if limit <= 0 {
		limit = maxSuppressionStates
	}
	return &suppressionTracker{
		states:    map[string]*suppressionState{},
		order:     list.New(),
		maxStates: limit,
	}
}

func (tracker *suppressionTracker) ShouldCapture(fingerprint string, now time.Time) bool {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()

	if tracker.order == nil {
		tracker.order = list.New()
	}
	limit := tracker.maxStates
	if limit <= 0 {
		limit = maxSuppressionStates
	}

	state := tracker.states[fingerprint]
	if state == nil {
		for len(tracker.states) >= limit {
			oldest := tracker.order.Front()
			if oldest == nil {
				break
			}
			evicted := tracker.order.Remove(oldest).(*suppressionState)
			delete(tracker.states, evicted.fingerprint)
			if evicted.suppressed > 0 {
				tracker.recordEvictedOverflowLocked(evicted)
			}
		}
		state = &suppressionState{
			fingerprint:   fingerprint,
			windowStarted: now,
			firstSeen:     now,
			recentSeen:    make([]time.Time, 0, loopThreshold+1),
		}
		state.lruElem = tracker.order.PushBack(state)
		tracker.states[fingerprint] = state
	} else {
		tracker.order.MoveToBack(state.lruElem)
		if now.Sub(state.lastSeen) > resetAfterSilence {
			state.windowStarted = now
			state.firstSeen = now
			state.delivered = 0
			state.suppressed = 0
			state.loopMode = false
			state.recentSeen = make([]time.Time, 0, loopThreshold+1)
			state.lastAggregateAt = time.Time{}
		}
	}

	if now.Sub(state.windowStarted) > suppressionWindow {
		state.windowStarted = now
		state.delivered = 0
		if !state.loopMode {
			state.recentSeen = state.recentSeen[:0]
		}
	}

	state.lastSeen = now
	if !state.loopMode {
		state.recentSeen = append(state.recentSeen, now)
		state.recentSeen = pruneRecent(state.recentSeen, now.Add(-loopWindow))
		if len(state.recentSeen) > loopThreshold {
			state.loopMode = true
			// Release timestamp slice once loop suppression activates so storms stay O(1) memory.
			state.recentSeen = nil
		}
	}

	if !state.loopMode && state.delivered < 3 {
		state.delivered++
		return true
	}

	state.suppressed++
	return false
}

func (tracker *suppressionTracker) recordEvictedOverflowLocked(evicted *suppressionState) {
	if tracker.overflowCount == 0 || evicted.firstSeen.Before(tracker.overflowFirstSeen) {
		tracker.overflowFirstSeen = evicted.firstSeen
	}
	if tracker.overflowCount == 0 || evicted.lastSeen.After(tracker.overflowLastSeen) {
		tracker.overflowLastSeen = evicted.lastSeen
	}
	tracker.overflowCount += evicted.suppressed
}

func (tracker *suppressionTracker) PendingAggregates(now time.Time) []suppressionAggregate {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()

	aggregates := make([]suppressionAggregate, 0)
	for fingerprint, state := range tracker.states {
		if now.Sub(state.lastSeen) > resetAfterSilence {
			if state.lruElem != nil && tracker.order != nil {
				tracker.order.Remove(state.lruElem)
			}
			delete(tracker.states, fingerprint)
			continue
		}
		if state.suppressed == 0 {
			continue
		}
		aggregates = append(aggregates, suppressionAggregate{
			Fingerprint:  fingerprint,
			Suppressed:   state.suppressed,
			FirstSeenAt:  state.firstSeen,
			LastSeenAt:   state.lastSeen,
			WindowMillis: suppressionWindow.Milliseconds(),
			LoopMode:     state.loopMode,
		})
		state.suppressed = 0
		state.lastAggregateAt = now
	}
	if tracker.overflowCount > 0 {
		aggregates = append(aggregates, suppressionAggregate{
			Fingerprint:  "sdk:suppression-state-pressure",
			Suppressed:   tracker.overflowCount,
			FirstSeenAt:  tracker.overflowFirstSeen,
			LastSeenAt:   tracker.overflowLastSeen,
			WindowMillis: suppressionWindow.Milliseconds(),
		})
		tracker.overflowCount = 0
		tracker.overflowFirstSeen = time.Time{}
		tracker.overflowLastSeen = time.Time{}
	}
	return aggregates
}

func pruneRecent(values []time.Time, cutoff time.Time) []time.Time {
	index := 0
	for index < len(values) && values[index].Before(cutoff) {
		index++
	}
	if index == 0 {
		return values
	}
	trimmed := make([]time.Time, len(values)-index)
	copy(trimmed, values[index:])
	return trimmed
}
