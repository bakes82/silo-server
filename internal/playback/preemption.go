package playback

import (
	"context"
	"math"
	"sort"
	"time"
)

// Eviction policy constants mirror access.GroupEviction* so playback does not
// import access (keeping the package graph acyclic).
const (
	EvictionPolicyNone              = "none"
	EvictionPolicyLongestRemaining  = "longest_remaining"
	EvictionPolicyShortestRemaining = "shortest_remaining"
	EvictionPolicyNewestStarted     = "newest_started"
	EvictionPolicyOldestStarted     = "oldest_started"
)

// EvictionReasonGroupPriority is the viewer-facing reason delivered when a
// session is preempted by a strictly higher-priority member in the same pool.
const EvictionReasonGroupPriority = "Playback was stopped because a higher-priority viewer in your access group started a stream."

// SessionEvictionHook is invoked outside SessionManager's lock after a session
// has been atomically removed from m.sessions for priority preemption.
type SessionEvictionHook func(ctx context.Context, evicted *Session, reason string)

// SetEvictionHook registers a callback invoked whenever a live session is
// preempted by a higher-priority admission.
func (m *SessionManager) SetEvictionHook(hook SessionEvictionHook) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.evictionHook = hook
}

// SetMediaDuration records the media file's total length in seconds on the
// session so priority eviction tie-breakers (longest/shortest remaining) can
// compute remaining playback time without affecting audiobook TimelineDuration.
func (m *SessionManager) SetMediaDuration(sessionID string, seconds float64) error {
	if seconds <= 0 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sessionID]
	if !ok {
		return ErrSessionNotFound
	}
	s.MediaDuration = seconds
	return nil
}

func sessionBelongsToGroup(s *Session, groupID int64) bool {
	if s == nil || groupID <= 0 {
		return false
	}
	return s.AccessGroupID == groupID || s.ParentAccessGroupID == groupID
}

func sessionCountsAsTranscode(s *Session) bool {
	return s != nil && (s.PlayMethod == PlayTranscode || s.replacementPlayMethod == PlayTranscode)
}

func evictionEnabled(policy string) bool {
	switch policy {
	case EvictionPolicyLongestRemaining,
		EvictionPolicyShortestRemaining,
		EvictionPolicyNewestStarted,
		EvictionPolicyOldestStarted:
		return true
	default:
		return false
	}
}

func isGroupPoolReasonCode(code string) bool {
	switch code {
	case AdmissionReasonGroupMaxStreamsExceeded,
		AdmissionReasonGroupMaxTranscodesExceeded,
		AdmissionReasonParentGroupMaxStreamsExceeded,
		AdmissionReasonParentGroupMaxTranscodesExceeded:
		return true
	default:
		return false
	}
}

type poolConstraint struct {
	groupID           int64
	requiresTranscode bool
	policy            string
	pausedFirst       bool
	denyErr           error
}

// saturatedPoolConstraintsLocked returns every shared group / parent-group
// stream or transcode cap that is currently at or above limit.
func (m *SessionManager) saturatedPoolConstraintsLocked(
	limits SessionLimits,
	method PlayMethod,
	excludeSessionID string,
	checkStreamPools bool,
) []poolConstraint {
	var out []poolConstraint
	if checkStreamPools && limits.AccessGroupID > 0 && limits.GroupMaxStreams > 0 &&
		m.groupActiveCountExcludingLocked(limits.AccessGroupID, excludeSessionID) >= limits.GroupMaxStreams {
		out = append(out, poolConstraint{
			groupID:     limits.AccessGroupID,
			policy:      limits.GroupEvictionPolicy,
			pausedFirst: limits.GroupEvictPausedFirst,
			denyErr:     ErrGroupTooManyStreams,
		})
	}
	if method == PlayTranscode && limits.AccessGroupID > 0 && limits.GroupMaxTranscodes > 0 &&
		m.groupTranscodeCountExcludingLocked(limits.AccessGroupID, excludeSessionID) >= limits.GroupMaxTranscodes {
		out = append(out, poolConstraint{
			groupID:           limits.AccessGroupID,
			requiresTranscode: true,
			policy:            limits.GroupEvictionPolicy,
			pausedFirst:       limits.GroupEvictPausedFirst,
			denyErr:           ErrGroupTooManyTranscodes,
		})
	}
	if checkStreamPools && limits.ParentAccessGroupID > 0 && limits.ParentGroupMaxStreams > 0 &&
		m.groupActiveCountExcludingLocked(limits.ParentAccessGroupID, excludeSessionID) >= limits.ParentGroupMaxStreams {
		out = append(out, poolConstraint{
			groupID:     limits.ParentAccessGroupID,
			policy:      limits.ParentGroupEvictionPolicy,
			pausedFirst: limits.ParentGroupEvictPausedFirst,
			denyErr:     ErrGroupTooManyStreams,
		})
	}
	if method == PlayTranscode && limits.ParentAccessGroupID > 0 && limits.ParentGroupMaxTranscodes > 0 &&
		m.groupTranscodeCountExcludingLocked(limits.ParentAccessGroupID, excludeSessionID) >= limits.ParentGroupMaxTranscodes {
		out = append(out, poolConstraint{
			groupID:           limits.ParentAccessGroupID,
			requiresTranscode: true,
			policy:            limits.ParentGroupEvictionPolicy,
			pausedFirst:       limits.ParentGroupEvictPausedFirst,
			denyErr:           ErrGroupTooManyTranscodes,
		})
	}
	return out
}

func (m *SessionManager) sessionSatisfiesConstraintLocked(s *Session, c poolConstraint, incomingPriority int, excludeSessionID string, now time.Time) bool {
	if s == nil || (excludeSessionID != "" && s.ID == excludeSessionID) {
		return false
	}
	// Strictly higher priority is required to preempt; equal priority never kicks.
	if s.StreamPriority >= incomingPriority {
		return false
	}
	if !sessionBelongsToGroup(s, c.groupID) {
		return false
	}
	if c.requiresTranscode {
		return sessionCountsAsTranscode(s) && m.countsTowardLimitsLocked(s, now, noPausedSlotCap)
	}
	return m.countsTowardLimitsLocked(s, now, PausedStreamSlotGrace)
}

// planPreemptionLocked computes the minimal set of lower-priority live sessions
// to evict so every saturated shared pool has room for the incoming stream.
// Returns (nil, true, nil) when no pool is saturated, or (nil, false, err) when
// preemption is disabled or no eligible victims exist (evicting nobody).
func (m *SessionManager) planPreemptionLocked(
	limits SessionLimits,
	method PlayMethod,
	excludeSessionID string,
	checkStreamPools bool,
	now time.Time,
) ([]*Session, bool, error) {
	constraints := m.saturatedPoolConstraintsLocked(limits, method, excludeSessionID, checkStreamPools)
	if len(constraints) == 0 {
		return nil, true, nil
	}
	for _, c := range constraints {
		if !evictionEnabled(c.policy) {
			return nil, false, c.denyErr
		}
	}

	// Fast path: prefer a single session that satisfies ALL saturated pools at
	// once (so one user with 3 streams loses at most 1 stream, and a transcode
	// frees both a stream slot and a transcode slot simultaneously).
	var joint []*Session
	for _, s := range m.sessions {
		allMatch := true
		for _, c := range constraints {
			if !m.sessionSatisfiesConstraintLocked(s, c, limits.StreamPriority, excludeSessionID, now) {
				allMatch = false
				break
			}
		}
		if allMatch {
			joint = append(joint, s)
		}
	}
	if len(joint) > 0 {
		primary := constraints[0]
		sortEvictionCandidates(joint, primary.policy, primary.pausedFirst, now)
		return []*Session{joint[0]}, true, nil
	}

	// Rare nested fallback: e.g., child stream pool is full of direct plays while
	// parent transcode pool is full of transcodes in a sibling sub-group. Pick
	// one best victim per distinct groupID (requiring transcode if any saturated
	// constraint on that groupID requires a transcode).
	type groupNeed struct {
		groupID           int64
		requiresTranscode bool
		policy            string
		pausedFirst       bool
		denyErr           error
	}
	byGroup := map[int64]*groupNeed{}
	var order []int64
	for _, c := range constraints {
		need, ok := byGroup[c.groupID]
		if !ok {
			byGroup[c.groupID] = &groupNeed{
				groupID:           c.groupID,
				requiresTranscode: c.requiresTranscode,
				policy:            c.policy,
				pausedFirst:       c.pausedFirst,
				denyErr:           c.denyErr,
			}
			order = append(order, c.groupID)
			continue
		}
		if c.requiresTranscode {
			need.requiresTranscode = true
		}
	}

	chosen := make([]*Session, 0, len(order))
	chosenIDs := make(map[string]struct{}, len(order))
	for _, gid := range order {
		need := byGroup[gid]
		c := poolConstraint{
			groupID:           need.groupID,
			requiresTranscode: need.requiresTranscode,
			policy:            need.policy,
			pausedFirst:       need.pausedFirst,
			denyErr:           need.denyErr,
		}
		// Check if an already-chosen victim (e.g., from child group) already satisfies parent.
		alreadyCovered := false
		for _, v := range chosen {
			if m.sessionSatisfiesConstraintLocked(v, c, limits.StreamPriority, excludeSessionID, now) {
				alreadyCovered = true
				break
			}
		}
		if alreadyCovered {
			continue
		}
		var candidates []*Session
		for _, s := range m.sessions {
			if _, used := chosenIDs[s.ID]; used {
				continue
			}
			if m.sessionSatisfiesConstraintLocked(s, c, limits.StreamPriority, excludeSessionID, now) {
				candidates = append(candidates, s)
			}
		}
		if len(candidates) == 0 {
			return nil, false, need.denyErr
		}
		sortEvictionCandidates(candidates, need.policy, need.pausedFirst, now)
		chosen = append(chosen, candidates[0])
		chosenIDs[candidates[0].ID] = struct{}{}
	}
	return chosen, true, nil
}

func sessionDurationSeconds(s *Session) float64 {
	if s == nil {
		return 0
	}
	if s.MediaDuration > 0 {
		return s.MediaDuration
	}
	if s.TimelineDuration > 0 {
		return s.TimelineDuration
	}
	return 0
}

func remainingPlaybackSeconds(s *Session, now time.Time) (float64, bool) {
	dur := sessionDurationSeconds(s)
	if dur <= 0 {
		return 0, false
	}
	pos := s.Position
	if !s.IsPaused && !s.PositionAt.IsZero() && now.After(s.PositionAt) {
		pos += now.Sub(s.PositionAt).Seconds()
	}
	if pos < 0 {
		pos = 0
	}
	rem := dur - pos
	if rem < 0 {
		rem = 0
	}
	return rem, true
}

func sortEvictionCandidates(candidates []*Session, policy string, pausedFirst bool, now time.Time) {
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		// 1. Lowest priority always loses first.
		if a.StreamPriority != b.StreamPriority {
			return a.StreamPriority < b.StreamPriority
		}
		// 2. Optional paused-first tie-breaker.
		if pausedFirst && a.IsPaused != b.IsPaused {
			return a.IsPaused
		}
		// 3. Configured duration/recency tie-breaker.
		switch policy {
		case EvictionPolicyLongestRemaining:
			remA, okA := remainingPlaybackSeconds(a, now)
			remB, okB := remainingPlaybackSeconds(b, now)
			if okA != okB {
				return okA
			}
			if okA && math.Abs(remA-remB) > 1e-6 {
				return remA > remB
			}
			if !a.StartedAt.Equal(b.StartedAt) {
				return a.StartedAt.After(b.StartedAt)
			}
		case EvictionPolicyShortestRemaining:
			remA, okA := remainingPlaybackSeconds(a, now)
			remB, okB := remainingPlaybackSeconds(b, now)
			if okA != okB {
				return okA
			}
			if okA && math.Abs(remA-remB) > 1e-6 {
				return remA < remB
			}
			if !a.StartedAt.Equal(b.StartedAt) {
				return a.StartedAt.Before(b.StartedAt)
			}
		case EvictionPolicyNewestStarted:
			if !a.StartedAt.Equal(b.StartedAt) {
				return a.StartedAt.After(b.StartedAt)
			}
		case EvictionPolicyOldestStarted:
			if !a.StartedAt.Equal(b.StartedAt) {
				return a.StartedAt.Before(b.StartedAt)
			}
		}
		return a.ID < b.ID
	})
}

func (m *SessionManager) evictSessionsLocked(victims []*Session) []*Session {
	if len(victims) == 0 {
		return nil
	}
	snaps := make([]*Session, 0, len(victims))
	for _, v := range victims {
		if v == nil {
			continue
		}
		if live, ok := m.sessions[v.ID]; ok && live == v {
			cp := *live
			delete(m.sessions, v.ID)
			m.stopTransportsLocked(v.ID)
			snaps = append(snaps, &cp)
		}
	}
	return snaps
}

func (m *SessionManager) fireEvictionHook(ctx context.Context, evicted []*Session) {
	if len(evicted) == 0 {
		return
	}
	m.mu.RLock()
	hook := m.evictionHook
	m.mu.RUnlock()
	if hook == nil {
		return
	}
	for _, s := range evicted {
		hook(ctx, s, EvictionReasonGroupPriority)
	}
}

func adjustedCountsAfterVictims(
	userID int,
	limits SessionLimits,
	victims []*Session,
	activeStreams, activeTranscodes, groupStreams, groupTranscodes, parentStreams, parentTranscodes int,
) (int, int, int, int, int, int) {
	for _, v := range victims {
		if v == nil {
			continue
		}
		isTC := sessionCountsAsTranscode(v)
		if v.UserID == userID {
			if activeStreams > 0 {
				activeStreams--
			}
			if isTC && activeTranscodes > 0 {
				activeTranscodes--
			}
		}
		if limits.AccessGroupID > 0 && sessionBelongsToGroup(v, limits.AccessGroupID) {
			if groupStreams > 0 {
				groupStreams--
			}
			if isTC && groupTranscodes > 0 {
				groupTranscodes--
			}
		}
		if limits.ParentAccessGroupID > 0 && sessionBelongsToGroup(v, limits.ParentAccessGroupID) {
			if parentStreams > 0 {
				parentStreams--
			}
			if isTC && parentTranscodes > 0 {
				parentTranscodes--
			}
		}
	}
	return activeStreams, activeTranscodes, groupStreams, groupTranscodes, parentStreams, parentTranscodes
}
