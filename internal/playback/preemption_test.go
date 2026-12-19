package playback

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestDualChildAndParentGroupPoolEnforcement(t *testing.T) {
	mgr := NewSessionManager(0, 0)
	// Sub-group A (id 20) has cap 2; Sub-group B (id 21) has cap 2;
	// shared Parent group (id 10) has cap 3.
	limitsByUser := map[int]SessionLimits{
		1: {AccessGroupID: 20, GroupMaxStreams: 2, ParentAccessGroupID: 10, ParentGroupMaxStreams: 3},
		2: {AccessGroupID: 20, GroupMaxStreams: 2, ParentAccessGroupID: 10, ParentGroupMaxStreams: 3},
		3: {AccessGroupID: 21, GroupMaxStreams: 2, ParentAccessGroupID: 10, ParentGroupMaxStreams: 3},
		4: {AccessGroupID: 21, GroupMaxStreams: 2, ParentAccessGroupID: 10, ParentGroupMaxStreams: 3},
	}
	mgr.SetLimitProvider(func(_ context.Context, userID int) (SessionLimits, error) {
		return limitsByUser[userID], nil
	})

	if _, err := mgr.StartSessionWithFilesContext(context.Background(), 1, "p1", 1, 1, PlayDirect, false); err != nil {
		t.Fatalf("user 1 start: %v", err)
	}
	if _, err := mgr.StartSessionWithFilesContext(context.Background(), 2, "p2", 1, 1, PlayDirect, false); err != nil {
		t.Fatalf("user 2 start: %v", err)
	}
	if _, err := mgr.StartSessionWithFilesContext(context.Background(), 3, "p3", 1, 1, PlayDirect, false); err != nil {
		t.Fatalf("user 3 start: %v", err)
	}
	// Sub-group B only has 1/2 streams, but Parent group (10) now has 3/3!
	_, err := mgr.StartSessionWithFilesContext(context.Background(), 4, "p4", 1, 1, PlayDirect, false)
	if !errors.Is(err, ErrGroupTooManyStreams) || !errors.Is(err, ErrTooManyStreams) {
		t.Fatalf("user 4 over parent pool = %v, want ErrGroupTooManyStreams", err)
	}
}

func TestPriorityPreemptionSingleVictimAndTieBreakers(t *testing.T) {
	cases := []struct {
		name           string
		policy         string
		pausedFirst    bool
		pauseIdx       int // -1 for none
		wantEvictedIdx int // index in User A's 3 streams: 0 (20m left, oldest), 1 (95m left, middle), 2 (45m left, newest)
	}{
		{"longest_remaining kicks 95m stream only", EvictionPolicyLongestRemaining, false, -1, 1},
		{"shortest_remaining kicks 20m stream only", EvictionPolicyShortestRemaining, false, -1, 0},
		{"newest_started kicks 3rd stream only", EvictionPolicyNewestStarted, false, -1, 2},
		{"oldest_started kicks 1st stream only", EvictionPolicyOldestStarted, false, -1, 0},
		{"paused_first overrides longest_remaining", EvictionPolicyLongestRemaining, true, 0, 0},
		{"paused_first disabled ignores pause", EvictionPolicyLongestRemaining, false, 0, 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr := NewSessionManager(0, 0)
			mgr.SetLimitProvider(func(_ context.Context, userID int) (SessionLimits, error) {
				prio := 100
				if userID == 2 {
					prio = 110
				}
				return SessionLimits{
					AccessGroupID:         10,
					GroupMaxStreams:       3,
					StreamPriority:        prio,
					GroupEvictionPolicy:   tc.policy,
					GroupEvictPausedFirst: tc.pausedFirst,
				}, nil
			})

			var mu sync.Mutex
			var evictedIDs []string
			var evictedReason string
			mgr.SetEvictionHook(func(_ context.Context, evicted *Session, reason string) {
				mu.Lock()
				evictedIDs = append(evictedIDs, evicted.ID)
				evictedReason = reason
				mu.Unlock()
			})

			// User 1 (priority 100) starts 3 streams in order with distinct remaining durations.
			durations := []float64{1200, 5700, 2700} // 20m, 95m, 45m remaining (position=0)
			sessions := make([]*Session, 3)
			stopChans := make([]<-chan struct{}, 3)
			base := time.Now().Add(-3 * time.Minute)
			for i, dur := range durations {
				s, err := mgr.StartSessionWithFilesContext(context.Background(), 1, "p1", i+1, i+1, PlayDirect, false)
				if err != nil {
					t.Fatalf("start stream %d: %v", i, err)
				}
				if err := mgr.SetMediaDuration(s.ID, dur); err != nil {
					t.Fatalf("SetMediaDuration: %v", err)
				}
				if tc.pauseIdx == i {
					if err := mgr.UpdateProgress(s.ID, 0, true); err != nil {
						t.Fatalf("UpdateProgress: %v", err)
					}
				}
				// Space StartedAt monotonically so newest/oldest tie-breakers are deterministic.
				mgr.mu.Lock()
				mgr.sessions[s.ID].StartedAt = base.Add(time.Duration(i) * time.Minute)
				mgr.mu.Unlock()
				ch, cancel := mgr.WatchTransportStop(s.ID)
				defer cancel()
				stopChans[i] = ch
				sessions[i] = s
			}

			// VIP User 2 (priority 110) starts 1 stream: must evict ONLY sessions[tc.wantEvictedIdx].
			vipSession, err := mgr.StartSessionWithFilesContext(context.Background(), 2, "p2", 99, 99, PlayDirect, false)
			if err != nil {
				t.Fatalf("VIP start failed: %v", err)
			}
			if vipSession.StreamPriority != 110 {
				t.Fatalf("vipSession.StreamPriority = %d, want 110", vipSession.StreamPriority)
			}

			mu.Lock()
			gotEvicted := append([]string(nil), evictedIDs...)
			gotReason := evictedReason
			mu.Unlock()

			wantID := sessions[tc.wantEvictedIdx].ID
			if len(gotEvicted) != 1 || gotEvicted[0] != wantID {
				t.Fatalf("evicted = %v, want single victim [%s]", gotEvicted, wantID)
			}
			if gotReason != EvictionReasonGroupPriority {
				t.Fatalf("eviction reason = %q, want %q", gotReason, EvictionReasonGroupPriority)
			}

			// Evicted session's transportStop channel must be closed; User 1's other 2 streams must remain active!
			select {
			case <-stopChans[tc.wantEvictedIdx]:
			default:
				t.Fatalf("expected transportStop closed for evicted session %s", wantID)
			}
			for i, s := range sessions {
				_, err := mgr.GetSession(s.ID)
				if i == tc.wantEvictedIdx && !errors.Is(err, ErrSessionNotFound) {
					t.Fatalf("evicted stream %d still present in manager", i)
				}
				if i != tc.wantEvictedIdx && err != nil {
					t.Fatalf("non-evicted stream %d should still be active, got %v", i, err)
				}
			}
		})
	}
}

func TestPriorityPreemptionGuardsAndTranscodeTargeting(t *testing.T) {
	t.Run("equal or lower priority never evicts", func(t *testing.T) {
		mgr := NewSessionManager(0, 0)
		mgr.SetLimitProvider(func(_ context.Context, userID int) (SessionLimits, error) {
			prio := 100
			if userID == 3 {
				prio = 50
			}
			return SessionLimits{
				AccessGroupID:       10,
				GroupMaxStreams:     1,
				StreamPriority:      prio,
				GroupEvictionPolicy: EvictionPolicyLongestRemaining,
			}, nil
		})
		s1, err := mgr.StartSessionWithFilesContext(context.Background(), 1, "p1", 1, 1, PlayDirect, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.StartSessionWithFilesContext(context.Background(), 2, "p2", 1, 1, PlayDirect, false); !errors.Is(err, ErrGroupTooManyStreams) {
			t.Fatalf("equal priority = %v, want ErrGroupTooManyStreams", err)
		}
		if _, err := mgr.StartSessionWithFilesContext(context.Background(), 3, "p3", 1, 1, PlayDirect, false); !errors.Is(err, ErrGroupTooManyStreams) {
			t.Fatalf("lower priority = %v, want ErrGroupTooManyStreams", err)
		}
		if _, err := mgr.GetSession(s1.ID); err != nil {
			t.Fatalf("existing session was wrongly evicted: %v", err)
		}
	})

	t.Run("transcode pool only evicts transcode sessions", func(t *testing.T) {
		mgr := NewSessionManager(0, 0)
		priorities := map[int]int{1: 50, 2: 100, 3: 110}
		mgr.SetLimitProvider(func(_ context.Context, userID int) (SessionLimits, error) {
			return SessionLimits{
				AccessGroupID:       10,
				GroupMaxStreams:     5,
				GroupMaxTranscodes:  1,
				StreamPriority:      priorities[userID],
				GroupEvictionPolicy: EvictionPolicyOldestStarted,
			}, nil
		})
		// User 1 (prio 50) plays Direct; User 2 (prio 100) plays Transcode.
		directLow, err := mgr.StartSessionWithFilesContext(context.Background(), 1, "p1", 1, 1, PlayDirect, false)
		if err != nil {
			t.Fatal(err)
		}
		transcodeMid, err := mgr.StartSessionWithFilesContext(context.Background(), 2, "p2", 2, 2, PlayTranscode, false)
		if err != nil {
			t.Fatal(err)
		}
		// User 3 (prio 110) starts Transcode: MUST evict User 2's transcode, NOT User 1's lower-priority direct play.
		if _, err := mgr.StartSessionWithFilesContext(context.Background(), 3, "p3", 3, 3, PlayTranscode, false); err != nil {
			t.Fatalf("VIP transcode failed: %v", err)
		}
		if _, err := mgr.GetSession(directLow.ID); err != nil {
			t.Fatalf("direct play stream should NOT have been evicted: %v", err)
		}
		if _, err := mgr.GetSession(transcodeMid.ID); !errors.Is(err, ErrSessionNotFound) {
			t.Fatalf("transcode stream should have been evicted, got %v", err)
		}
	})

	t.Run("per-account cap refuses without evicting anyone", func(t *testing.T) {
		mgr := NewSessionManager(0, 0)
		mgr.SetLimitProvider(func(_ context.Context, userID int) (SessionLimits, error) {
			prio := 100
			if userID == 2 {
				prio = 150
			}
			return SessionLimits{
				MaxStreams:          1,
				AccessGroupID:       10,
				GroupMaxStreams:     2,
				StreamPriority:      prio,
				GroupEvictionPolicy: EvictionPolicyLongestRemaining,
			}, nil
		})
		s1, err := mgr.StartSessionWithFilesContext(context.Background(), 1, "p1", 1, 1, PlayDirect, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.StartSessionWithFilesContext(context.Background(), 2, "p2", 1, 1, PlayDirect, false); err != nil {
			t.Fatal(err)
		}
		// User 2 is already at MaxStreams=1; trying a 2nd stream fails with ErrTooManyStreams and never kicks User 1.
		if _, err := mgr.StartSessionWithFilesContext(context.Background(), 2, "p2", 2, 2, PlayDirect, false); !errors.Is(err, ErrTooManyStreams) {
			t.Fatalf("want ErrTooManyStreams, got %v", err)
		}
		if _, err := mgr.GetSession(s1.ID); err != nil {
			t.Fatalf("User 1 should not be evicted when User 2 hits own cap: %v", err)
		}
	})

	t.Run("atomic no-evict when parent pool has no lower-priority victim", func(t *testing.T) {
		mgr := NewSessionManager(0, 0)
		mgr.SetLimitProvider(func(_ context.Context, userID int) (SessionLimits, error) {
			switch userID {
			case 1: // Child 20, low priority 50
				return SessionLimits{
					AccessGroupID: 20, GroupMaxStreams: 1, GroupEvictionPolicy: EvictionPolicyOldestStarted,
					ParentAccessGroupID: 10, ParentGroupMaxStreams: 2, ParentGroupEvictionPolicy: EvictionPolicyOldestStarted,
					StreamPriority: 50,
				}, nil
			case 2: // Parent 10 directly, high priority 200
				return SessionLimits{
					AccessGroupID: 10, GroupMaxStreams: 2, GroupEvictionPolicy: EvictionPolicyOldestStarted,
					StreamPriority: 200,
				}, nil
			default: // Incoming in Child 20, priority 100 — can evict User 1 (satisfies BOTH Child 20 and Parent 10!)
				return SessionLimits{
					AccessGroupID: 20, GroupMaxStreams: 1, GroupEvictionPolicy: EvictionPolicyNone,
					ParentAccessGroupID: 10, ParentGroupMaxStreams: 2, ParentGroupEvictionPolicy: EvictionPolicyOldestStarted,
					StreamPriority: 100,
				}, nil
			}
		})
		s1, err := mgr.StartSessionWithFilesContext(context.Background(), 1, "p1", 1, 1, PlayDirect, false)
		if err != nil {
			t.Fatal(err)
		}
		s2, err := mgr.StartSessionWithFilesContext(context.Background(), 2, "p2", 1, 1, PlayDirect, false)
		if err != nil {
			t.Fatal(err)
		}
		// Child eviction is disabled -> MUST NOT evict s1 or s2!
		if _, err := mgr.StartSessionWithFilesContext(context.Background(), 3, "p3", 1, 1, PlayDirect, false); !errors.Is(err, ErrGroupTooManyStreams) {
			t.Fatalf("want ErrGroupTooManyStreams when child eviction disabled, got %v", err)
		}
		if _, err := mgr.GetSession(s1.ID); err != nil {
			t.Fatalf("s1 wrongly evicted: %v", err)
		}
		if _, err := mgr.GetSession(s2.ID); err != nil {
			t.Fatalf("s2 wrongly evicted: %v", err)
		}
	})
}
