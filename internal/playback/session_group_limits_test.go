package playback

import (
	"context"
	"errors"
	"testing"
)

func TestSessionManagerGroupStreamAndTranscodePools(t *testing.T) {
	ctx := context.Background()

	t.Run("user limit caps at 1 even when group limit is 5", func(t *testing.T) {
		mgr := NewSessionManager(0, 0)
		mgr.SetLimitProvider(func(_ context.Context, _ int) (SessionLimits, error) {
			return SessionLimits{
				MaxStreams:      1,
				AccessGroupID:   7,
				GroupMaxStreams: 5,
			}, nil
		})

		if _, err := mgr.StartSessionWithContext(ctx, 101, "p1", 1, PlayDirect, false); err != nil {
			t.Fatalf("first stream should succeed: %v", err)
		}
		_, err := mgr.StartSessionWithContext(ctx, 101, "p1", 2, PlayDirect, false)
		if !errors.Is(err, ErrTooManyStreams) {
			t.Fatalf("second stream err = %v, want ErrTooManyStreams", err)
		}
		if errors.Is(err, ErrGroupTooManyStreams) {
			t.Fatalf("expected user-level ErrTooManyStreams, not group-level %v", err)
		}
	})

	t.Run("shared group stream pool caps across separate users", func(t *testing.T) {
		mgr := NewSessionManager(0, 0)
		mgr.SetLimitProvider(func(_ context.Context, userID int) (SessionLimits, error) {
			switch userID {
			case 10, 11, 12:
				return SessionLimits{
					MaxStreams:         2,
					MaxTranscodes:      2,
					AccessGroupID:      4,
					GroupMaxStreams:    3,
					GroupMaxTranscodes: 1,
				}, nil
			default:
				// Different group is unaffected.
				return SessionLimits{
					MaxStreams:      2,
					AccessGroupID:   9,
					GroupMaxStreams: 2,
				}, nil
			}
		})

		s1, err := mgr.StartSessionWithContext(ctx, 10, "p1", 1, PlayTranscode, false)
		if err != nil {
			t.Fatalf("user 10 transcode should succeed: %v", err)
		}
		if s1.AccessGroupID != 4 {
			t.Fatalf("s1.AccessGroupID = %d, want 4", s1.AccessGroupID)
		}

		// Second transcode in group 4 must fail on group transcode cap.
		_, err = mgr.StartSessionWithContext(ctx, 11, "p1", 2, PlayTranscode, false)
		if !errors.Is(err, ErrGroupTooManyTranscodes) || !errors.Is(err, ErrTooManyTranscodes) {
			t.Fatalf("user 11 transcode err = %v, want ErrGroupTooManyTranscodes", err)
		}

		// Direct plays in group 4 still succeed up to GroupMaxStreams (3).
		s2, err := mgr.StartSessionWithContext(ctx, 11, "p1", 2, PlayDirect, false)
		if err != nil {
			t.Fatalf("user 11 direct play should succeed: %v", err)
		}
		if _, err := mgr.StartSessionWithContext(ctx, 12, "p1", 3, PlayDirect, false); err != nil {
			t.Fatalf("user 12 direct play should succeed: %v", err)
		}

		// Fourth stream in group 4 is rejected even though user 12 has only 1/2 personal streams.
		_, err = mgr.StartSessionWithContext(ctx, 12, "p1", 4, PlayDirect, false)
		if !errors.Is(err, ErrGroupTooManyStreams) || !errors.Is(err, ErrTooManyStreams) {
			t.Fatalf("fourth group stream err = %v, want ErrGroupTooManyStreams", err)
		}

		// Another access group (9) is completely independent.
		if _, err := mgr.StartSessionWithContext(ctx, 20, "p1", 5, PlayDirect, false); err != nil {
			t.Fatalf("other group stream should succeed: %v", err)
		}

		// Replacement of existing direct session to direct succeeds even with full group pool.
		if err := mgr.CheckReplacementAllowed(ctx, s2.ID, PlayDirect, false); err != nil {
			t.Fatalf("direct replacement within full group pool should succeed: %v", err)
		}
		// Replacement from direct to transcode fails because group transcode pool is full (1/1).
		if err := mgr.CheckReplacementAllowed(ctx, s2.ID, PlayTranscode, false); !errors.Is(err, ErrGroupTooManyTranscodes) {
			t.Fatalf("transcode replacement when group transcode pool full err = %v, want ErrGroupTooManyTranscodes", err)
		}

		// Ending s1 frees both a stream slot and the transcode slot.
		if err := mgr.StopSession(s1.ID); err != nil {
			t.Fatalf("StopSession(s1) error: %v", err)
		}
		if err := mgr.CheckReplacementAllowed(ctx, s2.ID, PlayTranscode, false); err != nil {
			t.Fatalf("transcode replacement after slot freed should succeed: %v", err)
		}
	})

	t.Run("reconstructed session enforces group pool cap and records group id", func(t *testing.T) {
		mgr := NewSessionManager(0, 0)
		mgr.SetLimitProvider(func(_ context.Context, _ int) (SessionLimits, error) {
			return SessionLimits{
				MaxStreams:      2,
				AccessGroupID:   5,
				GroupMaxStreams: 1,
			}, nil
		})

		first := &Session{ID: "rec-1", UserID: 30, ProfileID: "p1", PlayMethod: PlayDirect}
		got, err := mgr.RegisterReconstructedWithLimits(ctx, first)
		if err != nil {
			t.Fatalf("first reconstruct should succeed: %v", err)
		}
		if got.AccessGroupID != 5 {
			t.Fatalf("reconstructed AccessGroupID = %d, want 5", got.AccessGroupID)
		}

		second := &Session{ID: "rec-2", UserID: 31, ProfileID: "p1", PlayMethod: PlayDirect}
		if _, err := mgr.RegisterReconstructedWithLimits(ctx, second); !errors.Is(err, ErrGroupTooManyStreams) {
			t.Fatalf("second group reconstruct err = %v, want ErrGroupTooManyStreams", err)
		}
	})

	t.Run("policy decider receives group counts and enforces group reason codes", func(t *testing.T) {
		mgr := NewSessionManager(0, 0)
		mgr.SetLimitProvider(func(_ context.Context, _ int) (SessionLimits, error) {
			return SessionLimits{
				MaxStreams:         3,
				MaxTranscodes:      2,
				AccessGroupID:      11,
				GroupMaxStreams:    2,
				GroupMaxTranscodes: 1,
			}, nil
		})
		mgr.SetAdmissionDecider(func(_ context.Context, req AdmissionRequest) (AdmissionDecision, error) {
			if req.Limits.GroupMaxStreams > 0 && req.CurrentGroupActiveStreams >= req.Limits.GroupMaxStreams {
				return AdmissionDecision{Allowed: false, ReasonCode: AdmissionReasonGroupMaxStreamsExceeded}, nil
			}
			if req.RequiresVideoTranscode && req.Limits.GroupMaxTranscodes > 0 && req.CurrentGroupActiveTranscodes >= req.Limits.GroupMaxTranscodes {
				return AdmissionDecision{Allowed: false, ReasonCode: AdmissionReasonGroupMaxTranscodesExceeded}, nil
			}
			return AdmissionDecision{Allowed: true}, nil
		})

		if _, err := mgr.StartSessionWithContext(ctx, 50, "p1", 1, PlayTranscode, false); err != nil {
			t.Fatalf("first stream should admit: %v", err)
		}
		if _, err := mgr.StartSessionWithContext(ctx, 51, "p1", 2, PlayTranscode, false); !errors.Is(err, ErrGroupTooManyTranscodes) {
			t.Fatalf("second transcode err = %v, want ErrGroupTooManyTranscodes", err)
		}
		if _, err := mgr.StartSessionWithContext(ctx, 51, "p1", 2, PlayDirect, false); err != nil {
			t.Fatalf("second direct stream should admit: %v", err)
		}
		if _, err := mgr.StartSessionWithContext(ctx, 52, "p1", 3, PlayDirect, false); !errors.Is(err, ErrGroupTooManyStreams) {
			t.Fatalf("third group stream err = %v, want ErrGroupTooManyStreams", err)
		}
	})

	t.Run("replacement updates session AccessGroupID after user moves groups", func(t *testing.T) {
		mgr := NewSessionManager(0, 0)
		currentGroup := int64(10)
		mgr.SetLimitProvider(func(_ context.Context, userID int) (SessionLimits, error) {
			if userID == 70 {
				return SessionLimits{
					AccessGroupID:   currentGroup,
					GroupMaxStreams: 2,
				}, nil
			}
			return SessionLimits{
				AccessGroupID:   20,
				GroupMaxStreams: 2,
			}, nil
		})

		s, err := mgr.StartSessionWithContext(ctx, 70, "p1", 1, PlayDirect, false)
		if err != nil {
			t.Fatalf("start session: %v", err)
		}
		if s.AccessGroupID != 10 {
			t.Fatalf("initial AccessGroupID = %d, want 10", s.AccessGroupID)
		}

		// Admin moves user 70 from group 10 to group 20, then user 70 replans.
		currentGroup = 20
		if err := mgr.CheckReplacementAllowed(ctx, s.ID, PlayDirect, false); err != nil {
			t.Fatalf("replacement after moving to group 20: %v", err)
		}
		got, err := mgr.GetSession(s.ID)
		if err != nil {
			t.Fatalf("GetSession: %v", err)
		}
		if got.AccessGroupID != 20 {
			t.Fatalf("updated AccessGroupID = %d, want 20", got.AccessGroupID)
		}
		// Now user 71 in group 20 takes the 2nd slot, and a 3rd stream in group 20 is blocked.
		if _, err := mgr.StartSessionWithContext(ctx, 71, "p1", 2, PlayDirect, false); err != nil {
			t.Fatalf("second group 20 stream: %v", err)
		}
		if _, err := mgr.StartSessionWithContext(ctx, 72, "p1", 3, PlayDirect, false); !errors.Is(err, ErrGroupTooManyStreams) {
			t.Fatalf("third group 20 stream err = %v, want ErrGroupTooManyStreams", err)
		}
	})
}

func TestGroupPoolCountsCurrentAccountMembership(t *testing.T) {
	mgr := NewSessionManager(0, 0)
	firstGroup := int64(10)
	mgr.SetLimitProvider(func(_ context.Context, user int) (SessionLimits, error) {
		group := int64(20)
		if user == 3 {
			group = 10
		}
		if user == 1 {
			group = firstGroup
		}
		return SessionLimits{AccessGroupID: group, GroupMaxStreams: 1}, nil
	})
	if _, err := mgr.StartSession(1, "p1", 1, PlayDirect, false); err != nil {
		t.Fatal(err)
	}
	firstGroup = 20
	if _, err := mgr.StartSession(2, "p2", 2, PlayDirect, false); !errors.Is(err, ErrGroupTooManyStreams) {
		t.Fatalf("admission after membership changed: %v, want ErrGroupTooManyStreams", err)
	}
	if _, err := mgr.StartSession(3, "p3", 3, PlayDirect, false); err != nil {
		t.Fatalf("old group should have its slot back: %v", err)
	}
}
