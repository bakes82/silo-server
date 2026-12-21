package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Silo-Server/silo-server/internal/models"
	"github.com/Silo-Server/silo-server/internal/playback"
	"github.com/Silo-Server/silo-server/internal/playback/planstore"
	"github.com/Silo-Server/silo-server/internal/streamtelemetry"
)

type stubFilePathResolver struct {
	files map[int]*models.MediaFile
}

func (r stubFilePathResolver) GetByID(_ context.Context, id int) (*models.MediaFile, error) {
	if f, ok := r.files[id]; ok {
		return f, nil
	}
	return &models.MediaFile{ID: id, ContentID: "movie-1", Duration: 5400, Container: "mkv"}, nil
}

type captureAdminHistoryStore struct {
	entries []AdminPlaybackHistoryEntry
}

func (s *captureAdminHistoryStore) RecordHistory(_ context.Context, entry AdminPlaybackHistoryEntry) error {
	s.entries = append(s.entries, entry)
	return nil
}

func (s *captureAdminHistoryStore) DeleteSession(_ context.Context, _ string) error {
	return nil
}

func TestHandlePreemptedSession_RecordsVIPTerminationMetaAndEgress(t *testing.T) {
	mgr := playback.NewSessionManager(0, 0)
	session, err := mgr.StartSession(7, "p-1", 42, playback.PlayDirect, false)
	if err != nil {
		t.Fatalf("StartSession: %v", err)
	}
	_ = mgr.StopSession(session.ID)

	cfg := streamtelemetry.DefaultConfig("node-1")
	cfg.Enabled = true
	telemetry := streamtelemetry.NewRegistry(cfg, nil, nil)

	// Record real viewer-egress bytes for this session before preemption finalization.
	route := streamtelemetry.MediaRoute{
		Method: "GET", Pattern: "/api/v2/stream/{session_id}",
		Role: streamtelemetry.RoleViewerEgress, Class: streamtelemetry.ClassPlayback,
		Enrolled: true,
	}
	payload := strings.Repeat("x", 4096)
	mw := telemetry.Observe(route)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		streamtelemetry.Attach(r.Context(), streamtelemetry.Attachment{
			Subject:     streamtelemetry.UserSubject(7),
			SessionID:   session.ID,
			MediaFileID: 42,
		})
		_, _ = w.Write([]byte(payload))
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v2/stream/"+session.ID, nil)
	mw.ServeHTTP(httptest.NewRecorder(), req)

	store := &captureAdminHistoryStore{}
	h := NewPlaybackHandler(mgr, stubFilePathResolver{})
	h.AdminStore = store
	h.StreamTelemetry = telemetry

	h.HandlePreemptedSession(context.Background(), session, playback.EvictionReasonGroupPriority)

	if len(store.entries) != 1 {
		t.Fatalf("recorded entries = %d, want 1", len(store.entries))
	}
	got := store.entries[0]
	if got.EndReason != PlaybackEndTerminated {
		t.Fatalf("EndReason = %q, want %q", got.EndReason, PlaybackEndTerminated)
	}
	if got.TerminatedBy != PlaybackTerminatedByVIPPreemption {
		t.Fatalf("TerminatedBy = %q, want %q", got.TerminatedBy, PlaybackTerminatedByVIPPreemption)
	}
	if got.TerminationReason != playback.EvictionReasonGroupPriority {
		t.Fatalf("TerminationReason = %q, want %q", got.TerminationReason, playback.EvictionReasonGroupPriority)
	}
	if got.EgressBytes == nil || *got.EgressBytes != int64(len(payload)) {
		t.Fatalf("EgressBytes = %v, want %d", got.EgressBytes, len(payload))
	}
}

func TestAdminTerminate_RecordsAdminStopMeta(t *testing.T) {
	mgr := playback.NewSessionManager(0, 0)
	session, err := mgr.StartSession(7, "p-1", 42, playback.PlayDirect, false)
	if err != nil {
		t.Fatalf("StartSession: %v", err)
	}
	store := &captureAdminHistoryStore{}
	pb := NewPlaybackHandler(mgr, stubFilePathResolver{})
	pb.AdminStore = store
	ctrl := NewAdminPlaybackControlHandler(pb)

	view, err := ctrl.Terminate(context.Background(), AdminTerminateInput{
		SessionID: session.ID,
		ActorID:   1,
		Reason:    "  Bedtime quiet hours  ",
	})
	if err != nil {
		t.Fatalf("Terminate: %v", err)
	}
	if !view.AuthorityRevoked {
		t.Fatalf("AuthorityRevoked = false, want true")
	}
	if len(store.entries) != 1 {
		t.Fatalf("recorded entries = %d, want 1", len(store.entries))
	}
	got := store.entries[0]
	if got.EndReason != PlaybackEndTerminated {
		t.Fatalf("EndReason = %q, want %q", got.EndReason, PlaybackEndTerminated)
	}
	if got.TerminatedBy != PlaybackTerminatedByAdminStop {
		t.Fatalf("TerminatedBy = %q, want %q", got.TerminatedBy, PlaybackTerminatedByAdminStop)
	}
	if got.TerminationReason != "Bedtime quiet hours" {
		t.Fatalf("TerminationReason = %q, want %q", got.TerminationReason, "Bedtime quiet hours")
	}
}

func TestNormalizeTerminationReason_TruncatesLongStrings(t *testing.T) {
	long := strings.Repeat("a", maxTerminationReasonRunes+50)
	got := normalizeTerminationReason("  " + long + "  ")
	if len([]rune(got)) != maxTerminationReasonRunes {
		t.Fatalf("len(runes) = %d, want %d", len([]rune(got)), maxTerminationReasonRunes)
	}
	if normalizeTerminationReason("   ") != "" {
		t.Fatal("expected blank string to normalize to empty")
	}
}

func TestSessionEgressBytes_UnobservedAndNilSafe(t *testing.T) {
	cfg := streamtelemetry.DefaultConfig("node-1")
	cfg.Enabled = true
	reg := streamtelemetry.NewRegistry(cfg, nil, nil)
	h := &PlaybackHandler{StreamTelemetry: reg}

	if got := h.sessionEgressBytes(context.Background(), "sess-unobserved"); got != nil {
		t.Fatalf("unobserved sessionEgressBytes = %v, want nil", *got)
	}
	var nilHandler *PlaybackHandler
	if got := nilHandler.sessionEgressBytes(context.Background(), "sess-unobserved"); got != nil {
		t.Fatalf("nil handler sessionEgressBytes = %v, want nil", *got)
	}
}

func TestAdminPlaybackHistoryTelemetry_DB(t *testing.T) {
	pool := insightsTestPool(t)
	ctx := t.Context()

	var userID int
	if err := pool.QueryRow(ctx, `INSERT INTO users (username, role) VALUES ('telemetry-viewer', 'user') RETURNING id`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	store := NewPGPlaybackAdminStore(pool, nil)
	ps := planstore.NewPostgres(pool)
	adminH := &AdminHandler{pool: pool}
	base := time.Now().UTC().Add(-15 * time.Minute).Truncate(time.Second)

	// 1. Terminated session with egress bytes + plan-outcome rebuffer aggregation across 2 plans.
	sess1 := uuid.NewString()
	egress1 := int64(512_000_000)
	if err := store.RecordHistory(ctx, AdminPlaybackHistoryEntry{
		SessionID: sess1, UserID: userID, ProfileID: "p-1", ProfileName: "Viewer",
		MediaItemID: "movie-1", MediaFileID: 1, PlayMethod: string(playback.PlayTranscode),
		StartedAt: base.Format(time.RFC3339Nano), EndedAt: base.Add(10 * time.Minute).Format(time.RFC3339Nano),
		EndPositionSeconds: 600, EndReason: PlaybackEndTerminated,
		TerminationReason: playback.EvictionReasonGroupPriority,
		TerminatedBy:      PlaybackTerminatedByVIPPreemption,
		EgressBytes:       &egress1,
	}); err != nil {
		t.Fatalf("RecordHistory sess1: %v", err)
	}
	if err := ps.RecordPlanOutcome(ctx, playback.PlanOutcomeV3{
		SessionID: sess1, PlanID: "plan-1", UserID: userID,
		FirstFrame: true, Summaries: 1, PlayedMs: 300_000, StallCount: 2, StallTotalMs: 2400,
	}); err != nil {
		t.Fatalf("RecordPlanOutcome plan-1: %v", err)
	}
	if err := ps.RecordPlanOutcome(ctx, playback.PlanOutcomeV3{
		SessionID: sess1, PlanID: "plan-2", UserID: userID,
		FirstFrame: true, Summaries: 1, PlayedMs: 300_000, StallCount: 1, StallTotalMs: 1100,
	}); err != nil {
		t.Fatalf("RecordPlanOutcome plan-2: %v", err)
	}

	row1, err := adminH.ReadAdminPlaybackHistoryEntry(ctx, sess1)
	if err != nil || row1 == nil {
		t.Fatalf("ReadAdminPlaybackHistoryEntry(sess1) = (%v, %v)", row1, err)
	}
	if row1.RebufferCount == nil || *row1.RebufferCount != 3 {
		t.Fatalf("sess1 RebufferCount = %v, want 3", row1.RebufferCount)
	}
	if row1.RebufferSeconds == nil || *row1.RebufferSeconds != 3.5 {
		t.Fatalf("sess1 RebufferSeconds = %v, want 3.5", row1.RebufferSeconds)
	}
	if row1.StartupErrorCode != nil {
		t.Fatalf("sess1 StartupErrorCode = %q, want nil because first_frame succeeded", *row1.StartupErrorCode)
	}
	if row1.TerminatedBy == nil || *row1.TerminatedBy != PlaybackTerminatedByVIPPreemption {
		t.Fatalf("sess1 TerminatedBy = %v, want %q", row1.TerminatedBy, PlaybackTerminatedByVIPPreemption)
	}
	if row1.TerminationReason == nil || *row1.TerminationReason != playback.EvictionReasonGroupPriority {
		t.Fatalf("sess1 TerminationReason = %v, want %q", row1.TerminationReason, playback.EvictionReasonGroupPriority)
	}
	if row1.EgressBytes == nil || *row1.EgressBytes != egress1 {
		t.Fatalf("sess1 EgressBytes = %v, want %d", row1.EgressBytes, egress1)
	}

	// 2. Failed-start session surfaces startup_error_code from playback_plan_outcomes,
	// and non-terminated end leaves termination_reason/terminated_by NULL.
	sess2 := uuid.NewString()
	if err := store.RecordHistory(ctx, AdminPlaybackHistoryEntry{
		SessionID: sess2, UserID: userID, ProfileID: "p-1", ProfileName: "Viewer",
		MediaItemID: "movie-2", MediaFileID: 2, PlayMethod: string(playback.PlayTranscode),
		StartedAt: base.Format(time.RFC3339Nano), EndedAt: base.Add(5 * time.Second).Format(time.RFC3339Nano),
		EndReason:         PlaybackEndAborted,
		TerminationReason: "should-be-ignored-on-non-terminated",
		TerminatedBy:      PlaybackTerminatedByAdminStop,
	}); err != nil {
		t.Fatalf("RecordHistory sess2: %v", err)
	}
	if err := ps.RecordPlanOutcome(ctx, playback.PlanOutcomeV3{
		SessionID: sess2, PlanID: "plan-fail", UserID: userID,
		Failed: true, FailureClassification: "transcode_startup_timeout",
	}); err != nil {
		t.Fatalf("RecordPlanOutcome plan-fail: %v", err)
	}
	row2, err := adminH.ReadAdminPlaybackHistoryEntry(ctx, sess2)
	if err != nil || row2 == nil {
		t.Fatalf("ReadAdminPlaybackHistoryEntry(sess2) = (%v, %v)", row2, err)
	}
	if row2.StartupErrorCode == nil || *row2.StartupErrorCode != "transcode_startup_timeout" {
		t.Fatalf("sess2 StartupErrorCode = %v, want transcode_startup_timeout", row2.StartupErrorCode)
	}
	if row2.TerminationReason != nil || row2.TerminatedBy != nil {
		t.Fatalf("sess2 non-terminated row unexpectedly stored termination metadata: reason=%v by=%v", row2.TerminationReason, row2.TerminatedBy)
	}
	if row2.EgressBytes != nil {
		t.Fatalf("sess2 EgressBytes = %v, want nil", *row2.EgressBytes)
	}
}
