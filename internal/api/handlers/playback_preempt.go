package handlers

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/Silo-Server/silo-server/internal/playback"
)

type mediaDurationSetter interface {
	SetMediaDuration(sessionID string, seconds float64) error
}

var _ mediaDurationSetter = (*playback.SessionManager)(nil)

// HandlePreemptedSession tears down a session that SessionManager already
// atomically evicted to admit a strictly higher-priority viewer in a shared
// access-group pool. It revokes tokens and seals the attempt row, stops local
// or remote transports, persists watch history, syncs active sessions, and
// dispatches a best-effort terminate command carrying the viewer-facing reason.
func (h *PlaybackHandler) HandlePreemptedSession(ctx context.Context, evicted *playback.Session, reason string) {
	if h == nil || evicted == nil || evicted.ID == "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if reason == "" {
		reason = playback.EvictionReasonGroupPriority
	}
	if h.tm != nil {
		unlock := h.tm.LockSessionLifecycle(evicted.ID)
		defer unlock()
	}

	claim := claimNativeEnd(ctx, h.PlanStoreV3, h.StreamDeny, evicted.ID, adminStopID(evicted.ID))
	defer h.forgetProgressSideEffectLock(evicted.ID)
	if compat, ok := h.sessionMgr.(compatAdminEnder); ok {
		compat.EndCompatPlayAsAdmin(ctx, evicted.ID)
	}

	if err := h.deleteRequiredProgressiveRemuxAuthorityV3(ctx, evicted); err != nil {
		slog.WarnContext(ctx, "failed to delete progressive remux authority for preempted session", "component", "api", "session", evicted.ID, "error", err)
	}
	if requiresProgressiveRemuxAuthorityV3(evicted) && h.tm != nil {
		if err := h.tm.CancelRemoteTranscode(ctx, remoteTransportID(evicted), evicted.TranscodeNodeURL); err != nil {
			slog.WarnContext(ctx, "failed to cancel remote progressive remux for preempted session", "component", "api", "session", evicted.ID, "error", err)
		}
	}

	h.cancelPlaybackStartSideEffectsV3(ctx, evicted.ID)
	h.cleanupStoppedSessionTransport(ctx, evicted)
	h.deleteSessionRecipeV3(ctx, evicted.ID)

	termCtx := withTerminationMeta(ctx, reason, PlaybackTerminatedByVIPPreemption)
	switch {
	case claim.store != nil:
		finishCtx := withEndWatch(termCtx, evicted)
		historyID, err := h.finishStop(finishCtx, claim.record, evicted.ID, claim.receipt)
		if err != nil {
			slog.WarnContext(ctx, "failed to finalize preempted playback stop", "component", "api", "session", evicted.ID, "error", err)
		} else {
			claim.finish(ctx, evicted.ID, historyID)
		}
	case claim.owned:
		h.recordStoppedSession(termCtx, evicted, PlaybackEndTerminated)
	}
	h.syncSessionsNow(ctx, "stop")

	if h.RealtimeHub == nil {
		return
	}
	command, err := playback.NewCommandEnvelope(evicted.ID, uuid.NewString(), playback.CommandTerminate, nil)
	if err != nil {
		return
	}
	command.Reason = reason
	command.IssuedBy = &playback.CommandIssuedBy{Kind: eventsAdminRole}
	command.DeadlineMS = int(defaultPlaybackControlDeadline / time.Millisecond)
	if err := h.RealtimeHub.Send(evicted.ID, command); err != nil && !errors.Is(err, playback.ErrRealtimeConnectionNotFound) {
		slog.WarnContext(ctx, "preempted session terminate notification failed", "component", "api", "session", evicted.ID, "error", err)
	}
}
