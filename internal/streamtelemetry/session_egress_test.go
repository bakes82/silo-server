package streamtelemetry

import (
	"testing"
	"time"

	"github.com/Silo-Server/silo-server/internal/httpstream"
)

func TestSessionViewerBytesAccepted(t *testing.T) {
	cfg := DefaultConfig("node-1")
	cfg.Enabled = true
	r := NewRegistry(cfg, nil, nil)

	if _, ok := r.SessionViewerBytesAccepted("missing"); ok {
		t.Fatal("expected unknown session to report ok=false")
	}

	viewerRoute := MediaRoute{Method: "GET", Pattern: "/api/v2/stream/{session_id}", Role: RoleViewerEgress, Class: ClassPlayback}
	relayRoute := MediaRoute{Method: "GET", Pattern: "/internal/relay/{session_id}", Role: RoleInternalRelay, Class: ClassPlayback}

	// Internal relay bytes alone must not report viewer egress.
	relayObs := r.begin(relayRoute, CaptureSet{Method: relayRoute.Method, Pattern: relayRoute.Pattern, ReceivedAt: time.Now()})
	r.attach(relayObs, Attachment{Subject: UserSubject(7), SessionID: "sess-1", MediaFileID: 10})
	relayObs.AddBytes(9999)
	if _, ok := r.SessionViewerBytesAccepted("sess-1"); ok {
		t.Fatal("expected relay-only session to report ok=false")
	}

	// In-flight viewer egress bytes are included immediately before any sweep.
	obs1 := r.begin(viewerRoute, CaptureSet{Method: viewerRoute.Method, Pattern: viewerRoute.Pattern, ReceivedAt: time.Now()})
	r.attach(obs1, Attachment{Subject: UserSubject(7), SessionID: "sess-1", MediaFileID: 10})
	obs1.AddBytes(1200)
	got, ok := r.SessionViewerBytesAccepted("sess-1")
	if !ok || got != 1200 {
		t.Fatalf("in-flight SessionViewerBytesAccepted = (%d, %t), want (1200, true)", got, ok)
	}

	// Completed observation folds into BytesFolded; second in-flight observation adds on top.
	r.release(obs1, httpstream.OutcomeCompleted)
	obs2 := r.begin(viewerRoute, CaptureSet{Method: viewerRoute.Method, Pattern: viewerRoute.Pattern, ReceivedAt: time.Now()})
	r.attach(obs2, Attachment{Subject: UserSubject(7), SessionID: "sess-1", MediaFileID: 10})
	obs2.AddBytes(800)
	got, ok = r.SessionViewerBytesAccepted("sess-1")
	if !ok || got != 2000 {
		t.Fatalf("folded+in-flight SessionViewerBytesAccepted = (%d, %t), want (2000, true)", got, ok)
	}
	r.release(obs2, httpstream.OutcomeCompleted)
	r.release(relayObs, httpstream.OutcomeCompleted)

	// Disabled registry reports false.
	disabled := NewRegistry(Config{Enabled: false}, nil, nil)
	if _, ok := disabled.SessionViewerBytesAccepted("sess-1"); ok {
		t.Fatal("expected disabled registry to report ok=false")
	}
}
