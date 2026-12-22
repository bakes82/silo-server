package access

import (
	"errors"
	"slices"
	"testing"

	"github.com/Silo-Server/silo-server/internal/models"
)

func TestClampChildGroupPolicy(t *testing.T) {
	parent := GroupPolicy{
		ID:                         10,
		LibraryIDs:                 []int{1, 2, 3},
		MaxPlaybackQuality:         "1080p",
		DownloadAllowed:            true,
		DownloadTranscodeAllowed:   false,
		TranscodeAllowed:           true,
		AudioTranscodeAllowed:      true,
		MaxStreams:                 4,
		MaxTranscodes:              2,
		GroupMaxStreams:            10,
		GroupMaxTranscodes:         3,
		StreamPriority:             100,
		GroupEvictionPolicy:        GroupEvictionLongestRemaining,
		GroupEvictPausedFirst:      true,
		MaxRemoteStreamBitrateKbps: 20000,
		MaxLocalStreamBitrateKbps:  50000,
		MaxProfiles:                5,
		AllowedPermissions:         []string{"marker_edit"},
		RequestsAllowed:            true,
	}
	child := GroupPolicy{
		ID:                         20,
		ParentGroupID:              new(int64(10)),
		LibraryIDs:                 []int{2, 4},
		MaxPlaybackQuality:         "4k",
		DownloadAllowed:            true,
		DownloadTranscodeAllowed:   true,
		TranscodeAllowed:           true,
		AudioTranscodeAllowed:      false,
		MaxStreams:                 0, // unlimited child gets clamped to parent's 4
		MaxTranscodes:              5, // larger than parent's 2 -> clamped to 2
		GroupMaxStreams:            12,
		GroupMaxTranscodes:         0,
		StreamPriority:             50,
		GroupEvictionPolicy:        GroupEvictionShortestRemaining,
		GroupEvictPausedFirst:      false,
		MaxRemoteStreamBitrateKbps: 0,
		MaxLocalStreamBitrateKbps:  25000,
		MaxProfiles:                8,
		AllowedPermissions:         []string{"marker_edit", "metadata_curation"},
		RequestsAllowed:            false,
	}

	got := ClampChildGroupPolicy(child, parent)
	if got.ParentGroupID == nil || *got.ParentGroupID != 10 {
		t.Fatalf("ParentGroupID = %v, want 10", got.ParentGroupID)
	}
	if !slices.Equal(got.LibraryIDs, []int{2}) {
		t.Fatalf("LibraryIDs = %v, want [2]", got.LibraryIDs)
	}
	if got.MaxPlaybackQuality != "1080p" {
		t.Fatalf("MaxPlaybackQuality = %q, want 1080p", got.MaxPlaybackQuality)
	}
	if got.DownloadTranscodeAllowed || got.AudioTranscodeAllowed || got.RequestsAllowed {
		t.Fatalf("boolean clamping failed: %+v", got)
	}
	if got.MaxStreams != 4 || got.MaxTranscodes != 2 {
		t.Fatalf("per-account stream clamp = (%d, %d), want (4, 2)", got.MaxStreams, got.MaxTranscodes)
	}
	if got.GroupMaxStreams != 10 || got.GroupMaxTranscodes != 3 {
		t.Fatalf("child pool clamp = (%d, %d), want (10, 3)", got.GroupMaxStreams, got.GroupMaxTranscodes)
	}
	if got.ParentGroupMaxStreams != 10 || got.ParentGroupMaxTranscodes != 3 {
		t.Fatalf("parent pool = (%d, %d), want (10, 3)", got.ParentGroupMaxStreams, got.ParentGroupMaxTranscodes)
	}
	if got.MaxRemoteStreamBitrateKbps != 20000 || got.MaxLocalStreamBitrateKbps != 25000 {
		t.Fatalf("bitrate clamp = (%d, %d), want (20000, 25000)", got.MaxRemoteStreamBitrateKbps, got.MaxLocalStreamBitrateKbps)
	}
	if got.MaxProfiles != 5 {
		t.Fatalf("MaxProfiles = %d, want 5", got.MaxProfiles)
	}
	if !slices.Equal(got.AllowedPermissions, []string{"marker_edit"}) {
		t.Fatalf("AllowedPermissions = %v, want [marker_edit]", got.AllowedPermissions)
	}
	if got.StreamPriority != 50 {
		t.Fatalf("StreamPriority = %d, want 50 (child priority preserved)", got.StreamPriority)
	}
	if got.GroupEvictionPolicy != GroupEvictionShortestRemaining || got.GroupEvictPausedFirst {
		t.Fatalf("child eviction policy = (%q, %v), want (shortest_remaining, false)", got.GroupEvictionPolicy, got.GroupEvictPausedFirst)
	}
	if got.ParentGroupEvictionPolicy != GroupEvictionLongestRemaining || !got.ParentGroupEvictPausedFirst {
		t.Fatalf("parent eviction policy = (%q, %v), want (longest_remaining, true)", got.ParentGroupEvictionPolicy, got.ParentGroupEvictPausedFirst)
	}
}

func TestValidateChildWithinParent(t *testing.T) {
	parent := GroupPolicy{
		ID:                 10,
		LibraryIDs:         []int{1, 2},
		MaxPlaybackQuality: "1080p",
		DownloadAllowed:    false,
		TranscodeAllowed:   true,
		MaxStreams:         2,
		MaxTranscodes:      1,
		GroupMaxStreams:    6,
		GroupMaxTranscodes: 2,
		MaxProfiles:        5,
		AllowedPermissions: []string{"marker_edit"},
		RequestsAllowed:    true,
	}

	validChild := GroupPolicy{
		ID:                 20,
		ParentGroupID:      new(int64(10)),
		LibraryIDs:         []int{1},
		MaxPlaybackQuality: "720p",
		DownloadAllowed:    false,
		TranscodeAllowed:   true,
		MaxStreams:         1,
		MaxTranscodes:      1,
		GroupMaxStreams:    3,
		GroupMaxTranscodes: 1,
		MaxProfiles:        3,
		AllowedPermissions: []string{},
		RequestsAllowed:    false,
	}
	if err := ValidateChildWithinParent(validChild, parent); err != nil {
		t.Fatalf("valid child rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*GroupPolicy)
	}{
		{"wider max_streams", func(c *GroupPolicy) { c.MaxStreams = 3 }},
		{"unlimited max_streams under capped parent", func(c *GroupPolicy) { c.MaxStreams = 0 }},
		{"wider group_max_streams", func(c *GroupPolicy) { c.GroupMaxStreams = 8 }},
		{"unlimited group_max_streams under capped parent", func(c *GroupPolicy) { c.GroupMaxStreams = 0 }},
		{"wider group_max_transcodes", func(c *GroupPolicy) { c.GroupMaxTranscodes = 3 }},
		{"wider quality", func(c *GroupPolicy) { c.MaxPlaybackQuality = "4k" }},
		{"downloads enabled when parent disabled", func(c *GroupPolicy) { c.DownloadAllowed = true }},
		{"extra library outside parent", func(c *GroupPolicy) { c.LibraryIDs = []int{1, 99} }},
		{"unrestricted libraries under restricted parent", func(c *GroupPolicy) { c.LibraryIDs = nil }},
		{"extra permission outside parent", func(c *GroupPolicy) { c.AllowedPermissions = []string{"metadata_curation"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := validChild
			tc.mutate(&bad)
			if err := ValidateChildWithinParent(bad, parent); !errors.Is(err, ErrChildGroupWiderThanParent) {
				t.Fatalf("ValidateChildWithinParent(%s) = %v, want ErrChildGroupWiderThanParent", tc.name, err)
			}
		})
	}
}

func TestApplyGroupPolicyHierarchyAndPriority(t *testing.T) {
	parentID := int64(10)
	group := &GroupPolicy{
		ID:                          20,
		ParentGroupID:               &parentID,
		GroupMaxStreams:             4,
		GroupMaxTranscodes:          2,
		ParentGroupMaxStreams:       10,
		ParentGroupMaxTranscodes:    3,
		StreamPriority:              100,
		GroupEvictionPolicy:         GroupEvictionLongestRemaining,
		GroupEvictPausedFirst:       true,
		ParentGroupEvictionPolicy:   GroupEvictionOldestStarted,
		ParentGroupEvictPausedFirst: false,
		MaxProfiles:                 5,
	}

	userInherit := &models.User{ID: 1, Role: models.RoleUser, AccessGroupID: new(int64(20))}
	effInherit := ApplyGroupPolicy(userInherit, group)
	if effInherit.StreamPriority != 100 {
		t.Fatalf("inherited StreamPriority = %d, want 100", effInherit.StreamPriority)
	}
	if effInherit.ParentAccessGroupID != 10 || effInherit.ParentGroupMaxStreams != 10 || effInherit.ParentGroupMaxTranscodes != 3 {
		t.Fatalf("parent pool fields not propagated: %+v", effInherit)
	}

	userVIP := &models.User{ID: 2, Role: models.RoleUser, AccessGroupID: new(int64(20)), StreamPriority: new(120)}
	effVIP := ApplyGroupPolicy(userVIP, group)
	if effVIP.StreamPriority != 120 {
		t.Fatalf("overridden StreamPriority = %d, want 120", effVIP.StreamPriority)
	}

	diffs := WiderThan(effVIP, effInherit)
	if len(diffs) != 1 || diffs[0].Field != "stream_priority" {
		t.Fatalf("WiderThan priority = %+v, want [stream_priority]", diffs)
	}
}

func TestGroupPreconditionRequireChildGroupValidity(t *testing.T) {
	if !(GroupPrecondition{Any: true, RequireChildGroup: true}).valid() {
		t.Fatal("wildcard precondition with RequireChildGroup must be valid")
	}
	if !(GroupPrecondition{Revision: 3, RequireChildGroup: true}).valid() {
		t.Fatal("revision precondition with RequireChildGroup must be valid")
	}
	if (GroupPrecondition{RequireChildGroup: true}).valid() {
		t.Fatal("zero precondition without Any or Revision must be invalid")
	}
}
