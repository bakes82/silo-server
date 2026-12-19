package handlers

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Silo-Server/silo-server/internal/access"
	"github.com/Silo-Server/silo-server/internal/playback"
)

type accessGroupHandlerTestStore struct {
	nextID int64
	groups map[int64]access.Group
}

func newAccessGroupHandlerTestStore() *accessGroupHandlerTestStore {
	return &accessGroupHandlerTestStore{
		nextID: 1,
		groups: map[int64]access.Group{},
	}
}

func (s *accessGroupHandlerTestStore) List(context.Context) ([]access.Group, error) {
	groups := make([]access.Group, 0, len(s.groups))
	for _, group := range s.groups {
		groups = append(groups, group)
	}
	sort.Slice(groups, func(i, j int) bool {
		return groups[i].ID < groups[j].ID
	})
	return groups, nil
}

func (s *accessGroupHandlerTestStore) Get(_ context.Context, id int64) (*access.Group, error) {
	group, ok := s.groups[id]
	if !ok {
		return nil, access.ErrGroupNotFound
	}
	return &group, nil
}

func (s *accessGroupHandlerTestStore) Create(_ context.Context, input access.CreateGroupInput) (*access.Group, error) {
	if err := access.ValidateGroupStreamPoolLimits(input.MaxStreams, input.MaxTranscodes, input.GroupMaxStreams, input.GroupMaxTranscodes); err != nil {
		return nil, err
	}
	now := time.Unix(1, 0).UTC()
	group := access.Group{
		ID:                       s.nextID,
		Name:                     input.Name,
		Description:              input.Description,
		LibraryIDs:               slices.Clone(input.LibraryIDs),
		MaxPlaybackQuality:       input.MaxPlaybackQuality,
		DownloadAllowed:          input.DownloadAllowed,
		DownloadTranscodeAllowed: input.DownloadTranscodeAllowed,
		MaxStreams:               input.MaxStreams,
		MaxTranscodes:            input.MaxTranscodes,
		GroupMaxStreams:          input.GroupMaxStreams,
		GroupMaxTranscodes:       input.GroupMaxTranscodes,
		AllowedPermissions:       slices.Clone(input.AllowedPermissions),
		RequestsAllowed:          input.RequestsAllowed,
		IsDefault:                input.IsDefault,
		CreatedAt:                now,
		UpdatedAt:                now,
	}
	if input.IsDefault {
		s.clearDefault()
	}
	s.groups[group.ID] = group
	s.nextID++
	return &group, nil
}

func (s *accessGroupHandlerTestStore) Update(_ context.Context, id int64, input access.UpdateGroupInput) (*access.Group, error) {
	group, ok := s.groups[id]
	if !ok {
		return nil, access.ErrGroupNotFound
	}
	if input.Name != nil {
		group.Name = *input.Name
	}
	if input.Description != nil {
		group.Description = *input.Description
	}
	if input.LibraryIDs != nil {
		group.LibraryIDs = slices.Clone(*input.LibraryIDs)
	}
	if input.MaxPlaybackQuality != nil {
		group.MaxPlaybackQuality = *input.MaxPlaybackQuality
	}
	if input.DownloadAllowed != nil {
		group.DownloadAllowed = *input.DownloadAllowed
	}
	if input.DownloadTranscodeAllowed != nil {
		group.DownloadTranscodeAllowed = *input.DownloadTranscodeAllowed
	}
	if input.MaxStreams != nil {
		group.MaxStreams = *input.MaxStreams
	}
	if input.MaxTranscodes != nil {
		group.MaxTranscodes = *input.MaxTranscodes
	}
	if input.GroupMaxStreams != nil {
		group.GroupMaxStreams = *input.GroupMaxStreams
	}
	if input.GroupMaxTranscodes != nil {
		group.GroupMaxTranscodes = *input.GroupMaxTranscodes
	}
	if err := access.ValidateGroupStreamPoolLimits(group.MaxStreams, group.MaxTranscodes, group.GroupMaxStreams, group.GroupMaxTranscodes); err != nil {
		return nil, err
	}
	if input.AllowedPermissions != nil {
		group.AllowedPermissions = slices.Clone(*input.AllowedPermissions)
	}
	if input.RequestsAllowed != nil {
		group.RequestsAllowed = *input.RequestsAllowed
	}
	if input.IsDefault != nil {
		if *input.IsDefault {
			s.clearDefault()
		} else if group.IsDefault {
			return nil, access.ErrDefaultGroupRequired
		}
		group.IsDefault = *input.IsDefault
	}
	group.UpdatedAt = time.Unix(2, 0).UTC()
	s.groups[id] = group
	return &group, nil
}

func (s *accessGroupHandlerTestStore) Delete(_ context.Context, id int64) error {
	group, ok := s.groups[id]
	if !ok {
		return access.ErrGroupNotFound
	}
	if group.IsDefault {
		return access.ErrDefaultGroupRequired
	}
	delete(s.groups, id)
	return nil
}

func (s *accessGroupHandlerTestStore) clearDefault() {
	for id, group := range s.groups {
		group.IsDefault = false
		s.groups[id] = group
	}
}

func TestNormalizeAdminGroupInput_StreamPoolInvariants(t *testing.T) {
	intPtr := func(v int) *int { return &v }
	if err := normalizeAdminGroupInput(&access.UpdateGroupInput{MaxStreams: intPtr(0), GroupMaxStreams: intPtr(2)}); err != nil {
		t.Fatalf("unlimited per-account under group pool should be valid, got %v", err)
	}
	if err := normalizeAdminGroupInput(&access.UpdateGroupInput{MaxStreams: intPtr(2), GroupMaxStreams: intPtr(2)}); err != nil {
		t.Fatalf("equal per-account and group pool should be valid, got %v", err)
	}
	if err := normalizeAdminGroupInput(&access.UpdateGroupInput{MaxStreams: intPtr(3), GroupMaxStreams: intPtr(2)}); !errors.Is(err, access.ErrGroupInvalidStreamPool) || !errors.Is(err, ErrInvalidAccessGroup) {
		t.Fatalf("max_streams > group_max_streams err = %v, want ErrInvalidAccessGroup + ErrGroupInvalidStreamPool", err)
	}
	if err := normalizeAdminGroupInput(&access.UpdateGroupInput{MaxTranscodes: intPtr(3), GroupMaxTranscodes: intPtr(1)}); !errors.Is(err, access.ErrGroupInvalidStreamPool) || !errors.Is(err, ErrInvalidAccessGroup) {
		t.Fatalf("max_transcodes > group_max_transcodes err = %v, want ErrInvalidAccessGroup + ErrGroupInvalidStreamPool", err)
	}
}

func TestSessionStartErrorV3_GroupStreamPools(t *testing.T) {
	groupStreams := sessionStartErrorV3(playback.ErrGroupTooManyStreams)
	if groupStreams.reason != "stream_limit_reached" || !groupStreams.retryable {
		t.Fatalf("group streams terminal = %+v, want retryable stream_limit_reached", groupStreams)
	}
	if !strings.Contains(groupStreams.message, "access group") {
		t.Fatalf("group streams message = %q, want access group wording", groupStreams.message)
	}

	groupTranscodes := sessionStartErrorV3(playback.ErrGroupTooManyTranscodes)
	if groupTranscodes.reason != transcodeLimitReachedReasonV3 || !groupTranscodes.retryable {
		t.Fatalf("group transcodes terminal = %+v, want retryable transcode_limit_reached", groupTranscodes)
	}
	if !strings.Contains(groupTranscodes.message, "access group") {
		t.Fatalf("group transcodes message = %q, want access group wording", groupTranscodes.message)
	}

	userStreams := sessionStartErrorV3(playback.ErrTooManyStreams)
	if userStreams.message == groupStreams.message {
		t.Fatalf("expected distinct messages for user vs group stream limits, both = %q", userStreams.message)
	}
}
