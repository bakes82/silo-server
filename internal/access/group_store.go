package access

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Silo-Server/silo-server/internal/auditmutation"
	"github.com/Silo-Server/silo-server/internal/models"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Group is an access group with its admin-facing member count.
type Group struct {
	ID                         int64
	ParentGroupID              *int64
	Revision                   int64
	Name                       string
	Description                string
	LibraryIDs                 []int
	MaxPlaybackQuality         string
	DownloadAllowed            bool
	DownloadTranscodeAllowed   bool
	TranscodeAllowed           bool
	AudioTranscodeAllowed      bool
	MaxStreams                 int
	MaxTranscodes              int
	GroupMaxStreams            int
	GroupMaxTranscodes         int
	StreamPriority             int
	GroupEvictionPolicy        string
	GroupEvictPausedFirst      bool
	MaxRemoteStreamBitrateKbps int
	MaxLocalStreamBitrateKbps  int
	MaxProfiles                int
	AllowedPermissions         []string
	RequestsAllowed            bool
	IsDefault                  bool
	MemberCount                int
	CreatedAt                  time.Time
	UpdatedAt                  time.Time
}

// Policy returns the group's policy layer as consumed by ApplyGroupPolicy.
func (g Group) Policy() GroupPolicy {
	var parentID *int64
	if g.ParentGroupID != nil {
		id := *g.ParentGroupID
		parentID = &id
	}
	return GroupPolicy{
		ID:                         g.ID,
		ParentGroupID:              parentID,
		LibraryIDs:                 cloneInts(g.LibraryIDs),
		MaxPlaybackQuality:         g.MaxPlaybackQuality,
		DownloadAllowed:            g.DownloadAllowed,
		DownloadTranscodeAllowed:   g.DownloadTranscodeAllowed,
		TranscodeAllowed:           g.TranscodeAllowed,
		AudioTranscodeAllowed:      g.AudioTranscodeAllowed,
		MaxStreams:                 g.MaxStreams,
		MaxTranscodes:              g.MaxTranscodes,
		GroupMaxStreams:            g.GroupMaxStreams,
		GroupMaxTranscodes:         g.GroupMaxTranscodes,
		StreamPriority:             g.StreamPriority,
		GroupEvictionPolicy:        normalizeGroupEvictionOrNone(g.GroupEvictionPolicy),
		GroupEvictPausedFirst:      g.GroupEvictPausedFirst,
		MaxRemoteStreamBitrateKbps: g.MaxRemoteStreamBitrateKbps,
		MaxLocalStreamBitrateKbps:  g.MaxLocalStreamBitrateKbps,
		MaxProfiles:                g.MaxProfiles,
		AllowedPermissions:         cloneStrings(g.AllowedPermissions),
		RequestsAllowed:            g.RequestsAllowed,
	}
}

// CreateGroupInput contains the required fields for creating an access group.
type CreateGroupInput struct {
	ParentGroupID              *int64
	Name                       string
	Description                string
	LibraryIDs                 []int
	MaxPlaybackQuality         string
	DownloadAllowed            bool
	DownloadTranscodeAllowed   bool
	TranscodeAllowed           bool
	AudioTranscodeAllowed      bool
	MaxStreams                 int
	MaxTranscodes              int
	GroupMaxStreams            int
	GroupMaxTranscodes         int
	StreamPriority             int
	GroupEvictionPolicy        string
	GroupEvictPausedFirst      *bool // nil defaults to true
	MaxRemoteStreamBitrateKbps int
	MaxLocalStreamBitrateKbps  int
	MaxProfiles                int // 0 = DefaultMaxProfiles
	AllowedPermissions         []string
	RequestsAllowed            bool
	IsDefault                  bool
}

// UpdateGroupInput contains optional fields for updating an access group.
type UpdateGroupInput struct {
	ParentGroupID              models.Optional[int64]
	Name                       *string
	Description                *string
	LibraryIDs                 *[]int
	MaxPlaybackQuality         *string
	DownloadAllowed            *bool
	DownloadTranscodeAllowed   *bool
	TranscodeAllowed           *bool
	AudioTranscodeAllowed      *bool
	MaxStreams                 *int
	MaxTranscodes              *int
	GroupMaxStreams            *int
	GroupMaxTranscodes         *int
	StreamPriority             *int
	GroupEvictionPolicy        *string
	GroupEvictPausedFirst      *bool
	MaxRemoteStreamBitrateKbps *int
	MaxLocalStreamBitrateKbps  *int
	MaxProfiles                *int
	AllowedPermissions         *[]string
	RequestsAllowed            *bool
	IsDefault                  *bool
}

var (
	// ErrGroupNotFound reports that an access group does not exist.
	ErrGroupNotFound = errors.New("access group not found")
	// ErrGroupDuplicate reports a unique-name conflict.
	ErrGroupDuplicate = errors.New("access group already exists")
	// ErrDefaultGroupRequired reports an operation that would leave the server
	// without a default access group. New non-admin users are assigned to the
	// default group at creation, so losing it would create them ungrouped and
	// uncapped (the legacy per-user column defaults were retired).
	ErrDefaultGroupRequired = errors.New("a default access group is required")
	// ErrGroupInvalidStreamPool reports a per-account stream or transcode cap
	// that exceeds the access group's shared pool cap.
	ErrGroupInvalidStreamPool = errors.New("per-account stream or transcode limit cannot exceed access group pool limit")
)

// ValidateGroupStreamPoolLimits ensures positive per-account stream/transcode
// caps do not exceed positive group-wide pool caps. A zero per-account cap
// remains valid because 0 means "no per-account cap beyond the group pool".
func ValidateGroupStreamPoolLimits(maxStreams, maxTranscodes, groupMaxStreams, groupMaxTranscodes int) error {
	if groupMaxStreams > 0 && maxStreams > groupMaxStreams {
		return ErrGroupInvalidStreamPool
	}
	if groupMaxTranscodes > 0 && maxTranscodes > groupMaxTranscodes {
		return ErrGroupInvalidStreamPool
	}
	return nil
}

// GroupStore persists access groups in Postgres.
type GroupStore struct {
	pool *pgxpool.Pool
}

// NewGroupStore creates a Postgres-backed access-group store.
func NewGroupStore(pool *pgxpool.Pool) *GroupStore {
	return &GroupStore{pool: pool}
}

const accessGroupSelectColumns = `g.id, g.parent_group_id, g.name, g.description, g.library_ids, g.max_playback_quality,
	g.download_allowed, g.download_transcode_allowed, g.transcode_allowed, g.audio_transcode_allowed,
	g.max_streams, g.max_transcodes, g.group_max_streams, g.group_max_transcodes,
	g.stream_priority, g.group_eviction_policy, g.group_evict_paused_first,
	g.max_remote_stream_bitrate_kbps, g.max_local_stream_bitrate_kbps,
	g.max_profiles, g.allowed_permissions, g.requests_allowed, g.is_default, g.created_at, g.updated_at, g.configuration_revision`

type groupScanner interface {
	Scan(dest ...any) error
}

func scanGroup(row groupScanner) (*Group, error) {
	var g Group
	if err := row.Scan(
		&g.ID,
		&g.ParentGroupID,
		&g.Name,
		&g.Description,
		&g.LibraryIDs,
		&g.MaxPlaybackQuality,
		&g.DownloadAllowed,
		&g.DownloadTranscodeAllowed,
		&g.TranscodeAllowed,
		&g.AudioTranscodeAllowed,
		&g.MaxStreams,
		&g.MaxTranscodes,
		&g.GroupMaxStreams,
		&g.GroupMaxTranscodes,
		&g.StreamPriority,
		&g.GroupEvictionPolicy,
		&g.GroupEvictPausedFirst,
		&g.MaxRemoteStreamBitrateKbps,
		&g.MaxLocalStreamBitrateKbps,
		&g.MaxProfiles,
		&g.AllowedPermissions,
		&g.RequestsAllowed,
		&g.IsDefault,
		&g.CreatedAt,
		&g.UpdatedAt,
		&g.Revision,
		&g.MemberCount,
	); err != nil {
		return nil, err
	}
	g.GroupEvictionPolicy = normalizeGroupEvictionOrNone(g.GroupEvictionPolicy)
	return &g, nil
}

// List returns all access groups with member counts.
func (s *GroupStore) List(ctx context.Context) ([]Group, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+accessGroupSelectColumns+`, COUNT(u.id)::int AS member_count
		FROM access_groups g
		LEFT JOIN users u ON u.access_group_id = g.id
		GROUP BY g.id
		ORDER BY lower(g.name), g.id`)
	if err != nil {
		return nil, fmt.Errorf("listing access groups: %w", err)
	}
	defer rows.Close()

	groups := []Group{}
	for rows.Next() {
		group, err := scanGroup(rows)
		if err != nil {
			return nil, fmt.Errorf("scanning access group: %w", err)
		}
		groups = append(groups, *group)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating access groups: %w", err)
	}
	return groups, nil
}

// Get returns one access group with its member count.
func (s *GroupStore) Get(ctx context.Context, id int64) (*Group, error) {
	group, err := scanGroup(s.pool.QueryRow(ctx, `
		SELECT `+accessGroupSelectColumns+`, COUNT(u.id)::int AS member_count
		FROM access_groups g
		LEFT JOIN users u ON u.access_group_id = g.id
		WHERE g.id = $1
		GROUP BY g.id`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrGroupNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("loading access group: %w", err)
	}
	return group, nil
}

// Create inserts a new access group.
func (s *GroupStore) Create(ctx context.Context, input CreateGroupInput) (*Group, error) {
	name := strings.TrimSpace(input.Name)
	if name == "" {
		return nil, fmt.Errorf("access group name is required")
	}
	if input.StreamPriority < 0 {
		return nil, fmt.Errorf("stream priority must be non-negative")
	}
	evictionPolicy, ok := NormalizeGroupEvictionPolicy(input.GroupEvictionPolicy)
	if !ok {
		return nil, ErrGroupInvalidEvictionPolicy
	}
	evictPausedFirst := true
	if input.GroupEvictPausedFirst != nil {
		evictPausedFirst = *input.GroupEvictPausedFirst
	}
	if err := ValidateGroupStreamPoolLimits(input.MaxStreams, input.MaxTranscodes, input.GroupMaxStreams, input.GroupMaxTranscodes); err != nil {
		return nil, err
	}
	maxProfiles := input.MaxProfiles
	if maxProfiles == 0 {
		maxProfiles = DefaultMaxProfiles
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("beginning access group create: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockGroupWriters(ctx, tx); err != nil {
		return nil, err
	}
	candidate := GroupPolicy{
		ParentGroupID:              input.ParentGroupID,
		LibraryIDs:                 input.LibraryIDs,
		MaxPlaybackQuality:         NormalizePlaybackQuality(input.MaxPlaybackQuality),
		DownloadAllowed:            input.DownloadAllowed,
		DownloadTranscodeAllowed:   input.DownloadTranscodeAllowed,
		TranscodeAllowed:           input.TranscodeAllowed,
		AudioTranscodeAllowed:      input.AudioTranscodeAllowed,
		MaxStreams:                 input.MaxStreams,
		MaxTranscodes:              input.MaxTranscodes,
		GroupMaxStreams:            input.GroupMaxStreams,
		GroupMaxTranscodes:         input.GroupMaxTranscodes,
		StreamPriority:             input.StreamPriority,
		GroupEvictionPolicy:        evictionPolicy,
		GroupEvictPausedFirst:      evictPausedFirst,
		MaxRemoteStreamBitrateKbps: input.MaxRemoteStreamBitrateKbps,
		MaxLocalStreamBitrateKbps:  input.MaxLocalStreamBitrateKbps,
		MaxProfiles:                maxProfiles,
		AllowedPermissions:         input.AllowedPermissions,
		RequestsAllowed:            input.RequestsAllowed,
	}
	if err := validateGroupHierarchyInTx(ctx, tx, 0, input.IsDefault, candidate); err != nil {
		return nil, err
	}
	var defaultAudits []*auditmutation.Entry
	if input.IsDefault {
		defaultAudits, err = clearPreviousDefaults(ctx, tx, 0, 201)
		if err != nil {
			return nil, err
		}
	}

	var id int64
	err = tx.QueryRow(ctx, `
		INSERT INTO access_groups (
			parent_group_id, name, description, library_ids, max_playback_quality,
			download_allowed, download_transcode_allowed, transcode_allowed, audio_transcode_allowed,
			max_streams, max_transcodes, group_max_streams, group_max_transcodes,
			stream_priority, group_eviction_policy, group_evict_paused_first,
			max_remote_stream_bitrate_kbps, max_local_stream_bitrate_kbps,
			max_profiles, allowed_permissions, requests_allowed, is_default
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)
		RETURNING id`,
		input.ParentGroupID,
		name,
		input.Description,
		input.LibraryIDs,
		NormalizePlaybackQuality(input.MaxPlaybackQuality),
		input.DownloadAllowed,
		input.DownloadTranscodeAllowed,
		input.TranscodeAllowed,
		input.AudioTranscodeAllowed,
		input.MaxStreams,
		input.MaxTranscodes,
		input.GroupMaxStreams,
		input.GroupMaxTranscodes,
		input.StreamPriority,
		evictionPolicy,
		evictPausedFirst,
		input.MaxRemoteStreamBitrateKbps,
		input.MaxLocalStreamBitrateKbps,
		maxProfiles,
		input.AllowedPermissions,
		input.RequestsAllowed,
		input.IsDefault,
	).Scan(&id)
	if err != nil {
		if isGroupDuplicate(err) {
			return nil, ErrGroupDuplicate
		}
		return nil, fmt.Errorf("creating access group: %w", err)
	}
	created, err := ReadGroupInTransaction(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	audit, err := recordGroupMutation(ctx, tx, nil, created)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("committing access group create: %w", err)
	}
	auditmutation.CommitMutation(ctx, audit)
	for _, entry := range defaultAudits {
		auditmutation.CommitMutation(ctx, entry)
	}
	return created, nil
}

// Update modifies an access group. Setting IsDefault true clears the previous
// default, and changing max_playback_quality bumps member access-policy
// revisions in the same transaction. The current default cannot be demoted
// directly (which would leave no default) — promote another group instead.
func (s *GroupStore) Update(ctx context.Context, id int64, input UpdateGroupInput) (*Group, error) {
	return s.UpdateConditional(ctx, id, input, GroupPrecondition{Any: true})
}

func (s *GroupStore) UpdateConditional(ctx context.Context, id int64, input UpdateGroupInput, guard GroupPrecondition) (*Group, error) {
	if !guard.valid() {
		return nil, ErrGroupInvalidPrecondition
	}
	sets := []string{}
	args := []any{}
	arg := 1

	if input.ParentGroupID.Set {
		sets = append(sets, fmt.Sprintf("parent_group_id = $%d", arg))
		args = append(args, input.ParentGroupID.Value)
		arg++
	}
	if input.Name != nil {
		sets = append(sets, fmt.Sprintf("name = $%d", arg))
		args = append(args, strings.TrimSpace(*input.Name))
		arg++
	}
	if input.Description != nil {
		sets = append(sets, fmt.Sprintf("description = $%d", arg))
		args = append(args, *input.Description)
		arg++
	}
	if input.LibraryIDs != nil {
		sets = append(sets, fmt.Sprintf("library_ids = $%d", arg))
		args = append(args, *input.LibraryIDs)
		arg++
	}
	if input.MaxPlaybackQuality != nil {
		normalized := NormalizePlaybackQuality(*input.MaxPlaybackQuality)
		sets = append(sets, fmt.Sprintf("max_playback_quality = $%d", arg))
		args = append(args, normalized)
		arg++
	}
	if input.DownloadAllowed != nil {
		sets = append(sets, fmt.Sprintf("download_allowed = $%d", arg))
		args = append(args, *input.DownloadAllowed)
		arg++
	}
	if input.DownloadTranscodeAllowed != nil {
		sets = append(sets, fmt.Sprintf("download_transcode_allowed = $%d", arg))
		args = append(args, *input.DownloadTranscodeAllowed)
		arg++
	}
	if input.TranscodeAllowed != nil {
		sets = append(sets, fmt.Sprintf("transcode_allowed = $%d", arg))
		args = append(args, *input.TranscodeAllowed)
		arg++
	}
	if input.AudioTranscodeAllowed != nil {
		sets = append(sets, fmt.Sprintf("audio_transcode_allowed = $%d", arg))
		args = append(args, *input.AudioTranscodeAllowed)
		arg++
	}
	if input.MaxStreams != nil {
		sets = append(sets, fmt.Sprintf("max_streams = $%d", arg))
		args = append(args, *input.MaxStreams)
		arg++
	}
	if input.MaxTranscodes != nil {
		sets = append(sets, fmt.Sprintf("max_transcodes = $%d", arg))
		args = append(args, *input.MaxTranscodes)
		arg++
	}
	if input.GroupMaxStreams != nil {
		sets = append(sets, fmt.Sprintf("group_max_streams = $%d", arg))
		args = append(args, *input.GroupMaxStreams)
		arg++
	}
	if input.GroupMaxTranscodes != nil {
		sets = append(sets, fmt.Sprintf("group_max_transcodes = $%d", arg))
		args = append(args, *input.GroupMaxTranscodes)
		arg++
	}
	if input.StreamPriority != nil {
		if *input.StreamPriority < 0 {
			return nil, fmt.Errorf("stream priority must be non-negative")
		}
		sets = append(sets, fmt.Sprintf("stream_priority = $%d", arg))
		args = append(args, *input.StreamPriority)
		arg++
	}
	if input.GroupEvictionPolicy != nil {
		evictionPolicy, ok := NormalizeGroupEvictionPolicy(*input.GroupEvictionPolicy)
		if !ok {
			return nil, ErrGroupInvalidEvictionPolicy
		}
		sets = append(sets, fmt.Sprintf("group_eviction_policy = $%d", arg))
		args = append(args, evictionPolicy)
		arg++
	}
	if input.GroupEvictPausedFirst != nil {
		sets = append(sets, fmt.Sprintf("group_evict_paused_first = $%d", arg))
		args = append(args, *input.GroupEvictPausedFirst)
		arg++
	}
	if input.MaxRemoteStreamBitrateKbps != nil {
		sets = append(sets, fmt.Sprintf("max_remote_stream_bitrate_kbps = $%d", arg))
		args = append(args, *input.MaxRemoteStreamBitrateKbps)
		arg++
	}
	if input.MaxLocalStreamBitrateKbps != nil {
		sets = append(sets, fmt.Sprintf("max_local_stream_bitrate_kbps = $%d", arg))
		args = append(args, *input.MaxLocalStreamBitrateKbps)
		arg++
	}
	if input.MaxProfiles != nil {
		sets = append(sets, fmt.Sprintf("max_profiles = $%d", arg))
		args = append(args, *input.MaxProfiles)
		arg++
	}
	if input.AllowedPermissions != nil {
		sets = append(sets, fmt.Sprintf("allowed_permissions = $%d", arg))
		args = append(args, *input.AllowedPermissions)
		arg++
	}
	if input.RequestsAllowed != nil {
		sets = append(sets, fmt.Sprintf("requests_allowed = $%d", arg))
		args = append(args, *input.RequestsAllowed)
		arg++
	}
	if input.IsDefault != nil {
		sets = append(sets, fmt.Sprintf("is_default = $%d", arg))
		args = append(args, *input.IsDefault)
		arg++
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("beginning access group update: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockGroupWriters(ctx, tx); err != nil {
		return nil, err
	}
	currentGroup, err := lockGroup(ctx, tx, id, guard)
	if err != nil {
		return nil, err
	}
	if len(sets) == 0 {
		return currentGroup, nil
	}
	next := currentGroup.Policy()
	nextIsDefault := currentGroup.IsDefault
	if input.ParentGroupID.Set {
		next.ParentGroupID = input.ParentGroupID.Value
	}
	if input.LibraryIDs != nil {
		next.LibraryIDs = *input.LibraryIDs
	}
	if input.MaxPlaybackQuality != nil {
		next.MaxPlaybackQuality = NormalizePlaybackQuality(*input.MaxPlaybackQuality)
	}
	if input.DownloadAllowed != nil {
		next.DownloadAllowed = *input.DownloadAllowed
	}
	if input.DownloadTranscodeAllowed != nil {
		next.DownloadTranscodeAllowed = *input.DownloadTranscodeAllowed
	}
	if input.TranscodeAllowed != nil {
		next.TranscodeAllowed = *input.TranscodeAllowed
	}
	if input.AudioTranscodeAllowed != nil {
		next.AudioTranscodeAllowed = *input.AudioTranscodeAllowed
	}
	if input.MaxStreams != nil {
		next.MaxStreams = *input.MaxStreams
	}
	if input.MaxTranscodes != nil {
		next.MaxTranscodes = *input.MaxTranscodes
	}
	if input.GroupMaxStreams != nil {
		next.GroupMaxStreams = *input.GroupMaxStreams
	}
	if input.GroupMaxTranscodes != nil {
		next.GroupMaxTranscodes = *input.GroupMaxTranscodes
	}
	if input.StreamPriority != nil {
		next.StreamPriority = *input.StreamPriority
	}
	if input.GroupEvictionPolicy != nil {
		next.GroupEvictionPolicy = normalizeGroupEvictionOrNone(*input.GroupEvictionPolicy)
	}
	if input.GroupEvictPausedFirst != nil {
		next.GroupEvictPausedFirst = *input.GroupEvictPausedFirst
	}
	if input.MaxRemoteStreamBitrateKbps != nil {
		next.MaxRemoteStreamBitrateKbps = *input.MaxRemoteStreamBitrateKbps
	}
	if input.MaxLocalStreamBitrateKbps != nil {
		next.MaxLocalStreamBitrateKbps = *input.MaxLocalStreamBitrateKbps
	}
	if input.MaxProfiles != nil {
		next.MaxProfiles = *input.MaxProfiles
	}
	if input.AllowedPermissions != nil {
		next.AllowedPermissions = *input.AllowedPermissions
	}
	if input.RequestsAllowed != nil {
		next.RequestsAllowed = *input.RequestsAllowed
	}
	if input.IsDefault != nil {
		nextIsDefault = *input.IsDefault
	}
	if guard.RequireChildGroup && next.ParentGroupID == nil {
		return nil, ErrGroupChildRequired
	}
	if err := ValidateGroupStreamPoolLimits(next.MaxStreams, next.MaxTranscodes, next.GroupMaxStreams, next.GroupMaxTranscodes); err != nil {
		return nil, err
	}
	if err := validateGroupHierarchyInTx(ctx, tx, id, nextIsDefault, next); err != nil {
		return nil, err
	}
	qualityChanged := (input.MaxPlaybackQuality != nil && NormalizePlaybackQuality(currentGroup.MaxPlaybackQuality) != next.MaxPlaybackQuality) || input.ParentGroupID.Set
	var defaultAudits []*auditmutation.Entry
	if input.IsDefault != nil && *input.IsDefault {
		defaultAudits, err = clearPreviousDefaults(ctx, tx, id, 200)
		if err != nil {
			return nil, err
		}
	}
	if input.IsDefault != nil && !*input.IsDefault && currentGroup.IsDefault {
		return nil, ErrDefaultGroupRequired
	}

	sets = append(sets, "updated_at = NOW()")
	query := fmt.Sprintf("UPDATE access_groups SET %s WHERE id = $%d", strings.Join(sets, ", "), arg)
	args = append(args, id)
	tag, err := tx.Exec(ctx, query, args...)
	if err != nil {
		if isGroupDuplicate(err) {
			return nil, ErrGroupDuplicate
		}
		return nil, fmt.Errorf("updating access group: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrGroupNotFound
	}
	if qualityChanged {
		if _, err := tx.Exec(ctx, `
			UPDATE users
			SET access_policy_revision = access_policy_revision + 1
			WHERE access_group_id = $1 OR access_group_id IN (SELECT id FROM access_groups WHERE parent_group_id = $1)`, id); err != nil {
			return nil, fmt.Errorf("bumping access group member revisions: %w", err)
		}
	}
	updated, err := ReadGroupInTransaction(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	audit, err := recordGroupMutation(ctx, tx, currentGroup, updated)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("committing access group update: %w", err)
	}
	auditmutation.CommitMutation(ctx, audit)
	for _, entry := range defaultAudits {
		auditmutation.CommitMutation(ctx, entry)
	}
	return updated, nil
}

// Delete removes an access group. User memberships are cleared by the FK.
// The default group cannot be deleted — promote another group to default
// first — so new-user creation always finds a governing group.
func (s *GroupStore) Delete(ctx context.Context, id int64) error {
	return s.DeleteConditional(ctx, id, GroupPrecondition{Any: true})
}
func (s *GroupStore) DeleteConditional(ctx context.Context, id int64, guard GroupPrecondition) error {
	if !guard.valid() {
		return ErrGroupInvalidPrecondition
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if err = lockGroupWriters(ctx, tx); err != nil {
		return err
	}
	row, err := lockGroup(ctx, tx, id, guard)
	if err != nil {
		return err
	}
	if row.IsDefault {
		return ErrDefaultGroupRequired
	}
	if err = refuseSignInMappedGroup(ctx, tx, id); err != nil {
		return err
	}
	if err = refuseGroupWithChildren(ctx, tx, id); err != nil {
		return err
	}
	if err = disableInviteCodesForGroup(ctx, tx, id); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM access_groups WHERE id=$1`, id); err != nil {
		return err
	}
	audit, err := recordGroupMutation(ctx, tx, row, nil)
	if err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	auditmutation.CommitMutation(ctx, audit)
	return nil
}

// DeleteMovingMembers deletes a group as DeleteConditional does, but first
// moves its members into the default group in the same transaction, so a
// regular account never falls back to having no group. Each moved account's
// access_policy_revision is bumped, as for other group changes; members stay
// signed in and pick up the default group's policy on their next request. If
// no default group exists the members are left to the foreign key, as
// DeleteConditional does.
func (s *GroupStore) DeleteMovingMembers(ctx context.Context, id int64, guard GroupPrecondition) error {
	if !guard.valid() {
		return ErrGroupInvalidPrecondition
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("beginning access group delete: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if err = lockGroupWriters(ctx, tx); err != nil {
		return err
	}
	row, err := lockGroup(ctx, tx, id, guard)
	if err != nil {
		return err
	}
	if row.IsDefault {
		return ErrDefaultGroupRequired
	}
	if err = refuseSignInMappedGroup(ctx, tx, id); err != nil {
		return err
	}
	if err = refuseGroupWithChildren(ctx, tx, id); err != nil {
		return err
	}
	if err = disableInviteCodesForGroup(ctx, tx, id); err != nil {
		return err
	}
	memberAudits, err := moveGroupMembersToDefault(ctx, tx, id)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM access_groups WHERE id=$1`, id); err != nil {
		return err
	}
	audit, err := recordGroupMutation(ctx, tx, row, nil)
	if err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	auditmutation.CommitMutation(ctx, audit)
	for _, entry := range memberAudits {
		auditmutation.CommitMutation(ctx, entry)
	}
	return nil
}

// moveGroupMembersToDefault reassigns every member of group id to the default
// group. It moves none when there is no default group other than id.
func moveGroupMembersToDefault(ctx context.Context, tx pgx.Tx, id int64) ([]*auditmutation.Entry, error) {
	var defaultID int64
	err := tx.QueryRow(ctx, `SELECT id FROM access_groups WHERE is_default AND id <> $1`, id).Scan(&defaultID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `UPDATE users SET access_group_id=$1,access_policy_revision=access_policy_revision+1 WHERE access_group_id=$2 RETURNING id`, defaultID, id)
	if err != nil {
		return nil, err
	}
	var members []int
	for rows.Next() {
		var member int
		if err = rows.Scan(&member); err != nil {
			rows.Close()
			return nil, err
		}
		members = append(members, member)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	targets := make([]string, len(members))
	for i, member := range members {
		targets[i] = fmt.Sprint(member)
	}
	return auditmutation.RecordMutations(ctx, tx, "user.updated", "user", targets, 204,
		auditmutation.Changes(map[string]any{"access_group_id": id}, map[string]any{"access_group_id": defaultID}))
}

// ErrGroupUsedBySignIn reports a delete of an access group a sign-in
// provider's group mapping assigns, as a rule's target or its fallback group.
var ErrGroupUsedBySignIn = errors.New("access group is used by a sign-in provider's group mapping")

// GroupUsedBySignInError names the plugins whose group mappings use the
// group. It matches ErrGroupUsedBySignIn.
type GroupUsedBySignInError struct {
	PluginIDs []string
}

func (e *GroupUsedBySignInError) Error() string {
	return ErrGroupUsedBySignIn.Error() + ": " + strings.Join(e.PluginIDs, ", ")
}

func (e *GroupUsedBySignInError) Unwrap() error { return ErrGroupUsedBySignIn }

// refuseSignInMappedGroup refuses deleting group id while a sign-in
// provider's group mapping uses it: its accounts would lose the group the
// mapping places them in. The foreign keys refuse it too; this names the
// provider first.
func refuseSignInMappedGroup(ctx context.Context, tx pgx.Tx, id int64) error {
	rows, err := tx.Query(ctx, `SELECT DISTINCT p.plugin_id FROM plugin_auth_group_mappings m
		JOIN plugin_installations p ON p.id = m.plugin_installation_id
		WHERE m.fallback_access_group_id = $1
			OR EXISTS (SELECT 1 FROM plugin_auth_group_rules r WHERE r.plugin_installation_id = m.plugin_installation_id AND r.access_group_id = $1)
		ORDER BY p.plugin_id`, id)
	if err != nil {
		return fmt.Errorf("checking sign-in group mappings: %w", err)
	}
	plugins, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("checking sign-in group mappings: %w", err)
	}
	if len(plugins) > 0 {
		return &GroupUsedBySignInError{PluginIDs: plugins}
	}
	return nil
}

// MemberIDs lists the accounts in access group id.
func (s *GroupStore) MemberIDs(ctx context.Context, id int64) ([]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM users WHERE access_group_id = $1 ORDER BY id`, id)
	if err != nil {
		return nil, fmt.Errorf("listing access group %d members: %w", id, err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		return nil, fmt.Errorf("listing access group %d members: %w", id, err)
	}
	return ids, nil
}

// GetPolicyForUser returns the access-group policy for a user, or nil when
// the user has no group.
func (s *GroupStore) GetPolicyForUser(ctx context.Context, userID int) (*GroupPolicy, error) {
	if s == nil || s.pool == nil {
		// A nil store wrapped in the provider interface (DB-less wiring) means
		// "no access groups", not a failure.
		return nil, nil
	}
	return groupPolicyForUser(ctx, s.pool, userID)
}

func isGroupDuplicate(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// disableInviteCodesForGroup disables any invite code bound to group id and
// clears its access_group_id before the group is deleted, so the FK's
// ON DELETE SET NULL never silently widens an active invite code to the
// server's default access group.
func disableInviteCodesForGroup(ctx context.Context, tx pgx.Tx, id int64) error {
	if _, err := tx.Exec(ctx, `UPDATE invite_codes SET enabled = false, access_group_id = NULL, updated_at = NOW() WHERE access_group_id = $1`, id); err != nil {
		return fmt.Errorf("disabling invite codes for access group %d: %w", id, err)
	}
	return nil
}

// GroupPrecondition explicitly distinguishes a current-resource wildcard from a revision.
type GroupPrecondition struct {
	Revision          int64
	Any               bool
	RequireChildGroup bool
}

func (g GroupPrecondition) valid() bool { return g.Any && g.Revision == 0 || !g.Any && g.Revision > 0 }

var ErrGroupInvalidPrecondition = errors.New("invalid access group precondition")
var ErrGroupRevisionConflict = errors.New("access group configuration changed")

// ErrGroupChildRequired reports an operation restricted to child access groups
// that targeted a top-level group or attempted to detach a child group.
var ErrGroupChildRequired = errors.New("operation is restricted to child access groups")

type GroupRevisionConflict struct{ Current *Group }

func (e *GroupRevisionConflict) Error() string { return ErrGroupRevisionConflict.Error() }
func (e *GroupRevisionConflict) Unwrap() error { return ErrGroupRevisionConflict }

// Serialize the small administrator-maintained configuration set before row
// locks. Default promotion edits a sibling, so target-first locks can deadlock.
func lockGroupWriters(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `LOCK TABLE access_groups IN SHARE ROW EXCLUSIVE MODE`)
	return err
}

// ReadGroupInTransaction reads group configuration using the caller's existing transaction.
// Callers coordinating user assignment must acquire their group lock before user locks.
func ReadGroupInTransaction(ctx context.Context, tx pgx.Tx, id int64) (*Group, error) {
	g, err := scanGroup(tx.QueryRow(ctx, `SELECT `+accessGroupSelectColumns+`,(SELECT count(*)::int FROM users u WHERE u.access_group_id=g.id) FROM access_groups g WHERE g.id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrGroupNotFound
	}
	return g, err
}
func lockGroup(ctx context.Context, tx pgx.Tx, id int64, guard GroupPrecondition) (*Group, error) {
	if _, err := tx.Exec(ctx, `SELECT id FROM access_groups WHERE id=$1 FOR UPDATE`, id); err != nil {
		return nil, err
	}
	g, err := ReadGroupInTransaction(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if guard.RequireChildGroup && g.ParentGroupID == nil {
		return nil, ErrGroupChildRequired
	}
	if !guard.Any && guard.Revision != g.Revision {
		return nil, &GroupRevisionConflict{Current: g}
	}
	return g, nil
}

type GroupPageKey struct{ ID int64 }

func (s *GroupStore) ListPage(ctx context.Context, after *GroupPageKey, limit int) ([]Group, bool, error) {
	if limit < 1 {
		limit = 50
	}
	limit = min(limit, 200)
	var id int64
	if after != nil {
		id = after.ID
	}
	rows, err := s.pool.Query(ctx, `SELECT `+accessGroupSelectColumns+`,(SELECT count(*)::int FROM users u WHERE u.access_group_id=g.id) FROM access_groups g WHERE g.id>$1 ORDER BY g.id LIMIT $2`, id, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []Group{}
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, *g)
	}
	if err = rows.Err(); err != nil {
		return nil, false, err
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, nil
}
