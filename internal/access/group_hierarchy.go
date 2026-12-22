package access

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Group eviction policy values control how a shared access-group pool chooses
// a victim stream when all slots are occupied and a strictly higher-priority
// member starts playback.
const (
	GroupEvictionNone              = "none"
	GroupEvictionLongestRemaining  = "longest_remaining"
	GroupEvictionShortestRemaining = "shortest_remaining"
	GroupEvictionNewestStarted     = "newest_started"
	GroupEvictionOldestStarted     = "oldest_started"
)

var (
	// ErrGroupHasChildren reports an attempt to delete an access group while
	// child sub-groups still reference it as parent_group_id.
	ErrGroupHasChildren = errors.New("access group still has child sub-groups")
	// ErrGroupHierarchyDepth reports an attempt to nest access groups deeper
	// than one level (parent -> child) or attach a group to itself.
	ErrGroupHierarchyDepth = errors.New("access groups support at most one level of nesting")
	// ErrChildGroupCannotBeDefault reports an attempt to mark a child sub-group
	// as the server default access group.
	ErrChildGroupCannotBeDefault = errors.New("a child access group cannot be the default group")
	// ErrChildGroupWiderThanParent reports a child sub-group whose limits or
	// capabilities exceed its parent access group's ceiling.
	ErrChildGroupWiderThanParent = errors.New("child access group cannot grant more than its parent group")
	// ErrGroupInvalidEvictionPolicy reports an unsupported eviction policy name.
	ErrGroupInvalidEvictionPolicy = errors.New("invalid access group eviction policy")
)

// NormalizeGroupEvictionPolicy validates and normalizes a group eviction policy
// string. An empty value normalizes to GroupEvictionNone.
func NormalizeGroupEvictionPolicy(raw string) (string, bool) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return GroupEvictionNone, true
	}
	switch v {
	case GroupEvictionNone,
		GroupEvictionLongestRemaining,
		GroupEvictionShortestRemaining,
		GroupEvictionNewestStarted,
		GroupEvictionOldestStarted:
		return v, true
	default:
		return "", false
	}
}

func normalizeGroupEvictionOrNone(raw string) string {
	if v, ok := NormalizeGroupEvictionPolicy(raw); ok {
		return v
	}
	return GroupEvictionNone
}

func minPositiveCap(child, parent int) int {
	if parent <= 0 {
		return max(child, 0)
	}
	if child <= 0 || child > parent {
		return parent
	}
	return child
}

func intersectOptionalLibraries(child, parent []int) []int {
	if parent == nil {
		if child == nil {
			return nil
		}
		return sortedUniqueInts(child)
	}
	if child == nil {
		return sortedUniqueInts(parent)
	}
	allowed := make(map[int]struct{}, len(parent))
	for _, id := range parent {
		allowed[id] = struct{}{}
	}
	out := make([]int, 0, len(child))
	for _, id := range child {
		if _, ok := allowed[id]; ok {
			out = append(out, id)
		}
	}
	return sortedUniqueInts(out)
}

func intersectOptionalPermissions(child, parent []string) []string {
	if parent == nil {
		return cloneStrings(child)
	}
	if child == nil {
		return cloneStrings(parent)
	}
	return intersectStrings(child, parent)
}

func stricterPlaybackQuality(child, parent string) string {
	c := NormalizePlaybackQuality(child)
	p := NormalizePlaybackQuality(parent)
	if p == "" {
		return c
	}
	if c == "" || CompareQuality(c, p) > 0 {
		return p
	}
	return c
}

// ClampChildGroupPolicy resolves a child sub-group's policy against its parent
// access group so that tightening the parent immediately clamps every child
// member at resolution time, while recording the parent's shared pool limits
// for dual-pool admission enforcement.
func ClampChildGroupPolicy(child, parent GroupPolicy) GroupPolicy {
	parentID := parent.ID
	clamped := child
	clamped.ParentGroupID = &parentID
	clamped.LibraryIDs = intersectOptionalLibraries(child.LibraryIDs, parent.LibraryIDs)
	clamped.MaxPlaybackQuality = stricterPlaybackQuality(child.MaxPlaybackQuality, parent.MaxPlaybackQuality)
	clamped.DownloadAllowed = child.DownloadAllowed && parent.DownloadAllowed
	clamped.DownloadTranscodeAllowed = child.DownloadTranscodeAllowed && parent.DownloadTranscodeAllowed
	clamped.TranscodeAllowed = child.TranscodeAllowed && parent.TranscodeAllowed
	clamped.AudioTranscodeAllowed = child.AudioTranscodeAllowed && parent.AudioTranscodeAllowed
	clamped.MaxStreams = minPositiveCap(child.MaxStreams, parent.MaxStreams)
	clamped.MaxTranscodes = minPositiveCap(child.MaxTranscodes, parent.MaxTranscodes)
	clamped.GroupMaxStreams = minPositiveCap(child.GroupMaxStreams, parent.GroupMaxStreams)
	clamped.GroupMaxTranscodes = minPositiveCap(child.GroupMaxTranscodes, parent.GroupMaxTranscodes)
	clamped.MaxRemoteStreamBitrateKbps = minPositiveCap(child.MaxRemoteStreamBitrateKbps, parent.MaxRemoteStreamBitrateKbps)
	clamped.MaxLocalStreamBitrateKbps = minPositiveCap(child.MaxLocalStreamBitrateKbps, parent.MaxLocalStreamBitrateKbps)
	if parent.MaxProfiles > 0 && (child.MaxProfiles <= 0 || child.MaxProfiles > parent.MaxProfiles) {
		clamped.MaxProfiles = parent.MaxProfiles
	}
	clamped.AllowedPermissions = intersectOptionalPermissions(child.AllowedPermissions, parent.AllowedPermissions)
	clamped.RequestsAllowed = child.RequestsAllowed && parent.RequestsAllowed
	clamped.GroupEvictionPolicy = normalizeGroupEvictionOrNone(child.GroupEvictionPolicy)
	clamped.ParentGroupMaxStreams = max(parent.GroupMaxStreams, 0)
	clamped.ParentGroupMaxTranscodes = max(parent.GroupMaxTranscodes, 0)
	clamped.ParentGroupEvictionPolicy = normalizeGroupEvictionOrNone(parent.GroupEvictionPolicy)
	clamped.ParentGroupEvictPausedFirst = parent.GroupEvictPausedFirst
	return clamped
}

func groupPolicyAsEffectiveForCeiling(g GroupPolicy) EffectiveUserPolicy {
	// Permissions are compared only when the parent restricts them; an
	// unrestricted parent (AllowedPermissions == nil) never reports widening.
	perms := cloneStrings(g.AllowedPermissions)
	if perms == nil {
		perms = []string{"*"}
	}
	return EffectiveUserPolicy{
		LibraryIDs:                 g.LibraryIDs,
		MaxPlaybackQuality:         NormalizePlaybackQuality(g.MaxPlaybackQuality),
		DownloadAllowed:            g.DownloadAllowed,
		DownloadTranscodeAllowed:   g.DownloadTranscodeAllowed,
		TranscodeAllowed:           g.TranscodeAllowed,
		AudioTranscodeAllowed:      g.AudioTranscodeAllowed,
		MaxStreams:                 g.MaxStreams,
		MaxTranscodes:              g.MaxTranscodes,
		GroupMaxStreams:            g.GroupMaxStreams,
		GroupMaxTranscodes:         g.GroupMaxTranscodes,
		MaxRemoteStreamBitrateKbps: g.MaxRemoteStreamBitrateKbps,
		MaxLocalStreamBitrateKbps:  g.MaxLocalStreamBitrateKbps,
		MaxProfiles:                g.MaxProfiles,
		Permissions:                perms,
		RequestsAllowed:            g.RequestsAllowed,
	}
}

// ValidateChildWithinParent returns ErrChildGroupWiderThanParent if child
// grants any capability, library, quality ceiling, or concurrency cap wider
// than parent. StreamPriority and eviction settings are intra-group scheduling
// controls and are not constrained by the parent's default priority.
func ValidateChildWithinParent(child, parent GroupPolicy) error {
	childEff := groupPolicyAsEffectiveForCeiling(child)
	parentEff := groupPolicyAsEffectiveForCeiling(parent)
	if parent.AllowedPermissions == nil {
		childEff.Permissions = nil
		parentEff.Permissions = nil
	}
	widenings := WiderThan(childEff, parentEff)
	if len(widenings) > 0 {
		fields := make([]string, len(widenings))
		for i, w := range widenings {
			fields[i] = w.Field
		}
		return fmt.Errorf("%w: %s", ErrChildGroupWiderThanParent, strings.Join(fields, ", "))
	}
	return nil
}

// validateGroupHierarchyInTx validates parent_group_id depth, default status,
// and tightening-only policy invariants inside the caller's locked transaction.
func validateGroupHierarchyInTx(ctx context.Context, tx pgx.Tx, groupID int64, isDefault bool, candidate GroupPolicy) error {
	if candidate.ParentGroupID == nil {
		return nil
	}
	parentID := *candidate.ParentGroupID
	if parentID <= 0 || (groupID > 0 && parentID == groupID) {
		return ErrGroupHierarchyDepth
	}
	if isDefault {
		return ErrChildGroupCannotBeDefault
	}
	parent, err := ReadGroupInTransaction(ctx, tx, parentID)
	if err != nil {
		return err
	}
	if parent.ParentGroupID != nil {
		return ErrGroupHierarchyDepth
	}
	if groupID > 0 {
		var hasChildren bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM access_groups WHERE parent_group_id = $1)`, groupID).Scan(&hasChildren); err != nil {
			return fmt.Errorf("checking child access groups: %w", err)
		}
		if hasChildren {
			return ErrGroupHierarchyDepth
		}
	}
	return ValidateChildWithinParent(candidate, parent.Policy())
}

func refuseGroupWithChildren(ctx context.Context, tx pgx.Tx, id int64) error {
	var hasChildren bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM access_groups WHERE parent_group_id = $1)`, id).Scan(&hasChildren); err != nil {
		return fmt.Errorf("checking child access groups: %w", err)
	}
	if hasChildren {
		return ErrGroupHasChildren
	}
	return nil
}

// scanGroupPolicyWithParent scans a child/top-level access group row alongside
// an optional LEFT JOINed parent group row and clamps child policies to parent.
func scanGroupPolicyWithParent(row groupScanner) (*GroupPolicy, error) {
	var p GroupPolicy
	var parentID *int64
	var pLibIDs []int
	var pQuality *string
	var pDL, pDLT, pTC, pATC, pReq, pEvictPaused *bool
	var pMaxS, pMaxT, pGMaxS, pGMaxT, pRem, pLoc, pProf *int
	var pPerms []string
	var pEvictPolicy *string

	if err := row.Scan(
		&p.ID,
		&p.ParentGroupID,
		&p.LibraryIDs,
		&p.MaxPlaybackQuality,
		&p.DownloadAllowed,
		&p.DownloadTranscodeAllowed,
		&p.TranscodeAllowed,
		&p.AudioTranscodeAllowed,
		&p.MaxStreams,
		&p.MaxTranscodes,
		&p.GroupMaxStreams,
		&p.GroupMaxTranscodes,
		&p.StreamPriority,
		&p.GroupEvictionPolicy,
		&p.GroupEvictPausedFirst,
		&p.MaxRemoteStreamBitrateKbps,
		&p.MaxLocalStreamBitrateKbps,
		&p.MaxProfiles,
		&p.AllowedPermissions,
		&p.RequestsAllowed,
		&parentID,
		&pLibIDs,
		&pQuality,
		&pDL,
		&pDLT,
		&pTC,
		&pATC,
		&pMaxS,
		&pMaxT,
		&pGMaxS,
		&pGMaxT,
		&pEvictPolicy,
		&pEvictPaused,
		&pRem,
		&pLoc,
		&pProf,
		&pPerms,
		&pReq,
	); err != nil {
		return nil, err
	}
	p.GroupEvictionPolicy = normalizeGroupEvictionOrNone(p.GroupEvictionPolicy)
	if parentID != nil {
		parent := GroupPolicy{
			ID:                         *parentID,
			LibraryIDs:                 pLibIDs,
			MaxPlaybackQuality:         derefOrZero(pQuality),
			DownloadAllowed:            derefOrZero(pDL),
			DownloadTranscodeAllowed:   derefOrZero(pDLT),
			TranscodeAllowed:           derefOrZero(pTC),
			AudioTranscodeAllowed:      derefOrZero(pATC),
			MaxStreams:                 derefOrZero(pMaxS),
			MaxTranscodes:              derefOrZero(pMaxT),
			GroupMaxStreams:            derefOrZero(pGMaxS),
			GroupMaxTranscodes:         derefOrZero(pGMaxT),
			GroupEvictionPolicy:        normalizeGroupEvictionOrNone(derefOrZero(pEvictPolicy)),
			GroupEvictPausedFirst:      derefOrZero(pEvictPaused),
			MaxRemoteStreamBitrateKbps: derefOrZero(pRem),
			MaxLocalStreamBitrateKbps:  derefOrZero(pLoc),
			MaxProfiles:                derefOrZero(pProf),
			AllowedPermissions:         pPerms,
			RequestsAllowed:            derefOrZero(pReq),
		}
		clamped := ClampChildGroupPolicy(p, parent)
		return &clamped, nil
	}
	return &p, nil
}

func derefOrZero[T any](v *T) T {
	var zero T
	if v == nil {
		return zero
	}
	return *v
}

const groupPolicySelectWithParentColumns = `
		g.id, g.parent_group_id, g.library_ids, g.max_playback_quality, g.download_allowed,
		g.download_transcode_allowed, g.transcode_allowed, g.audio_transcode_allowed,
		g.max_streams, g.max_transcodes, g.group_max_streams, g.group_max_transcodes,
		g.stream_priority, g.group_eviction_policy, g.group_evict_paused_first,
		g.max_remote_stream_bitrate_kbps, g.max_local_stream_bitrate_kbps,
		g.max_profiles, g.allowed_permissions, g.requests_allowed,
		p.id, p.library_ids, p.max_playback_quality, p.download_allowed,
		p.download_transcode_allowed, p.transcode_allowed, p.audio_transcode_allowed,
		p.max_streams, p.max_transcodes, p.group_max_streams, p.group_max_transcodes,
		p.group_eviction_policy, p.group_evict_paused_first,
		p.max_remote_stream_bitrate_kbps, p.max_local_stream_bitrate_kbps,
		p.max_profiles, p.allowed_permissions, p.requests_allowed`

const groupPolicyForUserQuery = `
		SELECT ` + groupPolicySelectWithParentColumns + `
		FROM users u
		JOIN access_groups g ON g.id = u.access_group_id
		LEFT JOIN access_groups p ON p.id = g.parent_group_id
		WHERE u.id = $1`

// GroupPolicyInTransaction reads group authority in the caller's snapshot.
func GroupPolicyInTransaction(ctx context.Context, tx pgx.Tx, userID int) (*GroupPolicy, error) {
	return groupPolicyForUser(ctx, tx, userID)
}

func groupPolicyForUser(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, userID int) (*GroupPolicy, error) {
	return groupPolicyFromRow(db.QueryRow(ctx, groupPolicyForUserQuery, userID), userID)
}

// QueueGroupPolicy queues GetPolicyForUser's read on batch.
func QueueGroupPolicy(batch *pgx.Batch, userID int) func(pgx.BatchResults) (*GroupPolicy, error) {
	batch.Queue(groupPolicyForUserQuery, userID)
	return func(results pgx.BatchResults) (*GroupPolicy, error) {
		return groupPolicyFromRow(results.QueryRow(), userID)
	}
}

func groupPolicyFromRow(row pgx.Row, userID int) (*GroupPolicy, error) {
	policy, err := scanGroupPolicyWithParent(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("loading access group policy for user %d: %w", userID, err)
	}
	return policy, nil
}

// GroupPolicyForUser reads a user's group policy through db, a pool or a
// transaction; nil when the account has no group.
func GroupPolicyForUser(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, userID int) (*GroupPolicy, error) {
	return groupPolicyForUser(ctx, db, userID)
}

// GroupPolicyByName reads the policy of the group called name, resolving any
// 1-level parent group ceiling; nil when there is none.
func GroupPolicyByName(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, name string) (*GroupPolicy, error) {
	policy, err := scanGroupPolicyWithParent(db.QueryRow(ctx, `
		SELECT `+groupPolicySelectWithParentColumns+`
		FROM access_groups g
		LEFT JOIN access_groups p ON p.id = g.parent_group_id
		WHERE g.name = $1`, name))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("loading access group %q: %w", name, err)
	}
	return policy, nil
}
