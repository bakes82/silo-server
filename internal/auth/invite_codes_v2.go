package auth

import (
	"context"
	"errors"

	"github.com/Silo-Server/silo-server/internal/models"
)

var ErrInviteCodeConflict = errors.New("invite code already exists with different configuration")

func equalInt64Ptr(a, b *int64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

// CreateNamed uses the caller's code as the unique creation identity. A retry
// never changes an existing code's configuration or replenishes its uses.
func (r *InviteCodeRepository) CreateNamed(ctx context.Context, input models.CreateInviteCodeInput) (*models.InviteCode, error) {
	if input.Code == "" || input.MaxUses <= 0 || input.CreatedBy <= 0 {
		return nil, ErrInviteCodeInvalid
	}
	if err := validateInviteCodeNote(input.Note); err != nil {
		return nil, err
	}
	if err := validateInviteCodeGroupID(input.AccessGroupID); err != nil {
		return nil, err
	}
	row, err := scanInviteCode(r.pool.QueryRow(ctx, `INSERT INTO invite_codes (code,label,note,access_group_id,max_uses,created_by) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (code) DO NOTHING RETURNING `+inviteCodeColumns, input.Code, input.Label, input.Note, input.AccessGroupID, input.MaxUses, input.CreatedBy))
	if isInviteCodeAccessGroupFKViolation(err) {
		return nil, ErrInviteCodeInvalid
	}
	if !errors.Is(err, ErrInviteCodeNotFound) {
		return row, err
	}
	row, err = r.GetByCode(ctx, input.Code)
	if err != nil {
		return nil, err
	}
	if row.CreatedBy != input.CreatedBy || row.Label != input.Label || row.Note != input.Note || !equalInt64Ptr(row.AccessGroupID, input.AccessGroupID) || row.MaxUses != input.MaxUses {
		return nil, ErrInviteCodeConflict
	}
	return row, nil
}

// ListPage uses a descending immutable ID continuation; no unbounded read is
// needed to build an administrator page.
func (r *InviteCodeRepository) ListPage(ctx context.Context, before int, limit int) ([]*models.InviteCode, bool, error) {
	limit = max(1, min(limit, 200))
	rows, err := r.pool.Query(ctx, `SELECT `+inviteCodeColumns+` FROM invite_codes WHERE ($1=0 OR id<$1) ORDER BY id DESC LIMIT $2`, before, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	codes := make([]*models.InviteCode, 0, limit+1)
	for rows.Next() {
		row, err := scanInviteCode(rows)
		if err != nil {
			return nil, false, err
		}
		codes = append(codes, row)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	more := len(codes) > limit
	if more {
		codes = codes[:limit]
	}
	return codes, more, nil
}
