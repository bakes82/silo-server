package access

import "context"

// GroupMembership identifies the pool to which a playing account belongs now.
type GroupMembership struct {
	AccessGroupID int64
}

// Memberships reads all playing accounts together. Admins and ungrouped
// accounts do not occupy a shared group pool.
func (s *GroupStore) Memberships(ctx context.Context, ids []int) (map[int]GroupMembership, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, CASE WHEN role = 'admin' THEN 0 ELSE COALESCE(access_group_id, 0) END FROM users WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	groups := make(map[int]GroupMembership, len(ids))
	for rows.Next() {
		var id int
		var group GroupMembership
		if err := rows.Scan(&id, &group.AccessGroupID); err != nil {
			return nil, err
		}
		groups[id] = group
	}
	return groups, rows.Err()
}
