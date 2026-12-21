package access

import "context"

// GroupMembership identifies the pool to which a playing account belongs now.
type GroupMembership struct {
	AccessGroupID       int64
	ParentAccessGroupID int64
	StreamPriority      int
}

// Memberships reads all playing accounts together. Admins and ungrouped
// accounts do not occupy a shared group pool.
func (s *GroupStore) Memberships(ctx context.Context, ids []int) (map[int]GroupMembership, error) {
	rows, err := s.pool.Query(ctx, `SELECT u.id,
 CASE WHEN u.role = 'admin' THEN 0 ELSE COALESCE(u.access_group_id, 0) END,
 CASE WHEN u.role = 'admin' THEN 0 ELSE COALESCE(g.parent_group_id, 0) END,
 COALESCE(u.stream_priority, g.stream_priority, 0)
 FROM users u LEFT JOIN access_groups g ON g.id = u.access_group_id AND u.role <> 'admin'
 WHERE u.id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	groups := make(map[int]GroupMembership, len(ids))
	for rows.Next() {
		var id int
		var group GroupMembership
		if err := rows.Scan(&id, &group.AccessGroupID, &group.ParentAccessGroupID, &group.StreamPriority); err != nil {
			return nil, err
		}
		groups[id] = group
	}
	return groups, rows.Err()
}
