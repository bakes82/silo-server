package playback

import "context"

// SessionGroup is the current membership used to charge a live session to a
// shared pool. Membership belongs to the account, not to the playback attempt.
type SessionGroup struct {
	AccessGroupID       int64
	ParentAccessGroupID int64
	StreamPriority      int
}

// SessionGroupProvider reads memberships together, so admission does not issue
// one database query per playing account.
type SessionGroupProvider func(context.Context, []int) (map[int]SessionGroup, error)

func (m *SessionManager) SetGroupProvider(provider SessionGroupProvider) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.groupProvider = provider
}

// refreshSessionGroups serializes reads and publication so an older lookup
// cannot overwrite a newer membership snapshot. It never holds the session
// lock while reading account policy.
func (m *SessionManager) refreshSessionGroups(ctx context.Context) error {
	m.groupRefreshMu.Lock()
	defer m.groupRefreshMu.Unlock()
	m.mu.RLock()
	provider := m.groupProvider
	users := make(map[int]struct{})
	for _, s := range m.sessions {
		users[s.UserID] = struct{}{}
	}
	m.mu.RUnlock()
	if len(users) == 0 {
		return nil
	}
	ids := make([]int, 0, len(users))
	for id := range users {
		ids = append(ids, id)
	}
	groups := make(map[int]SessionGroup, len(ids))
	if provider != nil {
		var err error
		groups, err = provider(ctx, ids)
		if err != nil {
			return err
		}
	} else {
		for _, id := range ids {
			limits, err := m.limitsForUser(ctx, id)
			if err != nil {
				return err
			}
			groups[id] = SessionGroup{AccessGroupID: limits.AccessGroupID, ParentAccessGroupID: limits.ParentAccessGroupID, StreamPriority: limits.StreamPriority}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessions {
		if group, ok := groups[s.UserID]; ok {
			s.AccessGroupID = group.AccessGroupID
			s.ParentAccessGroupID = group.ParentAccessGroupID
			s.StreamPriority = group.StreamPriority
		}
	}
	return nil
}
