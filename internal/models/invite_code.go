package models

import "time"

// InviteCode represents a row in the invite_codes table.
type InviteCode struct {
	ID            int
	Code          string
	Label         string
	Note          string
	AccessGroupID *int64
	MaxUses       int
	UseCount      int
	CreatedBy     int
	Enabled       bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// CreateInviteCodeInput contains the fields required to create an invite code.
type CreateInviteCodeInput struct {
	Code          string // if empty, auto-generated
	Label         string
	Note          string
	AccessGroupID *int64
	MaxUses       int
	CreatedBy     int
}

// UpdateInviteCodeInput contains optional fields for updating an invite code.
type UpdateInviteCodeInput struct {
	Label            *string
	Note             *string
	AccessGroupID    *int64
	ClearAccessGroup bool
	MaxUses          *int
	Enabled          *bool
}
