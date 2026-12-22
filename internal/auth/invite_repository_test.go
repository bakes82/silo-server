package auth

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Silo-Server/silo-server/internal/models"
)

func TestValidateInviteCodeNoteAndGroupID(t *testing.T) {
	// Exactly 512 multi-byte runes is accepted.
	okNote := strings.Repeat("é", maxInviteCodeNoteRunes)
	if err := validateInviteCodeNote(okNote); err != nil {
		t.Fatalf("512-rune note rejected: %v", err)
	}

	// 513 runes is rejected.
	tooLong := strings.Repeat("a", maxInviteCodeNoteRunes+1)
	if !errors.Is(validateInviteCodeNote(tooLong), ErrInviteCodeInvalid) {
		t.Fatalf("513-rune note error = %v, want ErrInviteCodeInvalid", validateInviteCodeNote(tooLong))
	}

	// Repository Create / CreateNamed / Update reject invalid notes and non-positive group IDs
	// before touching the database pool.
	repo := NewInviteCodeRepository(nil)
	if _, err := repo.Create(t.Context(), models.CreateInviteCodeInput{Code: "ABC", Note: tooLong, MaxUses: 1, CreatedBy: 1}); !errors.Is(err, ErrInviteCodeInvalid) {
		t.Fatalf("Create long note = %v, want ErrInviteCodeInvalid", err)
	}
	if _, err := repo.CreateNamed(t.Context(), models.CreateInviteCodeInput{Code: "ABC", Note: tooLong, MaxUses: 1, CreatedBy: 1}); !errors.Is(err, ErrInviteCodeInvalid) {
		t.Fatalf("CreateNamed long note = %v, want ErrInviteCodeInvalid", err)
	}
	if err := repo.Update(t.Context(), 1, models.UpdateInviteCodeInput{Note: &tooLong}); !errors.Is(err, ErrInviteCodeInvalid) {
		t.Fatalf("Update long note = %v, want ErrInviteCodeInvalid", err)
	}

	zero := int64(0)
	neg := int64(-5)
	if _, err := repo.Create(t.Context(), models.CreateInviteCodeInput{Code: "ABC", AccessGroupID: &zero, MaxUses: 1, CreatedBy: 1}); !errors.Is(err, ErrInviteCodeInvalid) {
		t.Fatalf("Create zero group id = %v, want ErrInviteCodeInvalid", err)
	}
	if _, err := repo.CreateNamed(t.Context(), models.CreateInviteCodeInput{Code: "ABC", AccessGroupID: &neg, MaxUses: 1, CreatedBy: 1}); !errors.Is(err, ErrInviteCodeInvalid) {
		t.Fatalf("CreateNamed negative group id = %v, want ErrInviteCodeInvalid", err)
	}
	if err := repo.Update(t.Context(), 1, models.UpdateInviteCodeInput{AccessGroupID: &zero}); !errors.Is(err, ErrInviteCodeInvalid) {
		t.Fatalf("Update zero group id = %v, want ErrInviteCodeInvalid", err)
	}
}

func TestIsInviteCodeAccessGroupFKViolation(t *testing.T) {
	fkErr := fmt.Errorf("scanning invite code: %w", &pgconn.PgError{
		Code:           "23503",
		ConstraintName: "invite_codes_access_group_id_fkey",
	})
	if !isInviteCodeAccessGroupFKViolation(fkErr) {
		t.Fatal("expected invite_codes_access_group_id_fkey 23503 error to match")
	}

	otherFK := &pgconn.PgError{Code: "23503", ConstraintName: "invite_codes_created_by_fkey"}
	if isInviteCodeAccessGroupFKViolation(otherFK) {
		t.Fatal("unrelated FK constraint must not match")
	}

	otherCode := &pgconn.PgError{Code: "23505", ConstraintName: "invite_codes_access_group_id_fkey"}
	if isInviteCodeAccessGroupFKViolation(otherCode) {
		t.Fatal("non-23503 error must not match")
	}
}
