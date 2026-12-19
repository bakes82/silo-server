package backup

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/Silo-Server/silo-server/internal/access"
)

// TestCarrySmartRulesOnASchemaWithoutRuleFunctionsDB covers a restore that reads
// a backup older than the migration adding the SQL functions behind the
// subtitle-language and Dolby Vision rules. Evaluating an allowed smart
// collection that uses either rule must still work there; otherwise the
// account's live credentials are dropped as if its authority had grown.
func TestCarrySmartRulesOnASchemaWithoutRuleFunctionsDB(t *testing.T) {
	pool, _ := testDB(t)
	functions := []string{"jsonb_sidecar_subtitle_language_codes", "jsonb_tracks_have_dolby_vision"}
	for _, tc := range []struct{ name, rules string }{
		{"subtitle language", `{"field":"subtitle_language","op":"is","value":"te"}`},
		{"dolby vision", `{"field":"dolby_vision","op":"is","value":true}`},
		{"same file", `{"field":"subtitle_language","op":"is","value":"te"},{"field":"dolby_vision","op":"is","value":true}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			exec := func(sql string, args ...any) {
				t.Helper()
				if _, err := tx.Exec(ctx, sql, args...); err != nil {
					t.Fatalf("exec %s: %v", sql, err)
				}
			}

			f := setupServerCollectionAuthFixture(t, ctx, tx)
			query := fmt.Sprintf(`{"library_ids":[%d],"media_scope":"movie","match":"all","groups":[{"match":"all","rules":[%s]}]}`, f.libA, tc.rules)
			exec(`UPDATE library_collections SET query_definition = $1::jsonb WHERE id = $2`, query, f.smartID)
			exec(`INSERT INTO media_item_libraries(content_id,media_folder_id) VALUES($1,$2)`, f.maskedMovie, f.libA)
			exec(`INSERT INTO media_files(content_id,media_folder_id,file_path,external_subtitles,video_tracks)
				VALUES($1,$2,$3,'[{"language":"TE"}]','[{"dolby_vision":"Profile 8.1"}]')`, f.maskedMovie, f.libA, "/"+f.prefix+".mkv")

			live, err := readAuthority(ctx, tx, []int{f.userID})
			if err != nil {
				t.Fatal(err)
			}
			want := []string{f.smartID + ":" + f.maskedMovie}
			if kid := live[f.userID].profiles["kid"]; kid.smartEvalFailed || !slices.Equal(kid.evaluatedSmartTitles, want) {
				t.Fatalf("migrated schema evaluated %v (failed=%v), want %v", kid.evaluatedSmartTitles, kid.smartEvalFailed, want)
			}

			// Rolled back with the transaction: the schema now reads as a backup
			// taken before the functions existed.
			for _, fn := range functions {
				exec("ALTER FUNCTION public." + fn + "(jsonb) RENAME TO hidden_" + fn)
			}
			old, err := readAuthority(ctx, tx, []int{f.userID})
			if err != nil {
				t.Fatal(err)
			}
			if kid := old[f.userID].profiles["kid"]; kid.smartEvalFailed || !slices.Equal(kid.evaluatedSmartTitles, want) {
				t.Errorf("schema without the functions evaluated %v (failed=%v), want %v", kid.evaluatedSmartTitles, kid.smartEvalFailed, want)
			}

			accounts, err := readLiveAccounts(ctx, tx)
			if err != nil {
				t.Fatal(err)
			}
			if err := sameAccounts(ctx, tx, accounts); err != nil {
				t.Fatal(err)
			}
			if err := carriedOwners(ctx, tx, live); err != nil {
				t.Fatal(err)
			}
			var carried bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM carried_owners WHERE id = $1)`, f.userID).Scan(&carried); err != nil {
				t.Fatal(err)
			}
			if !carried {
				t.Error("the account's live credentials were dropped")
			}
		})
	}
}

// TestCarryAuthorityOnASchemaWithoutGroupStreamPoolsDB verifies that
// readAuthority and inviteeAccess succeed against a restored database taken
// before group_max_streams / group_max_transcodes were added to access_groups.
func TestCarryAuthorityOnASchemaWithoutGroupStreamPoolsDB(t *testing.T) {
	pool, _ := testDB(t)
	ctx := t.Context()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var groupID int64
	if err := tx.QueryRow(ctx, `INSERT INTO access_groups (name, max_streams, group_max_streams, group_max_transcodes, configuration_revision)
		VALUES ('old-schema-pool-test', 2, 0, 0, 1) RETURNING id`).Scan(&groupID); err != nil {
		t.Fatal(err)
	}
	var userID int
	if err := tx.QueryRow(ctx, `INSERT INTO users (username, email, password_hash, role, enabled, access_group_id)
		VALUES ('old-schema-pool-user', 'old-schema-pool-user@example.com', 'hash', 'user', true, $1) RETURNING id`, groupID).Scan(&userID); err != nil {
		t.Fatal(err)
	}

	// Simulate an unmigrated backup where the group pool, hierarchy, and
	// stream priority columns do not exist yet.
	if _, err := tx.Exec(ctx, `ALTER TABLE access_groups
		DROP COLUMN group_max_streams,
		DROP COLUMN group_max_transcodes,
		DROP COLUMN parent_group_id,
		DROP COLUMN stream_priority,
		DROP COLUMN group_eviction_policy,
		DROP COLUMN group_evict_paused_first`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE users DROP COLUMN stream_priority`); err != nil {
		t.Fatal(err)
	}
	authority, err := readAuthority(ctx, tx, []int{userID})
	if err != nil {
		t.Fatalf("readAuthority on schema without group pool/hierarchy/priority columns: %v", err)
	}
	got := authority[userID].policy
	if got.MaxStreams != 2 || got.GroupMaxStreams != 0 || got.GroupMaxTranscodes != 0 || got.StreamPriority != 0 {
		t.Fatalf("readAuthority policy = {MaxStreams:%d GroupMaxStreams:%d GroupMaxTranscodes:%d StreamPriority:%d}, want {2 0 0 0}",
			got.MaxStreams, got.GroupMaxStreams, got.GroupMaxTranscodes, got.StreamPriority)
	}
	poolCols, err := accessGroupPoolCols(ctx, tx)
	if err != nil {
		t.Fatalf("accessGroupPoolCols: %v", err)
	}
	_, invitee, err := inviteeAccess(ctx, tx, inviteeGrant{role: "user", groupID: &groupID}, poolCols)
	if err != nil {
		t.Fatalf("inviteeAccess on schema without group pool columns: %v", err)
	}
	if invitee.MaxStreams != 2 || invitee.GroupMaxStreams != 0 || invitee.GroupMaxTranscodes != 0 {
		t.Fatalf("inviteeAccess policy = {MaxStreams:%d GroupMaxStreams:%d GroupMaxTranscodes:%d}, want {2 0 0}",
			invitee.MaxStreams, invitee.GroupMaxStreams, invitee.GroupMaxTranscodes)
	}

	// Missing access group must fail closed rather than falling back to NoGroupPolicy.
	missingGroupID := int64(999999999)
	if _, _, err := inviteeAccess(ctx, tx, inviteeGrant{role: "user", groupID: &missingGroupID}, poolCols); !errors.Is(err, access.ErrGroupNotFound) {
		t.Fatalf("inviteeAccess missing group err = %v, want access.ErrGroupNotFound", err)
	}
}
