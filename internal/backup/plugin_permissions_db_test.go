package backup

import (
	"bytes"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Silo-Server/silo-server/internal/backup/backuptest"
	"github.com/Silo-Server/silo-server/internal/secret"
)

// A restore into a schema from before installation-bound keys must drop them,
// rather than turning a plugin's credential into an ordinary account API key.
func TestPluginAPIKeyOlderSchemaRestoreDB(t *testing.T) {
	live, liveURL := backuptest.Database(t)
	restored, restoredURL := backuptest.Database(t)
	ctx := t.Context()
	for _, db := range []*pgxpool.Pool{live, restored} {
		dbExec(t, db, `INSERT INTO users(id,role,username,enabled,created_at) VALUES(900001,'admin','plugin-restore-admin',true,'2026-01-02T03:04:05Z')`)
		dbExec(t, db, `INSERT INTO plugin_installations(id,plugin_id,version,install_path,enabled) VALUES(900001,'restore.example','1','/synthetic/plugin',true)`)
	}
	dbExec(t, live, `INSERT INTO api_keys(user_id,label,key_hash,key_prefix,scopes,plugin_installation_id) VALUES(900001,'Plugin restore',repeat('a',64),'sa_aaaaaaaa',ARRAY['admin:monitor:read'],900001)`)
	dbExec(t, live, `INSERT INTO api_keys(user_id,label,key_hash,key_prefix,scopes) VALUES(900001,'Personal restore',repeat('b',64),'sa_aaaaaaaa',ARRAY['admin:monitor:read'])`)
	dbExec(t, restored, `DROP TABLE plugin_permission_grants`)
	dbExec(t, restored, `ALTER TABLE api_keys DROP COLUMN plugin_installation_id`)
	if _, err := (PGLoader{}).CarryCredentials(ctx, restoredURL, liveURL, AppKeysKept); err != nil {
		t.Fatal(err)
	}
	var plugins, personal int
	if err := restored.QueryRow(ctx, `SELECT count(*) FILTER(WHERE label='Plugin restore'),count(*) FILTER(WHERE label='Personal restore') FROM api_keys`).Scan(&plugins, &personal); err != nil {
		t.Fatal(err)
	}
	if plugins != 0 || personal != 1 {
		t.Fatalf("restored plugin=%d personal=%d; want plugin omitted and personal retained", plugins, personal)
	}
}

func TestPluginPermissionLiveRestoreDB(t *testing.T) {
	live, liveURL := backuptest.Database(t)
	restored, restoredURL := backuptest.Database(t)
	ctx := t.Context()
	for _, db := range []*pgxpool.Pool{live, restored} {
		dbExec(t, db, `INSERT INTO users(id,role,username,enabled,created_at) VALUES(900001,'admin','plugin-restore-admin',true,'2026-01-02T03:04:05Z')`)
		dbExec(t, db, `INSERT INTO plugin_installations(id,plugin_id,version,install_path,enabled) VALUES(900001,'restore.active','1','/synthetic/active',true),(900002,'restore.revoked','1','/synthetic/revoked',true)`)
		dbExec(t, db, `INSERT INTO plugin_permission_grants(plugin_installation_id,required_scopes) VALUES(900001,ARRAY['admin:monitor:read']),(900002,ARRAY['admin:monitor:read'])`)
	}
	cipher, err := secret.New(bytes.Repeat([]byte("r"), secret.MinMasterKeyLen))
	if err != nil {
		t.Fatal(err)
	}
	aad := func(key string) string {
		return secret.RowAAD("plugin_permission_grants", "api_key_ciphertext", "900001:"+key)
	}
	active, err := cipher.Encrypt("synthetic-active-credential", aad("900001"))
	if err != nil {
		t.Fatal(err)
	}
	pending, err := cipher.Encrypt("synthetic-pending-credential", aad("900002"))
	if err != nil {
		t.Fatal(err)
	}
	dbExec(t, live, `INSERT INTO api_keys(id,user_id,label,key_hash,key_prefix,scopes,plugin_installation_id) VALUES(900001,900001,'Active',repeat('a',64),'sa_aaaaaaaa',ARRAY['admin:monitor:read'],900001),(900002,900001,'Pending',repeat('b',64),'sa_aaaaaaaa',ARRAY['admin:users'],900001)`)
	dbExec(t, live, `UPDATE plugin_permission_grants SET approved_scopes=ARRAY['admin:monitor:read'],api_key_id=900001,api_key_ciphertext=$1,approved_by_user_id=900001,approved_at=now(),revision=7,pending_version='2',pending_checksum='reviewed-archive',pending_required_scopes=ARRAY['admin:users'],pending_approved_scopes=ARRAY['admin:users'],pending_api_key_id=900002,pending_api_key_ciphertext=$2 WHERE plugin_installation_id=900001`, active, pending)
	// The backup still contains a credential that the live administrator revoked.
	dbExec(t, restored, `INSERT INTO api_keys(id,user_id,label,key_hash,key_prefix,scopes,plugin_installation_id) VALUES(900003,900001,'Stale backup grant',repeat('c',64),'sa_aaaaaaaa',ARRAY['admin:monitor:read'],900002)`)
	dbExec(t, restored, `UPDATE plugin_permission_grants SET approved_scopes=ARRAY['admin:monitor:read'],api_key_id=900003,api_key_ciphertext='stale',approved_by_user_id=900001 WHERE plugin_installation_id=900002`)
	if _, err = (PGLoader{}).CarryCredentials(ctx, restoredURL, liveURL, AppKeysKept); err != nil {
		t.Fatal(err)
	}
	var restoredActive, restoredPending string
	var revision int64
	if err = restored.QueryRow(ctx, `SELECT api_key_ciphertext,pending_api_key_ciphertext,revision FROM plugin_permission_grants WHERE plugin_installation_id=900001 AND api_key_id=900001 AND pending_api_key_id=900002 AND pending_checksum='reviewed-archive'`).Scan(&restoredActive, &restoredPending, &revision); err != nil {
		t.Fatal(err)
	}
	if revision != 7 || restoredActive != active || restoredPending != pending {
		t.Fatal("live grant or encrypted credentials changed during carry")
	}
	for key, sealed := range map[string]string{"900001": restoredActive, "900002": restoredPending} {
		if _, err = cipher.Decrypt(sealed, aad(key)); err != nil {
			t.Fatal("carried credential no longer opens with its installation binding")
		}
	}
	var valid bool
	if err = restored.QueryRow(ctx, `SELECT (SELECT count(*)=2 FROM api_keys WHERE plugin_installation_id=900001) AND (SELECT count(*)=0 FROM api_keys WHERE plugin_installation_id=900002) AND EXISTS(SELECT 1 FROM plugin_permission_grants WHERE plugin_installation_id=900002 AND approved_scopes='{}' AND api_key_id IS NULL)`).Scan(&valid); err != nil || !valid {
		t.Fatalf("live credentials were lost or stale backup approval returned: %v", err)
	}
}
