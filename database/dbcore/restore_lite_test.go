package dbcore

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAtomicRestoreLiteAccountAndLedger(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXP"
	key := bytes.Repeat([]byte{15}, 32)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	gcm, err := cipher.NewGCM(block)
	require.NoError(t, err)
	nonce := bytes.Repeat([]byte{2}, gcm.NonceSize())
	encrypted := "enc:v1:" + base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(secret), nil))
	counter := time.Now().Unix()/30 + 1

	for _, kind := range []string{"complete", "wrong key", "mixed WAL"} {
		t.Run(kind, func(t *testing.T) {
			root, source := newAtomicRestoreFixture(t)
			db, err := sql.Open("sqlite3", source)
			require.NoError(t, err)
			_, err = db.Exec(`CREATE TABLE users (uuid TEXT PRIMARY KEY, username TEXT, passwd TEXT, two_factor TEXT, two_factor_counter INTEGER);
				CREATE TABLE traffic_daily_ledgers (client TEXT, day TEXT, up_bytes INTEGER, down_bytes INTEGER, PRIMARY KEY(client, day));
				INSERT INTO traffic_daily_ledgers VALUES ('node', '2026-11-28', 123456789, 987654321);
				INSERT INTO users VALUES ('user', 'admin', 'test-fixture', ?, ?)`, encrypted, counter)
			require.NoError(t, err)
			require.NoError(t, db.Close())
			data, err := os.ReadFile(source)
			require.NoError(t, err)
			payloadKey := key
			if kind == "wrong key" {
				payloadKey = bytes.Repeat([]byte{16}, len(key))
			}
			files := map[string][]byte{
				"lite.db": data, "lite-backup-markup": []byte("Lite backup"),
				"lite-instance.key": []byte(base64.StdEncoding.EncodeToString(payloadKey)),
			}
			if kind == "mixed WAL" {
				files["komari.db-wal"] = []byte("wrong layout")
			}
			archive, err := os.Create(filepath.Join(root, backupArchiveFileName))
			require.NoError(t, err)
			writer := zip.NewWriter(archive)
			for name, content := range files {
				entry, err := writer.Create(name)
				require.NoError(t, err)
				_, err = entry.Write(content)
				require.NoError(t, err)
			}
			require.NoError(t, writer.Close())
			require.NoError(t, archive.Close())

			layout, err := activateQueuedRestore(root)
			require.NoError(t, err)
			if kind != "complete" {
				require.Empty(t, layout.Pointer.Generation)
				assertRestoreValue(t, root, "live")
				return
			}
			require.NotEmpty(t, layout.Pointer.Generation)
			assertRestoreValue(t, layout.Dir, "restored")
			require.NoFileExists(t, filepath.Join(layout.Dir, "lite-instance.key"))
			restored, err := sql.Open("sqlite3", readOnlyRestoreDSN(filepath.Join(layout.Dir, "komari.db")))
			require.NoError(t, err)
			defer restored.Close()
			var got string
			require.NoError(t, restored.QueryRow("SELECT two_factor FROM users WHERE uuid='user'").Scan(&got))
			require.Equal(t, secret, got)
			var used, up, down int64
			require.NoError(t, restored.QueryRow("SELECT MAX(counter) FROM two_factor_counters WHERE uuid='user'").Scan(&used))
			require.Equal(t, counter, used)
			require.NoError(t, restored.QueryRow("SELECT up_bytes, down_bytes FROM traffic_daily_ledgers WHERE client='node'").Scan(&up, &down))
			require.Equal(t, int64(123456789), up)
			require.Equal(t, int64(987654321), down)
		})
	}
}
