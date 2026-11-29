package dbcore

import (
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/komari-monitor/komari/internal/restorearchive"
)

const liteTOTPPrefix = "enc:v1:"

// Translate account state only inside the unpublished restore. Keep TOTP
// enabled, carry still-valid replay counters and discard Lite's separate key.
func prepareLiteCredentials(stage string) error {
	marker := filepath.Join(stage, restorearchive.LiteMarkupName)
	if _, err := os.Stat(marker); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	path := filepath.Join(stage, "komari.db")
	db, err := sql.Open("sqlite3", "file:"+(&url.URL{Path: filepath.ToSlash(path)}).EscapedPath()+"?mode=rw")
	if err != nil {
		return err
	}
	if err := errors.Join(convertLiteTOTP(db, stage), db.Close()); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(stage, restorearchive.LiteInstanceKey)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Remove(marker)
}

func convertLiteTOTP(db *sql.DB, stage string) error {
	now := time.Now().UTC()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Query("SELECT uuid, COALESCE(two_factor, ''), COALESCE(two_factor_counter, 0) FROM users")
	if err != nil {
		return err
	}
	type account struct {
		uuid, secret string
		counter      int64
	}
	var accounts []account
	for rows.Next() {
		var a account
		if err := rows.Scan(&a.uuid, &a.secret, &a.counter); err != nil {
			rows.Close()
			return err
		}
		if a.secret != "" {
			accounts = append(accounts, a)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	var gcm cipher.AEAD
	for _, a := range accounts {
		if encrypted, ok := strings.CutPrefix(a.secret, liteTOTPPrefix); ok {
			if gcm == nil {
				gcm, err = readLiteInstanceCipher(stage)
				if err != nil {
					return err
				}
			}
			payload, err := base64.StdEncoding.DecodeString(encrypted)
			if err != nil || len(payload) < gcm.NonceSize()+gcm.Overhead() {
				return errors.New("unreadable Lite TOTP secret")
			}
			clear, err := gcm.Open(nil, payload[:gcm.NonceSize()], payload[gcm.NonceSize():], nil)
			if err != nil {
				return errors.New("Lite instance key cannot decrypt the backup's TOTP secret")
			}
			a.secret = string(clear)
			decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(strings.TrimSpace(a.secret), "=")))
			if err != nil || len(decoded) == 0 {
				return errors.New("invalid Lite TOTP secret")
			}
			if _, err := tx.Exec("UPDATE users SET two_factor = ? WHERE uuid = ?", a.secret, a.uuid); err != nil {
				return err
			}
		}
		// Lite rejects counters at or below the last accepted step. Carry
		// only those in the destination's current validation window.
		for step := now.Unix()/30 - 1; step <= now.Unix()/30+1 && step <= a.counter; step++ {
			if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS two_factor_counters
				(uuid varchar(36), counter integer, used_at datetime, expires_at datetime, PRIMARY KEY(uuid,counter))`); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT OR IGNORE INTO two_factor_counters (uuid,counter,used_at,expires_at) VALUES (?,?,?,?)`,
				a.uuid, step, now, now.Add(10*time.Minute)); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func readLiteInstanceCipher(stage string) (cipher.AEAD, error) {
	path := filepath.Join(stage, restorearchive.LiteInstanceKey)
	info, err := os.Stat(path)
	if err != nil || info.Size() > 128 {
		return nil, errors.New("Lite backup needs its original lite-instance.key to restore TOTP")
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read Lite instance key: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil || len(key) != 32 {
		return nil, errors.New("invalid Lite instance key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
