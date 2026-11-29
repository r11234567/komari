package accounts

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
)

func TestVerifyLitePassword(t *testing.T) {
	salt := []byte("test-fixture-key")
	hash := argon2.IDKey([]byte("fixture password"), salt, 3, 32768, 1, 32)
	encoded := fmt.Sprintf("$argon2id$v=19$m=32768,t=3,p=1$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(hash))
	if !verifyLitePassword("fixture password", encoded) || verifyLitePassword("wrong", encoded) {
		t.Fatal("Lite password verification disagrees with source hash")
	}
	for _, pair := range [][2]string{{"v=19", "v=18"}, {"m=32768", "m=999999"}, {"t=3", "t=0"}, {"p=1", "p=0"}} {
		if verifyLitePassword("fixture password", strings.Replace(encoded, pair[0], pair[1], 1)) {
			t.Fatalf("accepted invalid hash parameter %s", pair[1])
		}
	}
}
