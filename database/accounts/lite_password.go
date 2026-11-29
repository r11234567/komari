package accounts

import (
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Limit concurrent compatibility checks to bound memory during logins.
var litePasswordCheck = make(chan struct{}, 1)

func verifyLitePassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	var memory, iterations uint32
	var threads uint8
	if n, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &threads); err != nil || n != 3 ||
		parts[3] != fmt.Sprintf("m=%d,t=%d,p=%d", memory, iterations, threads) ||
		memory > 64*1024 || iterations == 0 || iterations > 8 || threads == 0 || threads > 4 || memory < 8*uint32(threads) ||
		len(parts[4]) > 86 || len(parts[5]) > 86 {
		return false
	}
	salt, saltErr := base64.RawStdEncoding.DecodeString(parts[4])
	want, hashErr := base64.RawStdEncoding.DecodeString(parts[5])
	if saltErr != nil || hashErr != nil || len(salt) < 8 || len(want) < 16 {
		return false
	}
	select {
	case litePasswordCheck <- struct{}{}:
		defer func() { <-litePasswordCheck }()
	default:
		return false
	}
	got := argon2.IDKey([]byte(password), salt, iterations, memory, threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}
