package dbcore

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestWrapSQLitePermissionError(t *testing.T) {
	wrapped := wrapSQLitePermissionError("./data/komari.db", fmt.Errorf("open: %w", os.ErrPermission))
	msg := wrapped.Error()
	wantChown := fmt.Sprintf("chown -R %d:%d", os.Geteuid(), os.Getegid())
	if !strings.Contains(msg, wantChown) || !strings.Contains(msg, "komari.db") {
		t.Fatalf("expected actionable chown hint %q in %q", wantChown, msg)
	}

	other := errors.New("syntax error")
	if got := wrapSQLitePermissionError("./data/komari.db", other); got != other {
		t.Fatalf("expected non-permission error to be returned unchanged, got %v", got)
	}
}
