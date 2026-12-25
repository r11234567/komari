package filemanager

import (
	"os"
	"testing"
	"time"
)

func TestAcquireUploadSessionMismatchDoesNotLeakSlot(t *testing.T) {
	id := "stage-a-mismatch-test"
	t.Cleanup(func() {
		uploadMu.Lock()
		if s := uploadSessions[id]; s != nil {
			delete(uploadSessions, id)
			releaseUploadSlotLocked(s)
		}
		uploadMu.Unlock()
		removeUploadSessionState(id)
	})

	if err := os.MkdirAll("data/.uploading", 0o700); err != nil {
		t.Fatal(err)
	}
	sess := &uploadSession{
		ID:          id,
		WorkspaceID: "ws-owner",
		UUID:        "client-a",
		Path:        "/tmp/file.bin",
		Size:        1024,
		ChunkSize:   MinTransferChunkSize,
		ExpiresAt:   time.Now().Add(10 * time.Minute),
	}
	if err := saveUploadSession(sess); err != nil {
		t.Fatal(err)
	}

	beforeSlots := len(uploadSlots)
	if _, _, err := acquireUploadSession(id, "client-b", "", 0, 0, "ws-owner"); err == nil {
		t.Fatal("expected mismatch error for wrong client UUID")
	}
	if _, _, err := acquireUploadSession(id, "client-a", "", 0, 0, "ws-other"); err == nil {
		t.Fatal("expected mismatch error for wrong workspace ID")
	}
	if len(uploadSlots) != beforeSlots {
		t.Fatalf("upload slot leaked on mismatched restore: before=%d after=%d", beforeSlots, len(uploadSlots))
	}
	uploadMu.Lock()
	_, exists := uploadSessions[id]
	uploadMu.Unlock()
	if exists {
		t.Fatal("mismatched restored session must not be inserted into uploadSessions")
	}
}

func TestRemoveExpiredUploadSessionSkipsLockedAndInFlight(t *testing.T) {
	locked := &uploadSession{
		ID:        "stage-a-locked",
		ExpiresAt: time.Now().Add(-time.Minute),
	}
	locked.mu.Lock()
	if removeExpiredUploadSession(locked, time.Now()) {
		locked.mu.Unlock()
		t.Fatal("removeExpiredUploadSession must not block or remove a locked session")
	}
	locked.mu.Unlock()

	inFlight := &uploadSession{
		ID:        "stage-a-inflight",
		inFlight:  true,
		ExpiresAt: time.Now().Add(-time.Minute),
	}
	if removeExpiredUploadSession(inFlight, time.Now()) {
		t.Fatal("removeExpiredUploadSession must skip an inFlight session")
	}
}

func TestRemoveExpiredUploadSessionSkipsActiveChunks(t *testing.T) {
	active := &uploadSession{
		ID:           "stage-a-active-chunk",
		activeChunks: 1,
		ExpiresAt:    time.Now().Add(-time.Minute),
	}
	if removeExpiredUploadSession(active, time.Now()) {
		t.Fatal("removeExpiredUploadSession must skip a session with activeChunks > 0")
	}
}
