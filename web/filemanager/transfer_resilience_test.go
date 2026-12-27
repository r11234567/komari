package filemanager

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/internal/datadir"
	"github.com/komari-monitor/komari/web/workspace"
	filev1 "github.com/r11234567/komari-proto/gen/go/komari/file/v1"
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

func TestUploadRemoteChunkStreamConcurrentChunksAndMergeConflict(t *testing.T) {
	resetUploadSessionsForTest()
	t.Cleanup(resetUploadSessionsForTest)
	ctx := testWorkspaceContext(t, "agent-chunks")
	wsID := workspace.FromContext(ctx).ID
	const chunkSz = MinTransferChunkSize
	session, _, err := acquireUploadSession("", "agent-chunks", "/tmp/concurrent.bin", chunkSz*2, 0, wsID)
	if err != nil {
		t.Fatal(err)
	}
	session.mu.Lock()
	session.ChunkSize = chunkSz
	err = saveUploadSession(session)
	session.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { finishUploadSession(session) })

	entered := make(chan string, 2)
	release := make(chan struct{})
	withDispatcher(t, func(agent string, assignment *filev1.FileAssignment) bool {
		idx := ""
		if u := assignment.GetUploadStream(); u != nil {
			idx = fmt.Sprintf("%d", u.GetChunkIndex())
		}
		entered <- idx
		go func() {
			<-release
			Resolve(agent, &filev1.AgentFileEvent{RequestId: assignment.GetRequestId(), Error: "mock-complete"})
		}()
		return true
	})

	startChunk := func(idx int) chan int {
		done := make(chan int, 1)
		go func() {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			payload := make([]byte, chunkSz)
			req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/upload?upload_id=%s&chunk_index=%d", session.ID, idx), bytes.NewReader(payload)).WithContext(ctx)
			req.ContentLength = chunkSz
			c.Request = req
			uploadRemoteChunkStream(c, "agent-chunks")
			done <- rec.Code
		}()
		return done
	}

	c0 := startChunk(0)
	<-entered
	c1 := startChunk(1)
	<-entered

	// While both chunks are in flight, mergeRemoteUpload must return 409 Conflict.
	mergeRec := httptest.NewRecorder()
	mc, _ := gin.CreateTestContext(mergeRec)
	mc.Request = httptest.NewRequest(http.MethodPost, "/merge", strings.NewReader(fmt.Sprintf("{\"upload_id\":%q}", session.ID))).WithContext(ctx)
	mc.Request.Header.Set("Content-Type", "application/json")
	mergeRemoteUpload(mc, "agent-chunks")
	if mergeRec.Code != http.StatusConflict {
		t.Fatalf("mergeRemoteUpload during active chunks returned %d (%s), want 409", mergeRec.Code, mergeRec.Body.String())
	}

	close(release)
	<-c0
	<-c1

	session.mu.Lock()
	remaining := session.activeChunks
	session.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("activeChunks leaked: got %d, want 0", remaining)
	}
}

func TestUploadSessionDirectoryFollowsCustomDataRootAndReadOnlyCWD(t *testing.T) {
	origDBType, origDBFile, origDataDir := flags.DatabaseType, flags.DatabaseFile, flags.DataDir
	origPinned := datadir.SwapPinned(nil)
	t.Cleanup(func() {
		flags.DatabaseType, flags.DatabaseFile, flags.DataDir = origDBType, origDBFile, origDataDir
		datadir.SwapPinned(origPinned)
	})

	customDir := filepath.Join(t.TempDir(), "custom-data")
	flags.DatabaseType = flags.DatabaseTypeSQLite
	flags.DataDir = ""
	flags.DatabaseFile = filepath.Join(customDir, "komari.db")

	readonlyCwd := t.TempDir()
	if err := os.Chmod(readonlyCwd, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(readonlyCwd, 0o755) })
	t.Chdir(readonlyCwd)

	layout, err := datadir.Open(flags.EffectiveDataDir())
	if err != nil {
		t.Fatal(err)
	}
	layout.Custom = true
	datadir.Pin(layout)

	wantDir := filepath.Join(customDir, ".uploading")
	gotDir, err := uploadSessionDirectory()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Clean(gotDir) != filepath.Clean(wantDir) {
		t.Fatalf("uploadSessionDirectory() = %q, want %q", gotDir, wantDir)
	}
	if err := os.MkdirAll(gotDir, 0o700); err != nil {
		t.Fatal(err)
	}

	id := "dm01-followup-session"
	expired := &uploadSession{
		ID:          id,
		WorkspaceID: "ws-owner",
		UUID:        "client-x",
		Path:        "/tmp/x.bin",
		Size:        1024,
		ChunkSize:   MinTransferChunkSize,
		ExpiresAt:   time.Now().Add(-time.Minute),
	}
	t.Cleanup(func() {
		uploadMu.Lock()
		if s := uploadSessions[id]; s != nil {
			delete(uploadSessions, id)
			releaseUploadSlotLocked(s)
		}
		uploadMu.Unlock()
		removeUploadSessionState(id)
	})
	if err := saveUploadSession(expired); err != nil {
		t.Fatalf("saveUploadSession under read-only CWD failed: %v", err)
	}
	loaded, err := loadUploadSession(id)
	if err != nil || loaded.ID != id {
		t.Fatalf("loadUploadSession failed: loaded=%+v err=%v", loaded, err)
	}
	if _, err := os.Stat(filepath.Join(readonlyCwd, "data")); !os.IsNotExist(err) {
		t.Fatalf("unexpected data dir leaked into readonlyCwd: err=%v", err)
	}
	uploadMu.Lock()
	uploadSessions[id] = expired
	uploadMu.Unlock()
	SweepExpiredUploads(context.Background(), time.Now(), "")
	uploadMu.Lock()
	_, stillInMem := uploadSessions[id]
	uploadMu.Unlock()
	if stillInMem {
		t.Fatal("SweepExpiredUploads did not detach expired in-memory session")
	}
	if _, err := os.Stat(filepath.Join(readonlyCwd, "data")); !os.IsNotExist(err) {
		t.Fatalf("SweepExpiredUploads leaked data dir into readonlyCwd: err=%v", err)
	}
	removeUploadSessionState(id)
	if _, err := os.Stat(filepath.Join(wantDir, ".komari-upload-"+id+".json")); !os.IsNotExist(err) {
		t.Fatalf("removeUploadSessionState did not remove session in custom dir: err=%v", err)
	}

	// Unpinned fallback when only flags.DatabaseFile is configured.
	datadir.SwapPinned(nil)
	gotUnpinned, err := uploadSessionDirectory()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Clean(gotUnpinned) != filepath.Clean(wantDir) {
		t.Fatalf("unpinned uploadSessionDirectory() = %q, want %q", gotUnpinned, wantDir)
	}
}

func TestDownloadChunkCacheExpiresAfterTTL(t *testing.T) {
	const clientID = "chunk-ttl-client"
	t.Cleanup(func() {
		downloadChunkMu.Lock()
		delete(downloadChunkSizes, clientID)
		downloadChunkMu.Unlock()
	})
	rememberDownloadChunkSize(clientID, MinTransferChunkSize)
	if got := cachedDownloadChunkSize(clientID); got != MinTransferChunkSize {
		t.Fatalf("cached chunk size = %d, want %d", got, MinTransferChunkSize)
	}
	downloadChunkMu.Lock()
	entry := downloadChunkSizes[clientID]
	entry.recordedAt = time.Now().Add(-downloadChunkSizeTTL - time.Second)
	downloadChunkSizes[clientID] = entry
	downloadChunkMu.Unlock()
	if got := cachedDownloadChunkSize(clientID); got != DefaultTransferChunkSize {
		t.Fatalf("expired chunk size = %d, want default %d", got, DefaultTransferChunkSize)
	}
}

func TestSweepExpiredUploadsRemovesMissingFieldsAndCorruptExpiredFiles(t *testing.T) {
	dir := t.TempDir()
	layout, err := datadir.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	layout.Custom = true
	prevPinned := datadir.SwapPinned(&layout)
	t.Cleanup(func() { datadir.SwapPinned(prevPinned) })
	uploadDir, err := uploadSessionDirectory()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(uploadDir, 0o700); err != nil {
		t.Fatal(err)
	}
	missingPathID := "orphan-missing-path"
	if err := saveUploadSession(&uploadSession{
		ID:          missingPathID,
		UUID:        "client-a",
		WorkspaceID: "ws-1",
		SystemUser:  "root",
		ExpiresAt:   time.Now().Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	legacyNoUserID := "legacy-no-user-kept"
	if err := saveUploadSession(&uploadSession{
		ID:          legacyNoUserID,
		UUID:        "client-a",
		WorkspaceID: "ws-1",
		Path:        "/tmp/legacy.bin",
		ExpiresAt:   time.Now().Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	corruptID := "orphan-corrupt-json"
	corruptPath := filepath.Join(uploadDir, ".komari-upload-"+corruptID+".json")
	if err := os.WriteFile(corruptPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-uploadSessionTTL - time.Minute)
	if err := os.Chtimes(corruptPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	SweepExpiredUploads(context.Background(), time.Now(), "")
	for _, id := range []string{missingPathID, corruptID} {
		if _, err := os.Stat(filepath.Join(uploadDir, ".komari-upload-"+id+".json")); !os.IsNotExist(err) {
			t.Fatalf("expected expired orphan %s to be deleted, stat err=%v", id, err)
		}
	}
	if _, err := os.Stat(filepath.Join(uploadDir, ".komari-upload-"+legacyNoUserID+".json")); err != nil {
		t.Fatalf("expected legacy record without SystemUser to be preserved: %v", err)
	}
}
