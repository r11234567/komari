package filemanager

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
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
	session, _, err := acquireUploadSession("", "agent-chunks", "/tmp/concurrent.bin", 8, 0, wsID)
	if err != nil {
		t.Fatal(err)
	}
	session.mu.Lock()
	session.ChunkSize = 4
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
			req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/upload?upload_id=%s&chunk_index=%d", session.ID, idx), bytes.NewReader([]byte("abcd"))).WithContext(ctx)
			req.ContentLength = 4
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
