package filemanager

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/web/workspace"
	filev1 "github.com/r11234567/komari-proto/gen/go/komari/file/v1"
	"google.golang.org/protobuf/proto"
)

func TestUploadSessionLimitAndRelease(t *testing.T) {
	resetUploadSessionsForTest()
	t.Cleanup(resetUploadSessionsForTest)

	sessions := make([]*uploadSession, 0, maxConcurrentUploads)
	for index := 0; index < maxConcurrentUploads; index++ {
		session, created, err := acquireUploadSession("", "client", "/tmp/file", 100, 0)
		if err != nil || !created {
			t.Fatalf("create session %d: created=%v err=%v", index, created, err)
		}
		sessions = append(sessions, session)
	}
	if _, _, err := acquireUploadSession("", "client", "/tmp/extra", 100, 0); !errors.Is(err, ErrTooManyUploads) {
		t.Fatalf("fifth session error = %v, want %v", err, ErrTooManyUploads)
	}

	finishUploadSession(sessions[0])
	if _, created, err := acquireUploadSession("", "client", "/tmp/reused", 100, 0); err != nil || !created {
		t.Fatalf("slot was not released: created=%v err=%v", created, err)
	}
}

func TestUploadCommitRequiresAnAcknowledgementForThisUpload(t *testing.T) {
	resetUploadSessionsForTest()
	t.Cleanup(resetUploadSessionsForTest)
	ctx := testWorkspaceContext(t, "agent-1")
	session, _, err := acquireUploadSession("", "agent-1", "/tmp/target", 8, 0, workspace.FromContext(ctx).ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { finishUploadSession(session) })
	withDispatcher(t, func(agent string, assignment *filev1.FileAssignment) bool {
		event := &filev1.AgentFileEvent{RequestId: assignment.GetRequestId()}
		if assignment.GetOperation() == filev1.FileOperation_FILE_OPERATION_STAT {
			event.Success = true
			event.Entries = []*filev1.FileEntry{{Size: 8}}
		} else {
			event.Error = "unknown upload session"
		}
		return Resolve(agent, event)
	})
	response := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(response)
	c.Request = httptest.NewRequest(http.MethodPost, "/merge", strings.NewReader(fmt.Sprintf("{\"upload_id\":%q}", session.ID))).WithContext(ctx)
	c.Request.Header.Set("Content-Type", "application/json")
	mergeRemoteUpload(c, "agent-1")
	if response.Code < 400 || strings.Contains(response.Body.String(), `"complete":true`) {
		t.Fatalf("upload without an acknowledgement was reported complete: %d %s", response.Code, response.Body)
	}
	if _, _, err := acquireUploadSession(session.ID, "agent-1", "", 0, 0, workspace.FromContext(ctx).ID); err != nil {
		t.Fatalf("unconfirmed upload state was discarded: %v", err)
	}
}

func TestUploadSessionMustMatchRequest(t *testing.T) {
	resetUploadSessionsForTest()
	t.Cleanup(resetUploadSessionsForTest)

	session, _, err := acquireUploadSession("", "client-a", "/tmp/file", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := acquireUploadSession(session.ID, "client-b", "/tmp/file", 100, 0); err == nil {
		t.Fatal("session accepted a different client")
	}
	if _, _, err := acquireUploadSession(session.ID, "client-a", "/tmp/other", 100, 0); err == nil {
		t.Fatal("session accepted a different path")
	}
	if _, _, err := acquireUploadSession(session.ID, "client-a", "/tmp/file", 101, 0); err == nil {
		t.Fatal("session accepted a different size")
	}
	if _, _, err := acquireUploadSession(session.ID, "client-a", "", 0, 0); err != nil {
		t.Fatalf("continuation request was rejected: %v", err)
	}
}

func TestParseSingleByteRange(t *testing.T) {
	tests := []struct {
		name       string
		header     string
		size       int64
		start, end int64
		ok         bool
	}{
		{name: "closed", header: "bytes=2-5", size: 10, start: 2, end: 5, ok: true},
		{name: "open", header: "bytes=7-", size: 10, start: 7, end: 9, ok: true},
		{name: "suffix", header: "bytes=-3", size: 10, start: 7, end: 9, ok: true},
		{name: "clamped", header: "bytes=8-99", size: 10, start: 8, end: 9, ok: true},
		{name: "multiple", header: "bytes=0-1,4-5", size: 10, ok: false},
		{name: "outside", header: "bytes=10-", size: 10, ok: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			start, end, ok := parseSingleByteRange(test.header, test.size)
			if ok != test.ok || (ok && (start != test.start || end != test.end)) {
				t.Fatalf("parseSingleByteRange(%q, %d) = %d-%d, %v", test.header, test.size, start, end, ok)
			}
		})
	}
}

func TestIfRangeAllowsRange(t *testing.T) {
	modifiedAt := time.Date(2026, time.August, 28, 12, 0, 0, 123456789, time.UTC)
	etag := `"100-200"`
	date := modifiedAt.Format(http.TimeFormat)

	for _, test := range []struct {
		name  string
		value string
		allow bool
	}{
		{name: "missing", value: "", allow: true},
		{name: "matching etag", value: etag, allow: true},
		{name: "matching date", value: date, allow: true},
		{name: "stale date", value: modifiedAt.Add(-time.Minute).Format(http.TimeFormat), allow: false},
		{name: "invalid", value: "not-a-validator", allow: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := ifRangeAllowsRange(test.value, etag, modifiedAt); got != test.allow {
				t.Fatalf("ifRangeAllowsRange(%q) = %v, want %v", test.value, got, test.allow)
			}
		})
	}
}

func TestFormatDownloadContentDisposition(t *testing.T) {
	regular := formatDownloadContentDisposition("inline", "中文 文档.docx", false)
	if !strings.Contains(regular, "filename=download.docx") {
		t.Fatalf("regular disposition = %q, want an ASCII fallback", regular)
	}
	if !strings.Contains(regular, "filename*=UTF-8''") {
		t.Fatalf("regular disposition = %q, want an RFC 5987 filename", regular)
	}

	office := formatDownloadContentDisposition("inline", "中文 文档.docx", true)
	if !strings.Contains(office, "filename=download.docx") {
		t.Fatalf("Office disposition = %q, want an ASCII fallback", office)
	}
	if strings.Contains(office, "filename*=") {
		t.Fatalf("Office disposition = %q, must not include filename*", office)
	}
}

func TestRespondTransferErrorMarksUnsupportedAgentAsNonRetryable(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodPost, "/file", nil)
	respondTransferError(context, errors.New("unsupported file operation: upload_stream"))
	if recorder.Code != http.StatusNotImplemented {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusNotImplemented)
	}
	if len(context.Errors) == 0 {
		t.Fatal("transfer error was not recorded in gin context")
	}
}

func TestRespondTransferErrorPreservesPayloadTooLarge(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodPost, "/file", nil)
	respondTransferError(context, errors.New("download_stream: file transfer endpoint returned 413 Request Entity Too Large"))
	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusRequestEntityTooLarge)
	}
}

func TestNextReducedTransferChunkSize(t *testing.T) {
	megabyte := int64(1024 * 1024)
	tests := []struct {
		name   string
		failed int64
		upper  int64
		want   int64
		wantOK bool
	}{
		{name: "default", failed: 25 * megabyte, upper: 25 * megabyte, want: 13 * megabyte, wantOK: true},
		{name: "second probe", failed: 13 * megabyte, upper: 25 * megabyte, want: 7 * megabyte, wantOK: true},
		{name: "floor", failed: 2 * megabyte, upper: 2 * megabyte, want: megabyte, wantOK: true},
		{name: "already at floor", failed: megabyte, upper: megabyte, wantOK: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := nextReducedTransferChunkSize(test.failed, test.upper)
			if ok != test.wantOK || (ok && got != test.want) {
				t.Fatalf("nextReducedTransferChunkSize(%d, %d) = %d, %v; want %d, %v", test.failed, test.upper, got, ok, test.want, test.wantOK)
			}
		})
	}
}

func TestDownloadChunkSizeRequestUsesSaferCachedValue(t *testing.T) {
	downloadChunkMu.Lock()
	downloadChunkSizes = map[string]cachedDownloadChunkEntry{"client": {size: 4 * 1024 * 1024, recordedAt: time.Now()}}
	downloadChunkMu.Unlock()
	t.Cleanup(func() {
		downloadChunkMu.Lock()
		downloadChunkSizes = make(map[string]cachedDownloadChunkEntry)
		downloadChunkMu.Unlock()
	})
	gin.SetMode(gin.TestMode)
	request := httptest.NewRequest(http.MethodGet, "/file?chunk_size=26214400", nil)
	context, _ := gin.CreateTestContext(httptest.NewRecorder())
	context.Request = request
	if got, want := downloadChunkSizeForRequest(context, "client"), int64(4*1024*1024); got != want {
		t.Fatalf("download chunk size = %d, want %d", got, want)
	}
}

func TestPreviewTokenLifecycle(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// 1. Missing path returns 400
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "uuid", Value: "client-1"}}
	c.Request = httptest.NewRequest(http.MethodGet, "/preview-token", nil)
	c.Request = c.Request.WithContext(testWorkspaceContext(t, "client-1"))
	createPreviewToken(c)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("CreatePreviewToken without path code = %d, want %d", rec.Code, http.StatusBadRequest)
	}

	// 2. Successful creation
	rec = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "uuid", Value: "client-1"}}
	c.Request = httptest.NewRequest(http.MethodGet, "/preview-token?path=%2Fetc%2Fhosts", nil)
	c.Request = c.Request.WithContext(testWorkspaceContext(t, "client-1"))
	createPreviewToken(c)
	if rec.Code != http.StatusOK {
		t.Fatalf("CreatePreviewToken code = %d, want %d", rec.Code, http.StatusOK)
	}

	previewTokenMu.Lock()
	var createdToken string
	for token, item := range previewTokens {
		if item.ClientUUID == "client-1" && item.Path == "/etc/hosts" {
			createdToken = token
			break
		}
	}
	previewTokenMu.Unlock()
	if createdToken == "" {
		t.Fatal("expected preview token to be recorded in memory")
	}

	// 3. Different client attempting to consume preview token is rejected with 401
	rec = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "uuid", Value: "client-different"}}
	c.Request = httptest.NewRequest(http.MethodGet, "/preview?preview_token="+createdToken, nil)
	PreviewDownload(c)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("PreviewDownload with wrong client code = %d, want %d", rec.Code, http.StatusUnauthorized)
	}

	// 4. Expired token rejected
	previewTokenMu.Lock()
	previewTokens["expired-token"] = previewToken{
		ClientUUID: "client-1",
		Path:       "/etc/hosts",
		ExpiresAt:  time.Now().Add(-time.Hour),
	}
	previewTokenMu.Unlock()

	rec = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "uuid", Value: "client-1"}}
	c.Request = httptest.NewRequest(http.MethodGet, "/preview?preview_token=expired-token", nil)
	PreviewDownload(c)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("PreviewDownload with expired token code = %d, want %d", rec.Code, http.StatusUnauthorized)
	}

	// 5. Token expires after previewTokenMaxUses is exhausted and TTL is bounded to 2 minutes
	if previewTokenTTL != 2*time.Minute {
		t.Fatalf("previewTokenTTL = %s, want 2m", previewTokenTTL)
	}
	previewTokenMu.Lock()
	previewTokens["single-use-token"] = previewToken{
		ClientUUID:    "client-1",
		Path:          "/etc/hosts",
		ExpiresAt:     time.Now().Add(previewTokenTTL),
		RemainingUses: 1,
	}
	previewTokenMu.Unlock()

	// First use consumes the last remaining use (grant is nil so it returns 401, but token must be evicted)
	rec = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "uuid", Value: "client-1"}}
	c.Request = httptest.NewRequest(http.MethodGet, "/preview?preview_token=single-use-token", nil)
	PreviewDownload(c)
	previewTokenMu.Lock()
	_, stillPresent := previewTokens["single-use-token"]
	previewTokenMu.Unlock()
	if stillPresent {
		t.Fatal("preview token was not evicted after exhausting RemainingUses")
	}
}

func TestCancelUploadReleasesSlot(t *testing.T) {
	resetUploadSessionsForTest()
	t.Cleanup(resetUploadSessionsForTest)

	session, created, err := acquireUploadSession("", "client-cancel", "/tmp/file.bin", 1024, 0)
	if err != nil || !created {
		t.Fatalf("acquire upload session: created=%v err=%v", created, err)
	}

	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "uuid", Value: "client-cancel"}}
	c.Request = httptest.NewRequest(http.MethodPost, "/upload?operation=cancel&upload_id="+session.ID, nil)

	c.Request = c.Request.WithContext(testWorkspaceContext(t, "client-cancel"))
	session.WorkspaceID = workspace.FromContext(c.Request.Context()).ID
	withDispatcher(t, func(agent string, assignment *filev1.FileAssignment) bool {
		return Resolve(agent, &filev1.AgentFileEvent{RequestId: assignment.GetRequestId(), Success: true})
	})
	cancelUpload(c, "client-cancel")
	if rec.Code != http.StatusOK {
		t.Fatalf("cancelUpload status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	// Verify session slot was released
	uploadMu.Lock()
	_, exists := uploadSessions[session.ID]
	uploadMu.Unlock()
	if exists {
		t.Fatal("upload session still exists after cancel")
	}

	// Can acquire maxConcurrentUploads sessions again without slot exhaustion
	for i := 0; i < maxConcurrentUploads; i++ {
		_, _, err := acquireUploadSession("", "client-cancel", fmt.Sprintf("/tmp/f%d", i), 100, 0)
		if err != nil {
			t.Fatalf("slot %d failed after cancel: %v", i, err)
		}
	}
}

func resetUploadSessionsForTest() {
	uploadMu.Lock()
	uploadSessions = make(map[string]*uploadSession)
	for len(uploadSlots) > 0 {
		<-uploadSlots
	}
	uploadMu.Unlock()
}

func TestExpiredUploadRetriesAfterRestartWithoutHumanGrant(t *testing.T) {
	t.Chdir(t.TempDir())
	resetUploadSessionsForTest()
	t.Cleanup(resetUploadSessionsForTest)
	ensureUploadSessionDirectory()
	record := &uploadSession{
		ID: "expired-fixture", UUID: "agent-1", Path: "/files/fixture",
		WorkspaceID: "previous-workspace", SystemUser: "original-user",
		ExpiresAt: time.Now().Add(-time.Minute),
	}
	if err := saveUploadSession(record); err != nil {
		t.Fatal(err)
	}
	withDispatcher(t, func(agent string, assignment *filev1.FileAssignment) bool {
		t.Fatal("offline dispatch should be disabled")
		return false
	})
	SetDispatcher(nil)
	if _, _, err := acquireUploadSession(record.ID, record.UUID, "", 0, 0, record.WorkspaceID); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("expired session remained usable: %v", err)
	}
	SweepExpiredUploads(context.Background(), time.Now(), "")
	if _, err := loadUploadSession(record.ID); err != nil {
		t.Fatalf("offline cleanup did not preserve the retry record: %v", err)
	}

	calls := 0
	SetDispatcher(func(agent string, assignment *filev1.FileAssignment) bool {
		calls++
		cancel := assignment.GetUploadCancel()
		if agent != record.UUID || assignment.GetWorkspaceId() != record.WorkspaceID ||
			assignment.GetSystemUser() != record.SystemUser || cancel.GetUploadId() != record.ID ||
			cancel.GetPath() != record.Path || !IsUploadCleanup(agent, assignment) ||
			IsUploadCleanup("other-agent", assignment) || IsUploadCleanup(agent, proto.CloneOf(assignment)) {
			t.Fatalf("cleanup lost its original binding: %+v", assignment)
		}
		return Resolve(agent, &filev1.AgentFileEvent{RequestId: assignment.GetRequestId(), Success: true})
	})
	SweepExpiredUploads(context.Background(), time.Now(), "")
	if calls != 1 {
		t.Fatalf("cleanup dispatched %d operations", calls)
	}
	if _, err := loadUploadSession(record.ID); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("acknowledged cleanup retained a retry record: %v", err)
	}
}

func TestExpiredUploadWithoutOriginalSystemUserIsPreserved(t *testing.T) {
	t.Chdir(t.TempDir())
	resetUploadSessionsForTest()
	t.Cleanup(resetUploadSessionsForTest)
	ensureUploadSessionDirectory()
	record := &uploadSession{
		ID: "legacy-expired", UUID: "agent-1", Path: "/files/fixture",
		WorkspaceID: "previous-workspace", ExpiresAt: time.Now().Add(-time.Minute),
	}
	if err := saveUploadSession(record); err != nil {
		t.Fatal(err)
	}
	withDispatcher(t, func(string, *filev1.FileAssignment) bool {
		t.Error("legacy record without a system user authorized remote cleanup")
		return false
	})
	SweepExpiredUploads(context.Background(), time.Now(), "")
	if _, err := loadUploadSession(record.ID); err != nil {
		t.Fatalf("uncleaned legacy record was lost: %v", err)
	}
}

func TestUploadInitMinChunkSizeContentLengthOrderAndCancelError(t *testing.T) {
	t.Chdir(t.TempDir())
	resetUploadSessionsForTest()
	t.Cleanup(resetUploadSessionsForTest)
	gin.SetMode(gin.TestMode)

	// M-116: chunk_size < MinTransferChunkSize (e.g. 1) must be rejected with 400.
	ctx := testWorkspaceContext(t, "agent-1")
	initRec := httptest.NewRecorder()
	initCtx, _ := gin.CreateTestContext(initRec)
	initCtx.Request = httptest.NewRequest(http.MethodPost, "/api/admin/client/agent-1/file/upload?operation=init", strings.NewReader(`{"path":"/tmp/big","size":1024,"chunk_size":1}`)).WithContext(ctx)
	initCtx.Request.Header.Set("Content-Type", "application/json")
	initRemoteUpload(initCtx, "agent-1")
	if initRec.Code != http.StatusBadRequest {
		t.Fatalf("init chunk_size=1 status = %d, want 400 (%s)", initRec.Code, initRec.Body.String())
	}

	// M-117a: mismatched Content-Length must reject before extending ExpiresAt.
	session, _, err := acquireUploadSession("", "agent-1", "/tmp/big", MinTransferChunkSize*2, 0, workspace.FromContext(ctx).ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { finishUploadSession(session) })
	origExpiry := time.Now().Add(time.Minute)
	session.ChunkSize = MinTransferChunkSize
	session.ExpiresAt = origExpiry
	if err := saveUploadSession(session); err != nil {
		t.Fatal(err)
	}
	badRec := httptest.NewRecorder()
	badCtx, _ := gin.CreateTestContext(badRec)
	badCtx.Request = httptest.NewRequest(http.MethodPut, fmt.Sprintf("/upload?operation=chunk&upload_id=%s&chunk_index=0", session.ID), strings.NewReader("short")).WithContext(ctx)
	uploadRemoteChunkStream(badCtx, "agent-1")
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("bad Content-Length status = %d, want 400 (%s)", badRec.Code, badRec.Body.String())
	}
	if !session.ExpiresAt.Equal(origExpiry) {
		t.Fatalf("ExpiresAt changed on rejected chunk: got %v, want %v", session.ExpiresAt, origExpiry)
	}

	// M-117b: failed remote upload_cancel must return error status (not 200 cancelled:true).
	withDispatcher(t, func(agent string, assignment *filev1.FileAssignment) bool {
		return Resolve(agent, &filev1.AgentFileEvent{RequestId: assignment.GetRequestId(), Error: "agent offline"})
	})
	cancelRec := httptest.NewRecorder()
	cancelCtx, _ := gin.CreateTestContext(cancelRec)
	cancelCtx.Request = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/upload?operation=cancel&upload_id=%s", session.ID), nil).WithContext(ctx)
	cancelUpload(cancelCtx, "agent-1")
	if cancelRec.Code == http.StatusOK {
		t.Fatalf("failed upload_cancel returned 200 OK: %s", cancelRec.Body.String())
	}
}

func TestUploadChunkRejectsChunkedAndOfflineWithoutExtendingTTLOrLeakingSlot(t *testing.T) {
	t.Chdir(t.TempDir())
	resetUploadSessionsForTest()
	t.Cleanup(resetUploadSessionsForTest)
	gin.SetMode(gin.TestMode)

	ctx := testWorkspaceContext(t, "agent-chunked")
	session, _, err := acquireUploadSession("", "agent-chunked", "/tmp/big", MinTransferChunkSize*2, 0, workspace.FromContext(ctx).ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { finishUploadSession(session) })
	origExpiry := time.Now().Add(time.Minute).Truncate(time.Millisecond)
	session.ChunkSize = MinTransferChunkSize
	session.ExpiresAt = origExpiry
	session.SystemUser = workspace.FromContext(ctx).Binding.SystemUser
	if err := saveUploadSession(session); err != nil {
		t.Fatal(err)
	}

	dispatchCalls := 0
	withDispatcher(t, func(agent string, assignment *filev1.FileAssignment) bool {
		dispatchCalls++
		return false
	})

	// 1. Transfer-Encoding: chunked (ContentLength == -1) must return 411 without
	//    touching ExpiresAt, allocating a relay slot, or invoking dispatcher.
	beforeSlots := len(streamSlots)
	chunkedRec := httptest.NewRecorder()
	chunkedCtx, _ := gin.CreateTestContext(chunkedRec)
	chunkedReq := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/upload?operation=chunk&upload_id=%s&chunk_index=0", session.ID), strings.NewReader("0123456789")).WithContext(ctx)
	chunkedReq.ContentLength = -1
	chunkedReq.TransferEncoding = []string{"chunked"}
	chunkedCtx.Request = chunkedReq
	uploadRemoteChunkStream(chunkedCtx, "agent-chunked")

	if chunkedRec.Code != http.StatusLengthRequired {
		t.Fatalf("chunked upload status = %d, want 411 (%s)", chunkedRec.Code, chunkedRec.Body.String())
	}
	if len(streamSlots) != beforeSlots {
		t.Fatalf("stream slot leaked on chunked rejection: before=%d after=%d", beforeSlots, len(streamSlots))
	}
	if dispatchCalls != 0 {
		t.Fatalf("dispatcher called %d times on rejected chunked upload, want 0", dispatchCalls)
	}
	if !session.ExpiresAt.Equal(origExpiry) {
		t.Fatalf("in-memory ExpiresAt changed on chunked upload: got %v, want %v", session.ExpiresAt, origExpiry)
	}
	persisted, err := loadUploadSession(session.ID)
	if err != nil {
		t.Fatalf("loadUploadSession: %v", err)
	}
	if !persisted.ExpiresAt.Equal(origExpiry) {
		t.Fatalf("disk ExpiresAt changed on chunked upload: got %v, want %v", persisted.ExpiresAt, origExpiry)
	}

	// 2. Exact Content-Length against an offline agent (503) must NOT extend ExpiresAt.
	offlineRec := httptest.NewRecorder()
	offlineCtx, _ := gin.CreateTestContext(offlineRec)
	offlineReq := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/upload?operation=chunk&upload_id=%s&chunk_index=0", session.ID), bytes.NewReader(make([]byte, MinTransferChunkSize))).WithContext(ctx)
	offlineReq.ContentLength = MinTransferChunkSize
	offlineCtx.Request = offlineReq
	uploadRemoteChunkStream(offlineCtx, "agent-chunked")

	if offlineRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("offline upload status = %d, want 503 (%s)", offlineRec.Code, offlineRec.Body.String())
	}
	if !session.ExpiresAt.Equal(origExpiry) {
		t.Fatalf("in-memory ExpiresAt extended on failed offline chunk: got %v, want %v", session.ExpiresAt, origExpiry)
	}
	persisted, err = loadUploadSession(session.ID)
	if err != nil {
		t.Fatalf("loadUploadSession after offline chunk: %v", err)
	}
	if !persisted.ExpiresAt.Equal(origExpiry) {
		t.Fatalf("disk ExpiresAt extended on failed offline chunk: got %v, want %v", persisted.ExpiresAt, origExpiry)
	}

	// 3. SweepExpiredUploads must not cancel or delete an in-memory session with activeChunks > 0
	//    even when its persisted ExpiresAt is already in the past.
	pastExpiry := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	session.mu.Lock()
	session.ExpiresAt = pastExpiry
	session.activeChunks = 1
	if err := saveUploadSession(session); err != nil {
		session.mu.Unlock()
		t.Fatal(err)
	}
	session.mu.Unlock()
	t.Cleanup(func() {
		session.mu.Lock()
		session.activeChunks = 0
		session.mu.Unlock()
	})

	cancelCalls := 0
	withDispatcher(t, func(agent string, assignment *filev1.FileAssignment) bool {
		if assignment.GetOperation() == filev1.FileOperation_FILE_OPERATION_UPLOAD_CANCEL {
			cancelCalls++
		}
		return Resolve(agent, &filev1.AgentFileEvent{RequestId: assignment.GetRequestId(), Success: true})
	})
	SweepExpiredUploads(context.Background(), time.Now(), "")
	if cancelCalls != 0 {
		t.Fatalf("SweepExpiredUploads cancelled active in-memory upload session (%d calls)", cancelCalls)
	}
	if _, err := loadUploadSession(session.ID); err != nil {
		t.Fatalf("SweepExpiredUploads deleted disk metadata for active in-memory session: %v", err)
	}
}
