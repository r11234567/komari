package connectapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/internal/credentialaction"
	"github.com/komari-monitor/komari/internal/diagnosticrecords"
	credential "github.com/komari-monitor/komari/internal/trustedcredential"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/r11234567/komari-proto/diagnostics"
	"github.com/r11234567/komari-proto/signatures"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestPostQuantumArchiveMigration(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	classicPublic, classicSigning, err := signatures.Generate(signatures.Ed25519)
	require.NoError(t, err)
	pqPublic, pqSigning, err := signatures.Generate(signatures.MLDSA65)
	require.NoError(t, err)
	classicKey := filepath.Join(t.TempDir(), "classic")
	pqKey := filepath.Join(t.TempDir(), "pq")
	require.NoError(t, os.WriteFile(classicKey, classicSigning, 0o600))
	require.NoError(t, os.WriteFile(pqKey, pqSigning, 0o600))
	node := uuid.New()
	t.Setenv("KOMARI_PANEL_DIAGNOSTIC_NODE", node.String())
	t.Setenv("KOMARI_PANEL_DIAGNOSTIC_ARCHIVE", dir)
	t.Setenv("KOMARI_PANEL_DIAGNOSTIC_SIGNING_KEY", classicKey)
	t.Setenv("KOMARI_AGENT_PQ_LISTEN", "127.0.0.1:1")
	t.Setenv("KOMARI_AGENT_PQ_ALLOW_LEGACY", "1")
	t.Setenv("KOMARI_PANEL_DIAGNOSTIC_PQ_SIGNING_KEY", "")
	t.Setenv("KOMARI_PANEL_DIAGNOSTIC_LEGACY_RECEIPT_PUBLIC_KEY", "")

	legacy, _, err := diagnostics.GenerateKey()
	require.NoError(t, err)
	pq, _, err := diagnostics.GenerateKeyV2()
	require.NoError(t, err)
	legacyEnvelope, err := diagnostics.Seal(legacy, diagnostics.Header{Node: node, Stream: uuid.New(), Sequence: 1}, []byte("classic record"))
	require.NoError(t, err)
	pqEnvelope, err := diagnostics.SealV2(pq, diagnostics.Header{Node: node, Stream: uuid.New(), Sequence: 1}, []byte("PQ record"))
	require.NoError(t, err)
	classicCtx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{
		Principal: &rpc.Principal{Type: rpc.PrincipalAgent, ClientUUID: node.String()},
	})
	pqCtx := context.WithValue(classicCtx, agentPlaneKey{}, true)
	submit := func(ctx context.Context, envelope []byte) (*connect.Response[wrapperspb.BytesValue], error) {
		return submitSealedRecord(ctx, connect.NewRequest(wrapperspb.Bytes(envelope)))
	}
	resp, err := submit(classicCtx, legacyEnvelope)
	require.NoError(t, err)
	var receipt diagnostics.Receipt
	require.NoError(t, json.Unmarshal(resp.Msg.Value, &receipt))
	require.NoError(t, receipt.Verify(classicPublic, legacyEnvelope))
	_, err = submit(pqCtx, pqEnvelope)
	require.Equal(t, connect.CodeUnavailable, connect.CodeOf(err))
	_, err = submit(pqCtx, legacyEnvelope)
	require.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
	reader, err := openDiagnosticArchive()
	require.NoError(t, err)
	entries, err := reader.List()
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.NoError(t, reader.Close())

	t.Setenv("KOMARI_PANEL_DIAGNOSTIC_PQ_SIGNING_KEY", pqKey)
	resp, err = submit(pqCtx, pqEnvelope)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(resp.Msg.Value, &receipt))
	require.NoError(t, receipt.Verify(pqPublic, pqEnvelope))
	_, err = submit(classicCtx, legacyEnvelope)
	require.NoError(t, err)

	t.Setenv("KOMARI_AGENT_PQ_ALLOW_LEGACY", "")
	t.Setenv("KOMARI_PANEL_DIAGNOSTIC_SIGNING_KEY", "")
	t.Setenv("KOMARI_PANEL_DIAGNOSTIC_LEGACY_RECEIPT_PUBLIC_KEY", "  "+base64.StdEncoding.EncodeToString(classicPublic)+"\n")
	_, err = submit(classicCtx, legacyEnvelope)
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	reader, err = openDiagnosticArchive()
	require.NoError(t, err)
	defer reader.Close()
	for _, envelope := range [][]byte{legacyEnvelope, pqEnvelope} {
		header, err := diagnostics.Inspect(envelope)
		require.NoError(t, err)
		data, _, err := reader.Read(header)
		require.NoError(t, err)
		require.Equal(t, envelope, data)
	}
}

func TestSubmitSealedRecordsBindsRegisteredNode(t *testing.T) {
	node := uuid.New()
	public, signing, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	local := t.TempDir()
	archive := filepath.Join(local, "records")
	if err := os.Mkdir(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(local, "receipt-key")
	if err := os.WriteFile(key, signing, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KOMARI_PANEL_DIAGNOSTIC_NODE", node.String())
	t.Setenv("KOMARI_PANEL_DIAGNOSTIC_SIGNING_KEY", key)
	t.Setenv("KOMARI_PANEL_DIAGNOSTIC_ARCHIVE", archive)
	panelPublic, panelPrivate, err := diagnostics.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	header := diagnostics.Header{Node: node, Stream: uuid.New(), Sequence: 1}
	data := []byte("generated diagnostic fixture")
	sealed, err := diagnostics.Seal(panelPublic, header, data)
	if err != nil {
		t.Fatal(err)
	}
	req := func() *connect.Request[wrapperspb.BytesValue] { return connect.NewRequest(wrapperspb.Bytes(sealed)) }
	if _, err := submitSealedRecord(context.Background(), req()); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("unauthenticated upload: %v", err)
	}
	ctx := func(id string) context.Context {
		return rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{
			Principal: &rpc.Principal{Type: rpc.PrincipalAgent, ClientUUID: id},
		})
	}
	if _, err := submitSealedRecord(ctx(uuid.NewString()), req()); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("different enrolled node: %v", err)
	}
	accepted, err := submitSealedRecord(ctx(node.String()), req())
	if err != nil {
		t.Fatal(err)
	}
	var receipt diagnostics.Receipt
	if err := json.Unmarshal(accepted.Msg.Value, &receipt); err != nil || receipt.Verify(public, sealed) != nil {
		t.Fatalf("verify panel receipt: %v", err)
	}
	again, err := submitSealedRecord(ctx(node.String()), req())
	if err != nil || !bytes.Equal(again.Msg.GetValue(), accepted.Msg.GetValue()) {
		t.Fatalf("resubmission changed receipt: %v", err)
	}
	entries, err := os.ReadDir(archive)
	if len(entries) > 0 && entries[0].Name() == ".publish.lock" {
		entries = entries[1:]
	}
	if err != nil || len(entries) != 1 || !strings.HasSuffix(entries[0].Name(), ".tar.gz") {
		t.Fatalf("archive entries = %d, err = %v", len(entries), err)
	}
	disk, err := os.ReadFile(filepath.Join(archive, entries[0].Name()))
	if err != nil || bytes.Contains(disk, data) {
		t.Fatalf("unexpected archive content: %v", err)
	}
	_, receiptOnDisk, envelope, err := diagnosticrecords.VerifyBundle(bytes.NewReader(disk), public)
	if err != nil || !bytes.Equal(envelope, sealed) || !bytes.Equal(receiptOnDisk.Signature, receipt.Signature) {
		t.Fatalf("archive signature or envelope failed verification: %v", err)
	}
	_, recovered, err := diagnostics.Open(panelPrivate, envelope)
	if err != nil || !bytes.Equal(data, recovered) {
		t.Fatalf("panel private key could not open archive: %v", err)
	}
	admin, _, _ := actionFixture(t)
	listReq := connect.NewRequest(wrapperspb.Bytes(nil))
	if _, err := listSealedRecords(ctx(node.String()), listReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("agent could list private archives: %v", err)
	}
	listed, err := listSealedRecords(admin, listReq)
	if err != nil {
		t.Fatal(err)
	}
	var index []diagnosticrecords.Entry
	if err := json.Unmarshal(listed.Msg.Value, &index); err != nil || len(index) != 1 || index[0].Name != entries[0].Name() {
		t.Fatalf("invalid archive index: %v", err)
	}
	download := connect.NewRequest(wrapperspb.Bytes([]byte(index[0].Name)))
	if _, err := downloadSealedRecord(admin, download); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("download without credential proof or sudo: %v", err)
	}
	proof := actionAuthorization(t, admin, credential.SensitiveOperation, credentialaction.ScopedResource("forensics:export", index[0].Name))
	download.Header().Set(credentialaction.Header, proof)
	down, err := downloadSealedRecord(admin, download)
	if err != nil || !bytes.Equal(down.Msg.GetValue(), disk) {
		t.Fatalf("authorized download changed the original archive: %v", err)
	}
	if _, err := downloadSealedRecord(admin, download); err == nil {
		t.Fatal("replayed evidence export confirmation")
	}
	// Active sudo window allows headerless export without hitting a legacy empty-header guard.
	sudoDownload := connect.NewRequest(wrapperspb.Bytes([]byte(index[0].Name)))
	sudoDown, err := downloadSealedRecord(admin, sudoDownload)
	if err != nil || !bytes.Equal(sudoDown.Msg.GetValue(), disk) {
		t.Fatalf("active sudo download failed: %v", err)
	}
}
