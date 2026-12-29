package connectapi

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/internal/diagnosticrecords"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/r11234567/komari-proto/diagnostics"
	"github.com/r11234567/komari-proto/signatures"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	sealedRecordProcedure   = "/komari.diag.v1.SealedRecordService/Submit"
	listSealedProcedure     = "/komari.diag.v1.SealedRecordService/List"
	downloadSealedProcedure = "/komari.diag.v1.SealedRecordService/Download"
)

func sealedRecordHandler(options ...connect.HandlerOption) http.Handler {
	return connect.NewUnaryHandler(sealedRecordProcedure, submitSealedRecord, options...)
}

func submitSealedRecord(ctx context.Context, request *connect.Request[wrapperspb.BytesValue]) (*connect.Response[wrapperspb.BytesValue], error) {
	node, err := requireAgent(rpc.MetaFromContext(ctx), "")
	if err != nil {
		return nil, err
	}
	allowed := flags.DiagnosticNodes
	if allowed == nil {
		allowed = strings.FieldsFunc(os.Getenv("KOMARI_PANEL_DIAGNOSTIC_NODES"), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' })
		allowed = append(allowed, os.Getenv("KOMARI_PANEL_DIAGNOSTIC_NODE"))
	}
	if node == "" || !slices.Contains(allowed, node) {
		return nil, connectError(connect.CodePermissionDenied, nil)
	}
	identity, err := uuid.Parse(node)
	if err != nil {
		return nil, connectError(connect.CodePermissionDenied, nil)
	}
	header, err := diagnostics.Inspect(request.Msg.GetValue())
	if err != nil || (header.Version == diagnostics.PostQuantumVersion) != onAgentPlane(ctx) {
		return nil, connectError(connect.CodeInvalidArgument, nil)
	}
	if !onAgentPlane(ctx) && !enrollment.AllowsLegacyAgentPlane() {
		return nil, connectError(connect.CodePermissionDenied, nil)
	}
	archive, err := openDiagnosticWriter(header.Version)
	if err != nil {
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	defer archive.Close()
	receipt, err := archive.Put(identity, request.Msg.GetValue())
	switch {
	case errors.Is(err, diagnosticrecords.ErrBusy):
		return nil, connectError(connect.CodeUnavailable, err)
	case errors.Is(err, diagnosticrecords.ErrFull):
		return nil, connectError(connect.CodeResourceExhausted, err)
	case errors.Is(err, diagnostics.ErrEnvelope):
		return nil, connectError(connect.CodeInvalidArgument, nil)
	case errors.Is(err, diagnosticrecords.ErrIdentity):
		return nil, connectError(connect.CodePermissionDenied, nil)
	case errors.Is(err, diagnosticrecords.ErrConflict):
		return nil, connectError(connect.CodeAlreadyExists, nil)
	case err != nil:
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	data, err := json.Marshal(receipt)
	if err != nil {
		return nil, connectError(connect.CodeInternal, nil)
	}
	return connect.NewResponse(wrapperspb.Bytes(data)), nil
}

func diagnosticSetting(flag, env string) string {
	if flag != "" {
		return flag
	}
	return strings.TrimSpace(os.Getenv(env))
}

func openDiagnosticWriter(version byte) (*diagnosticrecords.Archive, error) {
	path := diagnosticSetting(flags.DiagnosticArchive, "KOMARI_PANEL_DIAGNOSTIC_ARCHIVE")
	if version == diagnostics.PostQuantumVersion {
		key, err := readDiagnosticKey(diagnosticSetting(flags.DiagnosticReceiptKey, "KOMARI_PANEL_DIAGNOSTIC_PQ_SIGNING_KEY"), mldsa.PrivateKeySize)
		if err != nil {
			return nil, err
		}
		defer clear(key)
		return diagnosticrecords.OpenV2(path, key, nil)
	}
	key, err := diagnosticSigningKey(diagnosticSetting(flags.DiagnosticLegacySigningKey, "KOMARI_PANEL_DIAGNOSTIC_SIGNING_KEY"))
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return diagnosticrecords.Open(path, key)
}

func openDiagnosticArchive() (*diagnosticrecords.Archive, error) {
	path := diagnosticSetting(flags.DiagnosticArchive, "KOMARI_PANEL_DIAGNOSTIC_ARCHIVE")
	legacy, err := base64.StdEncoding.DecodeString(diagnosticSetting(flags.DiagnosticLegacyReceiptPublicKey, "KOMARI_PANEL_DIAGNOSTIC_LEGACY_RECEIPT_PUBLIC_KEY"))
	if err != nil {
		return nil, err
	}
	legacyPath := diagnosticSetting(flags.DiagnosticLegacySigningKey, "KOMARI_PANEL_DIAGNOSTIC_SIGNING_KEY")
	if legacyPath != "" && len(legacy) == 0 {
		legacyKey, err := diagnosticSigningKey(legacyPath)
		if err != nil {
			return nil, err
		}
		defer clear(legacyKey)
		legacy, err = signatures.Public(signatures.Ed25519, legacyKey)
		if err != nil {
			return nil, err
		}
	}
	var pqPublic []byte
	if pqPath := diagnosticSetting(flags.DiagnosticReceiptKey, "KOMARI_PANEL_DIAGNOSTIC_PQ_SIGNING_KEY"); pqPath != "" {
		key, err := readDiagnosticKey(pqPath, mldsa.PrivateKeySize)
		if err != nil {
			return nil, err
		}
		defer clear(key)
		pqPublic, err = signatures.Public(signatures.MLDSA65, key)
		if err != nil {
			return nil, err
		}
	}
	return diagnosticrecords.OpenReadOnly(path, pqPublic, legacy)
}

func requireDiagnosticAdmin(ctx context.Context) error {
	meta := rpc.MetaFromContext(ctx)
	if meta == nil || meta.Principal == nil || meta.Principal.Type != rpc.PrincipalUser || meta.SessionToken == "" || !meta.Principal.HasRole(rpc.RoleAdmin) {
		return connectError(connect.CodePermissionDenied, errors.New("an administrator browser session is required"))
	}
	return nil
}

func diagnosticTokenPrincipal(ctx context.Context, scope string) *rpc.Principal {
	meta := rpc.MetaFromContext(ctx)
	if meta == nil || meta.Principal == nil || meta.Principal.APIToken == nil {
		return nil
	}
	if !meta.Principal.HasAPIScope(scope) {
		return nil
	}
	return meta.Principal
}

func listSealedRecords(ctx context.Context, _ *connect.Request[wrapperspb.BytesValue]) (reply *connect.Response[wrapperspb.BytesValue], result error) {
	defer func() { auditArchiveAccess(ctx, "list", "", result) }()
	token := diagnosticTokenPrincipal(ctx, rpc.ScopeQGARead)
	if token == nil {
		if err := requireDiagnosticAdmin(ctx); err != nil {
			return nil, err
		}
	}
	if diagnosticSetting(flags.DiagnosticArchive, "KOMARI_PANEL_DIAGNOSTIC_ARCHIVE") == "" {
		return diagnosticReply([]byte("[]")), nil
	}
	archive, err := openDiagnosticArchive()
	if err != nil {
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	defer archive.Close()
	entries, err := archive.List()
	if err != nil {
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	if token != nil {
		filtered := make([]diagnosticrecords.Entry, 0, len(entries))
		for _, entry := range entries {
			if nodeID, ok := diagnosticrecords.NodeUUIDFromName(entry.Name); ok && token.AllowsAgent(nodeID) {
				filtered = append(filtered, entry)
			}
		}
		entries = filtered
	}
	encoded, err := json.Marshal(entries)
	if err != nil {
		return nil, connectError(connect.CodeInternal, nil)
	}
	return diagnosticReply(encoded), nil
}

func downloadSealedRecord(ctx context.Context, request *connect.Request[wrapperspb.BytesValue]) (reply *connect.Response[wrapperspb.BytesValue], result error) {
	name := string(request.Msg.GetValue())
	defer func() { auditArchiveAccess(ctx, "export", name, result) }()
	token := diagnosticTokenPrincipal(ctx, rpc.ScopeQGAArchivesRead)
	if token == nil {
		if err := requireDiagnosticAdmin(ctx); err != nil {
			return nil, err
		}
	}
	if !diagnosticrecords.ValidName(name) {
		return nil, connectError(connect.CodeInvalidArgument, nil)
	}
	if token != nil {
		nodeID, ok := diagnosticrecords.NodeUUIDFromName(name)
		if !ok || !token.AllowsAgent(nodeID) {
			return nil, connectError(connect.CodePermissionDenied, errors.New("API token cannot download archive for this node"))
		}
	} else {
		if err := verifyConnectHeaderCredential(ctx, request.Header(), "forensics:export", name); err != nil {
			return nil, err
		}
	}
	archive, err := openDiagnosticArchive()
	if err != nil {
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	defer archive.Close()
	data, err := archive.Download(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, connectError(connect.CodeNotFound, nil)
	}
	if err != nil {
		return nil, connectError(connect.CodeDataLoss, nil)
	}
	return diagnosticReply(data), nil
}

func auditArchiveAccess(ctx context.Context, action, name string, result error) {
	who := "unauthenticated"
	if m := rpc.MetaFromContext(ctx); m != nil {
		if m.Principal != nil && m.Principal.APIToken != nil {
			who = "api_token:" + m.Principal.APIToken.ID
		} else if m.UserUUID != "" {
			who = m.UserUUID
		}
	}
	status := "success"
	if result != nil {
		status = connect.CodeOf(result).String()
	}
	if diagnosticrecords.ValidName(name) {
		status += " " + name
	}
	auditlog.EventLog("info", "Diagnostic archive "+action+" by "+who+": "+status)
}

func diagnosticReply(data []byte) *connect.Response[wrapperspb.BytesValue] {
	reply := connect.NewResponse(wrapperspb.Bytes(data))
	reply.Header().Set("Cache-Control", "no-store")
	return reply
}

func diagnosticSigningKey(path string) (ed25519.PrivateKey, error) {
	return readDiagnosticKey(path, ed25519.PrivateKeySize)
}

func readDiagnosticKey(path string, size int) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || (info.Mode().Perm() != 0o600 && info.Mode().Perm() != 0o400) {
		return nil, diagnostics.ErrReceipt
	}
	key, err := io.ReadAll(io.LimitReader(file, int64(size+1)))
	if err != nil || len(key) != size {
		clear(key)
		return nil, diagnostics.ErrReceipt
	}
	return key, nil
}
