package connectapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/enrollment"
	agentRuntime "github.com/komari-monitor/komari/web/agent"
	"github.com/komari-monitor/komari/web/api"
	"github.com/r11234567/komari-proto/agenttransport"
	"github.com/r11234567/komari-proto/signatures"
	"github.com/stretchr/testify/require"
)

func TestPostQuantumAgentBinaryReenrollAndReport(t *testing.T) {
	binary := os.Getenv("KOMARI_TEST_PQ_AGENT_BINARY")
	if binary == "" {
		t.Skip("set KOMARI_TEST_PQ_AGENT_BINARY to the built Agent under test")
	}
	node, _, err := clients.CreateClientWithName("post-quantum binary qualification")
	require.NoError(t, err)
	public, private, err := signatures.Generate(signatures.Ed25519)
	require.NoError(t, err)
	legacy, err := enrollment.Begin(public, "legacy-fixture", int32(signatures.Ed25519), enrollment.Attempt{})
	require.NoError(t, err)
	_, err = enrollment.Approve(legacy.UserCode, node, "test-admin", false)
	require.NoError(t, err)
	_, old, err := enrollment.Poll(legacy.DeviceCode)
	require.NoError(t, err)
	require.NotNil(t, old)

	t.Setenv("KOMARI_PANEL_ORIGIN", "https://panel.example")
	t.Setenv("KOMARI_AGENT_PQ_LISTEN", "127.0.0.1:0")
	t.Setenv("KOMARI_AGENT_PQ_ALLOW_LEGACY", "")
	router := gin.New()
	router.Use(api.APIAuthenticationMiddleware(), api.IdentityMiddleware(), RequireAgentPlane)
	Register(router)
	router.GET("/ping", func(c *gin.Context) {
		AdvertiseAgentProof(c)
		c.Status(http.StatusOK)
	})
	server := httptest.NewUnstartedServer(AgentPlane(router))
	cfg, caFile := pqAgentTestCertificate(t)
	server.TLS = cfg
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	dir := t.TempDir()
	credentialPath, statePath := filepath.Join(dir, "credentials.json"), filepath.Join(dir, "privileged.json")
	data, err := json.Marshal(map[string]any{
		"endpoint": "https://legacy.example", "agent_id": node, "key_id": "legacy-fixture",
		"public_key": base64.StdEncoding.EncodeToString(public), "private_key": base64.StdEncoding.EncodeToString(private),
		"access_token": old.AccessToken, "refresh_token": old.RefreshToken,
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(credentialPath, data, 0o600))
	require.NoError(t, os.WriteFile(statePath, []byte(`{"applied_revision":5,"active":{"webssh_enabled":true}}`), 0o600))

	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	options := []string{"--credentials-file", credentialPath, "--privileged-state-file", statePath,
		"--runtime-state-file", filepath.Join(dir, "runtime.json"), "--replay-state-file", filepath.Join(dir, "replay.json")}
	newCommand := func(args ...string) *exec.Cmd {
		command := exec.CommandContext(ctx, binary, append(append([]string(nil), options...), args...)...)
		command.Env = append(os.Environ(), "HOME="+dir, "USERPROFILE="+dir, "XDG_CONFIG_HOME="+dir, agenttransport.RootFileEnv+"=")
		return command
	}
	reauth := newCommand("reauth", "--pq-endpoint", server.URL)
	reauth.Env = append(reauth.Env, agenttransport.RootFileEnv+"="+caFile)
	output, err := reauth.StdoutPipe()
	require.NoError(t, err)
	var stderr bytes.Buffer
	reauth.Stderr = &stderr
	require.NoError(t, reauth.Start())
	scanner := bufio.NewScanner(output)
	var approvalErr error
	for scanner.Scan() {
		const label = "Verification code: "
		if line := scanner.Text(); len(line) > len(label) && line[:len(label)] == label {
			_, approvalErr = enrollment.Approve(line[len(label):], node, "test-admin", false)
			if approvalErr != nil {
				cancel()
			}
		}
	}
	err = reauth.Wait()
	require.NoError(t, approvalErr)
	require.NoError(t, scanner.Err())
	require.NoError(t, err, "%s", stderr.String())
	credential, err := enrollment.GetCredential(node)
	require.NoError(t, err)
	require.EqualValues(t, signatures.MLDSA65, credential.KeyAlgorithm)
	_, _, err = enrollment.LookupAccessToken(old.AccessToken)
	require.Error(t, err)
	data, err = os.ReadFile(statePath)
	require.NoError(t, err)
	require.NotContains(t, string(data), `"webssh_enabled":true`)

	daemon := newCommand()
	log := new(pqBinaryLog)
	daemon.Stdout, daemon.Stderr = log, log
	require.NoError(t, daemon.Start())
	t.Cleanup(func() { _ = daemon.Process.Kill(); _ = daemon.Wait() })
	require.Eventually(t, func() bool {
		return agentRuntime.GetLatestReport()[node] != nil
	}, 20*time.Second, 100*time.Millisecond, "Agent did not report with its persisted post-quantum identity\n%s", log)
}

type pqBinaryLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *pqBinaryLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *pqBinaryLog) Write(data []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(data)
}
