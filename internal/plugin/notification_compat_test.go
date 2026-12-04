package plugin

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/utils/messageSender"
	"github.com/stretchr/testify/require"
)

func TestOriginalNotificationPackagesDeliverToLocalFixtures(t *testing.T) {
	directory := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if directory == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	withTempDataDir(t)
	Init(gin.New())
	// Only the test instances may contact the synthetic local providers.
	t.Setenv("KOMARI_PLUGIN_ALLOW_PRIVATE_NET", "true")
	notification := messageSender.Notification{Title: "Compatibility title", Message: "Compatibility body"}

	for _, fixture := range []struct {
		short, channel, path string
		config               func(string) map[string]any
	}{
		{"bark-plus", "bark", "/push", func(url string) map[string]any { return map[string]any{"server_url": url, "device_key": "fixture"} }},
		{"gotify-notification-plugin", "gotify", "/message", func(url string) map[string]any { return map[string]any{"server_url": url, "token": "fixture"} }},
		{"serverchan3-notification-plugin", "Server酱³", "/fixture.send", func(url string) map[string]any { return map[string]any{"api_url": url + "/fixture.send"} }},
		{"serverchanturbo-notification-plugin", "Server酱Turbo", "/fixture.send", func(url string) map[string]any { return map[string]any{"api_url": url + "/fixture.send"} }},
		{"telegram-notification-plugin", "telegram", "/bot123:fixture/sendMessage", func(url string) map[string]any {
			return map[string]any{"endpoint": url + "/bot", "bot_token": "123:fixture", "chat_id": "123"}
		}},
	} {
		t.Run(fixture.channel, func(t *testing.T) {
			type delivery struct{ method, path, body string }
			got := make(chan delivery, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				body, _ := io.ReadAll(io.LimitReader(req.Body, 8<<10))
				select {
				case got <- delivery{req.Method, req.URL.Path, string(body)}:
				default:
				}
				w.Header().Set("Content-Type", "application/json")
				if fixture.short == "bark-plus" {
					_, _ = io.WriteString(w, `{"code":200,"message":"success"}`)
					return
				}
				_, _ = io.WriteString(w, `{"code":0,"message":"success","ok":true}`)
			}))
			defer server.Close()
			activateNotificationFixture(t, directory, fixture.short, fixture.channel, fixture.config(server.URL))
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			require.NoError(t, messageSender.CallNotificationChannel(ctx, fixture.channel, notification))
			select {
			case sent := <-got:
				require.Equal(t, http.MethodPost, sent.method)
				require.Equal(t, fixture.path, sent.path)
				require.Contains(t, strings.ReplaceAll(sent.body, "+", " "), notification.Message)
			default:
				t.Fatal("notification did not reach its provider")
			}
		})
	}
}

func TestOriginalEmailNotificationPackageUsesSTARTTLS(t *testing.T) {
	directory := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if directory == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	if os.Getenv("KOMARI_TEST_SMTP_FIXTURE_CHILD") != "1" {
		// Keep the process-wide fallback roots isolated from other plugin tests.
		// TestSandboxWorkerProcess provides a separate sandboxed STARTTLS case.
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOriginalEmailNotificationPackageUsesSTARTTLS$", "-test.v")
		cmd.Dir = t.TempDir()
		cmd.Env = append(os.Environ(), "KOMARI_TEST_SMTP_FIXTURE_CHILD=1", "KOMARI_TEST_PLUGIN_WORKER=0",
			"GODEBUG="+strings.TrimPrefix(os.Getenv("GODEBUG")+",x509usefallbackroots=1", ","))
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		return
	}
	withTempDataDir(t)
	Init(gin.New())
	t.Setenv("KOMARI_PLUGIN_ALLOW_PRIVATE_NET", "true")
	certificate := httptest.NewTLSServer(http.NotFoundHandler())
	defer certificate.Close()
	pool := x509.NewCertPool()
	pool.AddCert(certificate.Certificate())
	x509.SetFallbackRoots(pool)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	finished := make(chan error, 1)
	go func() {
		finished <- startTLSSMTPFixture(listener, certificate.TLS.Certificates[0])
	}()

	activateNotificationFixture(t, directory, "email-notification-plugin", "email", map[string]any{
		"host": "127.0.0.1", "port": listener.Addr().(*net.TCPAddr).Port, "username": "fixture", "password": "fixture",
		"sender": "source@example.test", "receiver": "target@example.test", "use_ssl": true, "use_login_auth": false,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	err = messageSender.CallNotificationChannel(ctx, "email", messageSender.Notification{Title: "Compatibility title", Message: "Compatibility body"})
	if err != nil {
		select {
		case peerErr := <-finished:
			t.Fatalf("SMTP send: %v, peer: %v", err, peerErr)
		default:
			t.Fatal(err)
		}
	}
	select {
	case peerErr := <-finished:
		require.NoError(t, peerErr)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func activateNotificationFixture(t *testing.T, directory, short, channel string, config map[string]any) {
	t.Helper()
	staged, err := InstallOrStageZip(filepath.Join(directory, short+".zip"), "market fixture", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(staged.Short, staged.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	payload, err := json.Marshal(config)
	require.NoError(t, err)
	require.NoError(t, database.SaveMessageSenderConfig(&models.MessageSenderProvider{Name: channel, Addition: string(payload)}))
	t.Cleanup(func() {
		require.NoError(t, SetEnabled(short, false, false))
		require.NoError(t, dbcore.GetDBInstance().Delete(&models.MessageSenderProvider{Name: channel}).Error)
	})
}

func startTLSSMTPFixture(listener net.Listener, certificate tls.Certificate) error {
	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(7 * time.Second)); err != nil {
		return err
	}
	reader := bufio.NewReader(conn)
	exchange := func(wantPrefix, response string) error {
		if wantPrefix != "" {
			line, err := reader.ReadString('\n')
			if err != nil || !strings.HasPrefix(line, wantPrefix) {
				return fmt.Errorf("expected SMTP %s: %v", wantPrefix, err)
			}
		}
		_, err := io.WriteString(conn, response)
		return err
	}
	for _, step := range [][2]string{{"", "220 localhost fixture\r\n"}, {"EHLO ", "250-localhost\r\n250 STARTTLS\r\n"}, {"STARTTLS\r\n", "220 Begin TLS\r\n"}} {
		if err := exchange(step[0], step[1]); err != nil {
			return err
		}
	}
	secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
	if err := secure.Handshake(); err != nil {
		return err
	}
	conn, reader = secure, bufio.NewReader(secure)
	for _, step := range [][2]string{
		{"EHLO ", "250-localhost\r\n250 AUTH PLAIN\r\n"}, {"AUTH PLAIN ", "235 Authenticated\r\n"},
		{"MAIL FROM:<source@example.test>", "250 OK\r\n"}, {"RCPT TO:<target@example.test>", "250 OK\r\n"}, {"DATA\r\n", "354 Send data\r\n"},
	} {
		if err := exchange(step[0], step[1]); err != nil {
			return err
		}
	}
	var data strings.Builder
	for data.Len() < 8192 {
		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		if line == ".\r\n" {
			if !strings.Contains(data.String(), "Subject: Compatibility title\r\n") || !strings.Contains(data.String(), base64.StdEncoding.EncodeToString([]byte("Compatibility body"))) {
				return fmt.Errorf("SMTP payload did not contain the notification")
			}
			if err := exchange("", "250 Accepted\r\n"); err != nil {
				return err
			}
			return exchange("QUIT\r\n", "221 Goodbye\r\n")
		}
		data.WriteString(line)
	}
	return fmt.Errorf("SMTP test message exceeded 8192 bytes")
}
