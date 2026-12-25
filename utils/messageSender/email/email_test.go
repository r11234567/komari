package email

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSendTextMessageRejectsHeaderInjectionBeforeDial(t *testing.T) {
	base := Addition{
		Host:     "smtp.example.test",
		Port:     25,
		Sender:   "sender@example.test",
		Receiver: "receiver@example.test",
		Username: "sender@example.test",
		Password: "secret",
	}
	tests := []struct {
		name   string
		config Addition
		title  string
	}{
		{name: "subject", config: base, title: "notice\r\nBcc: victim@example.test"},
		{name: "sender", config: func() Addition { value := base; value.Sender += "\r\nBcc: victim@example.test"; return value }()},
		{name: "recipient", config: func() Addition { value := base; value.Receiver += "\r\nBcc: victim@example.test"; return value }()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := (&EmailSender{Addition: test.config}).SendTextMessage("body", test.title)
			if err == nil || !strings.Contains(err.Error(), "line break") && !strings.Contains(err.Error(), "invalid sender") {
				t.Fatalf("header injection error=%v", err)
			}
		})
	}
}

func TestEmailSenderContextCancelAbortsDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		time.Sleep(5 * time.Second)
	}()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	sender := &EmailSender{Addition: Addition{
		Host:     host,
		Port:     port,
		Sender:   "sender@example.test",
		Receiver: "receiver@example.test",
		Username: "sender@example.test",
		Password: "secret",
	}}
	err = sender.SendTextMessageContext(ctx, "body", "subject")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected context deadline error")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("context cancel did not abort SMTP promptly: elapsed=%v err=%v", elapsed, err)
	}
}
