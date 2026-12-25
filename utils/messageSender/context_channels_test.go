package messageSender

import (
	"context"
	"errors"
	"testing"

	"github.com/komari-monitor/komari/utils/messageSender/bark"
	"github.com/komari-monitor/komari/utils/messageSender/factory"
	"github.com/komari-monitor/komari/utils/messageSender/serverchan3"
	"github.com/komari-monitor/komari/utils/messageSender/serverchanturbo"
	"github.com/komari-monitor/komari/utils/messageSender/telegram"
)

func TestHTTPChannelsRespectContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	senders := []struct {
		name   string
		sender factory.IContextMessageSender
	}{
		{"bark", &bark.BarkSender{}},
		{"telegram", &telegram.TelegramSender{}},
		{"serverchan3", &serverchan3.ServerChan3Sender{}},
		{"serverchanturbo", &serverchanturbo.ServerChanTurboSender{}},
	}
	for _, tc := range senders {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.sender.SendTextMessageContext(ctx, "hello", "title"); !errors.Is(err, context.Canceled) {
				t.Fatalf("%s error = %v, want context.Canceled", tc.name, err)
			}
		})
	}
}
