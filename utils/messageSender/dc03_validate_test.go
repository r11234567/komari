package messageSender

import (
	"errors"
	"testing"

	"github.com/komari-monitor/komari/utils/messageSender/factory"
)

type failingValidateConfig struct {
	Endpoint string `json:"endpoint"`
}

type failingValidateSender struct {
	Config    failingValidateConfig
	initErr   error
	destroyed bool
}

func (f *failingValidateSender) GetName() string                         { return "dc03-test-provider" }
func (f *failingValidateSender) GetConfiguration() factory.Configuration { return &f.Config }
func (f *failingValidateSender) Init() error                             { return f.initErr }
func (f *failingValidateSender) Destroy() error                          { f.destroyed = true; return nil }
func (f *failingValidateSender) SendTextMessage(string, string) error    { return nil }

func TestValidateProviderConfig(t *testing.T) {
	const name = "dc03-test-fail-init"
	factory.RegisterMessageSender(func() factory.IMessageSender {
		return &failingValidateSender{initErr: errors.New("bad endpoint")}
	})

	if err := ValidateProviderConfig("email", "{not-json"); err == nil {
		t.Fatal("expected invalid JSON to fail")
	}
	if err := ValidateProviderConfig("email", "null"); err == nil {
		t.Fatal("expected JSON null to fail")
	}
	if err := ValidateProviderConfig("email", "[]"); err == nil {
		t.Fatal("expected JSON array to fail")
	}
	if err := ValidateProviderConfig("email", `{"host":"smtp.example.com","port":587}`); err != nil {
		t.Fatalf("expected valid email config to pass, got %v", err)
	}
	if err := ValidateProviderConfig("dc03-test-provider", `{}`); err == nil {
		t.Fatal("expected Init failure to fail validation")
	}
	_ = name
}
