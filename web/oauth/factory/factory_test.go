package factory

import "testing"

func TestRegisterOidcProviderNilPanicsClearly(t *testing.T) {
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("expected panic on nil provider")
		}
		if r != "OIDC provider constructor returned nil" {
			t.Fatalf("unexpected panic value: %v", r)
		}
	}()
	RegisterOidcProvider(func() IOidcProvider { return nil })
}
