package connectapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/internal/credentialaction"
	"github.com/komari-monitor/komari/internal/credentialgateway"
	credential "github.com/komari-monitor/komari/internal/trustedcredential"
	"github.com/komari-monitor/komari/pkg/rpc"
	commonv1 "github.com/r11234567/komari-proto/gen/go/komari/common/v1"
)

// Consumers choose the action and authoritative target from their parsed RPC,
// never from a caller-supplied resource string. Retain direct TOTP compatibility.
func verifyConnectCredential(ctx context.Context, proof *commonv1.TwoFactorProof, action string, targets ...string) error {
	return verifyConnectCredentialForPurpose(ctx, proof, credential.SensitiveOperation, credentialaction.ScopedResource(action, targets...), credentialaction.IsStrictFreshAction(action))
}

func verifyConnectCredentialForPurpose(ctx context.Context, proof *commonv1.TwoFactorProof, purpose credential.Purpose, resource string, strictFresh bool) error {
	if token := proof.GetAuthorizationToken(); token != "" {
		_, err := credentialgateway.Default.Consume(ctx, token, purpose, resource)
		if err != nil {
			return credentialConnectError(err)
		}
		return nil
	}
	if strings.TrimSpace(proof.GetCode()) == "" {
		if _, ok := credentialaction.SudoActive(ctx); ok {
			if !strictFresh {
				return nil
			}
			return connect.NewError(connect.CodeUnauthenticated, errors.New("fresh step-up verification is required for this action"))
		}
	}
	if err := verifyConnectTwoFactor(rpc.MetaFromContext(ctx), proof); err != nil {
		return err
	}
	credentialaction.GrantSudo(ctx)
	return nil
}

// verifyConnectHeaderCredential validates step-up credentials passed via HTTP
// headers for Connect RPCs whose protobuf request schema does not carry an
// inline TwoFactorProof field.
func verifyConnectHeaderCredential(ctx context.Context, header http.Header, action string, targets ...string) error {
	code := header.Get("X-2FA-Code")
	if code == "" {
		code = header.Get("X-Two-Factor-Code")
	}
	proof := &commonv1.TwoFactorProof{
		AuthorizationToken: header.Get(credentialaction.Header),
		Code:               code,
	}
	return verifyConnectCredential(ctx, proof, action, targets...)
}
