package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/signin"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// AWS binds an `aws login` refresh token to a P-256 key: every token request carries a DPoP proof (RFC 9449) signed with
// it. The SDK does this only for the CLI's own token file (credentials/logincreds), so the same is done here.

func newDPoPKey() (string, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalECPrivateKey(k)
	return base64.StdEncoding.EncodeToString(der), err
}

func dpopProof(key, url string, now time.Time) (string, error) {
	der, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return "", err
	}
	k, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return "", err
	}
	pub, err := k.PublicKey.Bytes() // 0x04, then x and y of 32 bytes each
	if err != nil {
		return "", err
	}
	b64 := base64.RawURLEncoding.EncodeToString
	header, err := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": "ES256",
		"jwk": map[string]string{"kty": "EC", "crv": "P-256", "x": b64(pub[1:33]), "y": b64(pub[33:])}})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(map[string]any{"jti": rand.Text(), "htm": "POST", "htu": url, "iat": now.Unix()})
	if err != nil {
		return "", err
	}
	msg := b64(header) + "." + b64(payload)
	sum := sha256.Sum256([]byte(msg))
	r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return msg + "." + b64(sig), nil
}

// withDPoP signs a request with key.
func withDPoP(key string) func(*signin.Options) {
	return signin.WithAPIOptions(func(stack *middleware.Stack) error {
		return stack.Finalize.Add(middleware.FinalizeMiddlewareFunc("dpop", func(ctx context.Context, in middleware.FinalizeInput, next middleware.FinalizeHandler) (
			middleware.FinalizeOutput, middleware.Metadata, error) {
			req, ok := in.Request.(*smithyhttp.Request)
			if !ok {
				return middleware.FinalizeOutput{}, middleware.Metadata{}, fmt.Errorf("unexpected request %T", in.Request)
			}
			proof, err := dpopProof(key, req.URL.String(), time.Now())
			if err != nil {
				return middleware.FinalizeOutput{}, middleware.Metadata{}, err
			}
			req.Header.Set("DPoP", proof)
			return next.HandleFinalize(ctx, in)
		}), middleware.After)
	})
}
