// Package fakeaws answers for the AWS services the broker calls, as far as its tests need: STS, IAM Identity Center and
// `aws login`. Nothing in it is a credential that works anywhere.
package fakeaws

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// What the fake knows.
const (
	Account = "111122223333"
	Other   = "444455556666"                             // Identity Center reaches it too
	KeyID   = "AKIAIOSFODNN7EXAMPLE"                     //nolint:gosec // AWS's documented example
	Secret  = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" //nolint:gosec // AWS's documented example
	RootKey = "AKIAROOTODNN7EXAMPLE"                     //nolint:gosec // made up
	Role    = "arn:aws:iam::" + Account + ":role/deploy" // sessions of at most 4 hours
	Code    = "good-code"
)

// AWS is the fake. Change its fields only through With.
type AWS struct {
	mu        sync.Mutex
	Approved  bool // the user approved the Identity Center sign-in
	Revoked   bool // AWS ended every sign-in
	Calls     []string
	challenge string
	dpopKey   string
	refreshes int
}

// With runs f with the lock held.
func (a *AWS) With(f func(*AWS)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f(a)
}

// Count is how many calls named name were made.
func (a *AWS) Count(name string) (n int) {
	a.With(func(a *AWS) {
		for _, c := range a.Calls {
			if strings.HasPrefix(c, name) {
				n++
			}
		}
	})
	return n
}

// Last is the last call whose name starts with name.
func (a *AWS) Last(name string) (out string) {
	a.With(func(a *AWS) {
		for _, c := range slices.Backward(a.Calls) {
			if strings.HasPrefix(c, name) {
				out = c
				return
			}
		}
	})
	return out
}

func (a *AWS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch r.Method + " " + r.URL.Path {
	case "POST /":
		a.sts(w, r)
	case "POST /client/register":
		a.Calls = append(a.Calls, "RegisterClient")
		answer(w, 200, map[string]any{"clientId": "client", "clientSecret": "client-secret", "clientSecretExpiresAt": time.Now().Add(90 * 24 * time.Hour).Unix()})
	case "POST /device_authorization":
		var in struct {
			StartURL string `json:"startUrl"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		a.Calls = append(a.Calls, "StartDeviceAuthorization "+in.StartURL)
		if strings.Contains(in.StartURL, "unknown") {
			fail(w, 400, "InvalidRequestException", "invalid_request")
			return
		}
		answer(w, 200, map[string]any{"deviceCode": "device", "userCode": "ABCD-EFGH", "expiresIn": 600, "interval": 1,
			"verificationUri": "https://device.example", "verificationUriComplete": "https://device.example/?user_code=ABCD-EFGH"})
	case "POST /token":
		a.oidcToken(w, r)
	case "GET /assignment/accounts", "GET /assignment/roles", "GET /federation/credentials":
		a.portal(w, r)
	case "POST /v1/token":
		a.login(w, r)
	default:
		http.NotFound(w, r)
	}
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("X-Amzn-Errortype", code)
	answer(w, status, map[string]string{"error": msg, "message": msg})
}

// ---- STS

func (a *AWS) sts(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	action, f := r.Form.Get("Action"), r.Form
	auth := r.Header.Get("Authorization")
	a.Calls = append(a.Calls, fmt.Sprintf("%s duration=%s role=%s policies=%s policy=%s", action, f.Get("DurationSeconds"), f.Get("RoleArn"),
		f.Get("PolicyArns.member.1.arn"), f.Get("Policy")))
	seconds, _ := strconv.Atoi(f.Get("DurationSeconds"))
	key := strings.Contains(auth, "Credential="+KeyID+"/")
	root := strings.Contains(auth, "Credential="+RootKey+"/")
	switch {
	case a.Revoked || !key && !root && !strings.Contains(auth, "Credential=ASIA"):
		stsFail(w, 403, "InvalidClientTokenId", "The security token included in the request is invalid.")
	case action == "GetCallerIdentity":
		arn := "arn:aws:iam::" + Account + ":user/jane"
		if root {
			arn = "arn:aws:iam::" + Account + ":root"
		} else if !key {
			arn = "arn:aws:sts::" + Account + ":assumed-role/dev/jane"
		}
		stsOK(w, action, "<Arn>"+arn+"</Arn><UserId>X</UserId><Account>"+Account+"</Account>")
	case action == "AssumeRole" && !strings.HasSuffix(f.Get("RoleArn"), ":role/deploy"):
		stsFail(w, 403, "AccessDenied", "not authorized to perform: sts:AssumeRole")
	case action == "AssumeRole" && seconds > 4*3600:
		stsFail(w, 400, "ValidationError", "The requested DurationSeconds exceeds the MaxSessionDuration set for this role.")
	default:
		stsOK(w, action, fmt.Sprintf("<Credentials><AccessKeyId>ASIA%s</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t%d</SessionToken><Expiration>%s</Expiration></Credentials>",
			strings.ToUpper(action), len(a.Calls), time.Now().Add(time.Duration(seconds)*time.Second).UTC().Format(time.RFC3339)))
	}
}

func stsOK(w http.ResponseWriter, action, result string) {
	w.Header().Set("Content-Type", "text/xml")
	_, _ = fmt.Fprintf(w, `<%[1]sResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><%[1]sResult>%[2]s</%[1]sResult></%[1]sResponse>`, action, result) //nolint:gosec // a test server
}

func stsFail(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "text/xml")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>%s</Code><Message>%s</Message></Error></ErrorResponse>`, code, msg)
}

// ---- IAM Identity Center

func (a *AWS) oidcToken(w http.ResponseWriter, r *http.Request) {
	var in struct{ GrantType, DeviceCode, RefreshToken string }
	_ = json.NewDecoder(r.Body).Decode(&in)
	a.Calls = append(a.Calls, "CreateToken "+in.GrantType)
	want := fmt.Sprintf("sso-refresh-%d", a.refreshes)
	switch {
	case in.GrantType != "refresh_token" && !a.Approved:
		fail(w, 400, "AuthorizationPendingException", "authorization_pending")
		return
	case a.Revoked, in.GrantType == "refresh_token" && in.RefreshToken != want: // each works once
		fail(w, 400, "InvalidGrantException", "invalid_grant")
		return
	}
	a.refreshes++
	answer(w, 200, map[string]any{"accessToken": "sso-access", "refreshToken": fmt.Sprintf("sso-refresh-%d", a.refreshes), "expiresIn": 3600, "tokenType": "Bearer"})
}

func (a *AWS) portal(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	a.Calls = append(a.Calls, r.URL.Path+" "+q.Get("account_id")+" "+q.Get("role_name"))
	switch {
	case a.Revoked || r.Header.Get("X-Amz-Sso_bearer_token") != "sso-access":
		fail(w, 401, "UnauthorizedException", "Session token not found or invalid")
	case r.URL.Path == "/assignment/accounts":
		answer(w, 200, map[string]any{"accountList": []map[string]string{{"accountId": Account, "accountName": "dev"}, {"accountId": Other, "accountName": "prod"}}})
	case r.URL.Path == "/assignment/roles":
		answer(w, 200, map[string]any{"roleList": []map[string]string{{"roleName": "AdministratorAccess"}, {"roleName": "ReadOnlyAccess"}}})
	case q.Get("role_name") == "ReadOnlyAccess" || q.Get("role_name") == "AdministratorAccess":
		answer(w, 200, map[string]any{"roleCredentials": map[string]any{"accessKeyId": "ASIASSO", "secretAccessKey": "s", "sessionToken": "t",
			"expiration": time.Now().Add(time.Hour).UnixMilli()}})
	default:
		fail(w, 403, "ForbiddenException", "No access")
	}
}

// ---- aws login

// Pasted is what AWS shows at the end of an `aws login` for the user to copy.
func Pasted(state, code string) string {
	return base64.StdEncoding.EncodeToString([]byte("state=" + state + "&code=" + code))
}

// Authorize is the user's visit to the authorize page.
func (a *AWS) Authorize(challenge string) { a.With(func(a *AWS) { a.challenge = challenge }) }

func (a *AWS) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ ClientID, GrantType, Code, CodeVerifier, RedirectURI, RefreshToken string }
	_ = json.NewDecoder(r.Body).Decode(&in)
	a.Calls = append(a.Calls, "CreateOAuth2Token "+in.GrantType)
	key, err := checkDPoP(r)
	refuse := func(code string) {
		w.Header().Set("X-Amzn-Errortype", "AccessDeniedException")
		answer(w, 400, map[string]string{"error": code, "message": code})
	}
	sum := sha256.Sum256([]byte(in.CodeVerifier))
	switch {
	case err != nil:
		fail(w, 400, "ValidationException", "DPoP: "+err.Error())
		return
	case a.Revoked:
		refuse("TOKEN_EXPIRED")
		return
	case in.GrantType == "authorization_code":
		if in.Code == "no-permission" {
			refuse("INSUFFICIENT_PERMISSIONS")
			return
		}
		if in.Code != Code || a.challenge != "" && a.challenge != base64.RawURLEncoding.EncodeToString(sum[:]) || !strings.HasSuffix(in.RedirectURI, "/v1/sessions/confirmation") {
			refuse("AUTHCODE_EXPIRED")
			return
		}
		a.dpopKey = key
	case key != a.dpopKey || in.RefreshToken != fmt.Sprintf("login-refresh-%d", a.refreshes):
		refuse("TOKEN_EXPIRED")
		return
	}
	a.refreshes++
	answer(w, 200, map[string]any{"accessToken": map[string]string{"accessKeyId": fmt.Sprintf("ASIALOGIN%d", a.refreshes), "secretAccessKey": "s", "sessionToken": "t"},
		"tokenType": "aws_sigv4", "expiresIn": 900, "refreshToken": fmt.Sprintf("login-refresh-%d", a.refreshes)})
}

// checkDPoP verifies the proof as RFC 9449 says and returns the key it was made with.
func checkDPoP(r *http.Request) (string, error) {
	parts := strings.Split(r.Header.Get("DPoP"), ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("not a JWT")
	}
	dec := base64.RawURLEncoding.DecodeString
	var h struct {
		Typ, Alg string
		JWK      struct{ Kty, Crv, X, Y string }
	}
	var p struct {
		Jti, Htm, Htu string
		Iat           int64
	}
	hb, _ := dec(parts[0])
	pb, _ := dec(parts[1])
	sig, _ := dec(parts[2])
	if json.Unmarshal(hb, &h) != nil || json.Unmarshal(pb, &p) != nil || len(sig) != 64 {
		return "", fmt.Errorf("malformed")
	}
	x, _ := dec(h.JWK.X)
	y, _ := dec(h.JWK.Y)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return "", fmt.Errorf("bad signature")
	}
	if h.Typ != "dpop+jwt" || h.Alg != "ES256" || p.Htm != "POST" || p.Htu != "http://"+r.Host+r.URL.Path || p.Jti == "" ||
		time.Since(time.Unix(p.Iat, 0)).Abs() > time.Minute {
		return "", fmt.Errorf("claims are wrong: %+v", p)
	}
	return h.JWK.X, nil
}
