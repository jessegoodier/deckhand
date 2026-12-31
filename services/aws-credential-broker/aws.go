package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/signin"
	signintypes "github.com/aws/aws-sdk-go-v2/service/signin/types"
	"github.com/aws/aws-sdk-go-v2/service/sso"
	ssotypes "github.com/aws/aws-sdk-go-v2/service/sso/types"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc"
	oidctypes "github.com/aws/aws-sdk-go-v2/service/ssooidc/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"
	smithyendpoints "github.com/aws/smithy-go/endpoints"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// awsCreds are temporary credentials.
type awsCreds struct {
	KeyID   string    `json:"key_id"`
	Secret  string    `json:"secret"`
	Token   string    `json:"token,omitempty"`
	Expires time.Time `json:"expires,omitzero"`
}

var (
	errEnded   = errors.New("AWS ended the sign-in") // the user has to sign in again
	errPending = errors.New("not approved yet")
)

// awsAPI is every call to AWS this service makes. It never uses credentials of its own: there are none.
type awsAPI struct {
	client   *http.Client
	endpoint string // tests: a fake AWS that answers for every service
}

func (a *awsAPI) base() *string {
	if a.endpoint == "" {
		return nil
	}
	return &a.endpoint
}

func (a *awsAPI) sts(region string, c awsCreds) *sts.Client {
	return sts.New(sts.Options{Region: region, HTTPClient: a.client, BaseEndpoint: a.base(),
		Credentials: credentials.NewStaticCredentialsProvider(c.KeyID, c.Secret, c.Token)})
}

func (a *awsAPI) sso(region string) *sso.Client {
	return sso.New(sso.Options{Region: region, HTTPClient: a.client, BaseEndpoint: a.base()})
}

func (a *awsAPI) oidc(region string) *ssooidc.Client {
	return ssooidc.New(ssooidc.Options{Region: region, HTTPClient: a.client, BaseEndpoint: a.base()})
}

// ---- STS

// whoami is the ARN and account c belongs to. It needs no permission.
func (a *awsAPI) whoami(ctx context.Context, region string, c awsCreds) (arn, account string, err error) {
	out, err := a.sts(region, c).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", "", stsError(err)
	}
	return aws.ToString(out.Arn), aws.ToString(out.Account), nil
}

// keySession is temporary credentials for an IAM user with all the user's permissions.
func (a *awsAPI) keySession(ctx context.Context, region string, key awsCreds, d time.Duration) (awsCreds, error) {
	out, err := a.sts(region, key).GetSessionToken(ctx, &sts.GetSessionTokenInput{DurationSeconds: seconds(d)})
	if err != nil {
		return awsCreds{}, stsError(err)
	}
	return fromSTS(out.Credentials)
}

// limitedKeySession is temporary credentials for an IAM user, held to a session policy.
func (a *awsAPI) limitedKeySession(ctx context.Context, region string, key awsCreds, partition, user, access string, d time.Duration) (awsCreds, error) {
	name := "deckhand-" + user
	inline, managed := sessionPolicy(access)
	out, err := a.sts(region, key).GetFederationToken(ctx, &sts.GetFederationTokenInput{Name: aws.String(strings.TrimRight(name[:min(len(name), 32)], "-")),
		DurationSeconds: seconds(d), Policy: &inline, PolicyArns: policyARNs(partition, managed)})
	if isCode(err, "AccessDenied") {
		return awsCreds{}, deny("this key may not call sts:GetFederationToken, which read-only access needs: allow it, name a role to assume, or use a profile with write access")
	}
	if err != nil {
		return awsCreds{}, stsError(err)
	}
	return fromSTS(out.Credentials)
}

// Tried in turn when the role's own maximum session is shorter than what was asked for. STS doesn't say what it is.
var roleTTLs = []time.Duration{8 * time.Hour, 4 * time.Hour, 2 * time.Hour, time.Hour}

// assume is temporary credentials for a role, held to a session policy.
func (a *awsAPI) assume(ctx context.Context, region string, c awsCreds, role, user, access string, d time.Duration) (awsCreds, error) {
	inline, managed := sessionPolicy(access)
	name := "deckhand-" + user
	client := a.sts(region, c)
	for {
		out, err := client.AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: &role, RoleSessionName: aws.String(name[:min(len(name), 64)]),
			DurationSeconds: seconds(d), Policy: &inline, PolicyArns: policyARNs(roleARN.FindStringSubmatch(role)[1], managed)})
		if err == nil {
			return fromSTS(out.Credentials)
		}
		shorter := time.Duration(0)
		if isCode(err, "ValidationError") && strings.Contains(err.Error(), "DurationSeconds exceeds") {
			for _, t := range roleTTLs {
				if t < d {
					shorter = t
					break
				}
			}
		}
		if shorter == 0 {
			if isCode(err, "AccessDenied") {
				return awsCreds{}, deny("AWS did not let this sign-in assume %s: check the role's trust policy and the permission sts:AssumeRole", role)
			}
			return awsCreds{}, stsError(err)
		}
		d = shorter
	}
}

func policyARNs(partition string, names []string) []ststypes.PolicyDescriptorType {
	var out []ststypes.PolicyDescriptorType
	for _, n := range names {
		out = append(out, ststypes.PolicyDescriptorType{Arn: aws.String("arn:" + partition + ":iam::aws:policy/" + n)})
	}
	return out
}

func seconds(d time.Duration) *int32 { return aws.Int32(int32(d / time.Second)) } //nolint:gosec // at most 36 hours

func fromSTS(c *ststypes.Credentials) (awsCreds, error) {
	if c == nil || c.AccessKeyId == nil || c.SecretAccessKey == nil || c.SessionToken == nil || c.Expiration == nil {
		return awsCreds{}, errors.New("STS answered without credentials")
	}
	return awsCreds{KeyID: *c.AccessKeyId, Secret: *c.SecretAccessKey, Token: *c.SessionToken, Expires: *c.Expiration}, nil
}

// stsError tells an ended sign-in from other trouble.
func stsError(err error) error {
	for _, code := range []string{"InvalidClientTokenId", "SignatureDoesNotMatch", "ExpiredToken", "ExpiredTokenException", "UnrecognizedClientException"} {
		if isCode(err, code) {
			return fmt.Errorf("%w (%s)", errEnded, code)
		}
	}
	return apiError("AWS STS", err)
}

// ---- IAM Identity Center

// Identity Center's tokens can list the user's accounts and get their roles' credentials: nothing else.
const ssoScope = "sso:account:access"

type deviceLogin struct {
	URL, Code string
}

func (a *awsAPI) startSSO(ctx context.Context, region, start string) (secret, deviceLogin, error) {
	c := a.oidc(region)
	reg, err := c.RegisterClient(ctx, &ssooidc.RegisterClientInput{ClientName: aws.String("deckhand"), ClientType: aws.String("public"),
		Scopes: []string{ssoScope}, GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code", "refresh_token"}})
	if err != nil {
		return secret{}, deviceLogin{}, apiError("IAM Identity Center", err)
	}
	s := secret{ClientID: aws.ToString(reg.ClientId), ClientSecret: aws.ToString(reg.ClientSecret), ClientExp: time.Unix(reg.ClientSecretExpiresAt, 0)}
	out, err := c.StartDeviceAuthorization(ctx, &ssooidc.StartDeviceAuthorizationInput{ClientId: &s.ClientID, ClientSecret: &s.ClientSecret, StartUrl: &start})
	var invalid *oidctypes.InvalidRequestException
	if errors.As(err, &invalid) {
		return secret{}, deviceLogin{}, deny("IAM Identity Center in %s does not know %s: check the start URL and its region", region, start)
	}
	if err != nil {
		return secret{}, deviceLogin{}, apiError("IAM Identity Center", err)
	}
	s.DeviceCode = aws.ToString(out.DeviceCode)
	link := aws.ToString(out.VerificationUriComplete)
	if u, err := url.Parse(link); err != nil || u.Scheme != "https" || u.Host == "" { // shown to the user as a link
		return secret{}, deviceLogin{}, errors.New("IAM Identity Center gave no usable link")
	}
	return s, deviceLogin{URL: link, Code: aws.ToString(out.UserCode)}, nil
}

// pollSSO exchanges the device code once the user approved it; errPending until then.
func (a *awsAPI) pollSSO(ctx context.Context, region string, s secret, now time.Time) (secret, error) {
	out, err := a.oidc(region).CreateToken(ctx, &ssooidc.CreateTokenInput{ClientId: &s.ClientID, ClientSecret: &s.ClientSecret,
		GrantType: aws.String("urn:ietf:params:oauth:grant-type:device_code"), DeviceCode: &s.DeviceCode})
	var waiting *oidctypes.AuthorizationPendingException
	var slower *oidctypes.SlowDownException
	if errors.As(err, &waiting) || errors.As(err, &slower) {
		return s, errPending
	}
	if err != nil {
		return s, oidcError(err)
	}
	return withSSOToken(s, out, now)
}

func (a *awsAPI) refreshSSO(ctx context.Context, region string, s secret, now time.Time) (secret, error) {
	if s.RefreshToken == "" || !now.Before(s.ClientExp) {
		return s, errEnded
	}
	out, err := a.oidc(region).CreateToken(ctx, &ssooidc.CreateTokenInput{ClientId: &s.ClientID, ClientSecret: &s.ClientSecret,
		GrantType: aws.String("refresh_token"), RefreshToken: &s.RefreshToken})
	if err != nil {
		return s, oidcError(err)
	}
	return withSSOToken(s, out, now)
}

func withSSOToken(s secret, out *ssooidc.CreateTokenOutput, now time.Time) (secret, error) {
	if aws.ToString(out.AccessToken) == "" {
		return s, errors.New("IAM Identity Center answered without a token")
	}
	s.AccessToken, s.Expires = *out.AccessToken, now.Add(time.Duration(out.ExpiresIn)*time.Second)
	if t := aws.ToString(out.RefreshToken); t != "" { // else the old one still works
		s.RefreshToken = t
	}
	return s, nil
}

func oidcError(err error) error {
	var (
		denied  *oidctypes.AccessDeniedException
		expired *oidctypes.ExpiredTokenException
		grant   *oidctypes.InvalidGrantException
		client  *oidctypes.InvalidClientException
		unauth  *oidctypes.UnauthorizedClientException
	)
	if errors.As(err, &denied) || errors.As(err, &expired) || errors.As(err, &grant) || errors.As(err, &client) || errors.As(err, &unauth) {
		return fmt.Errorf("%w (%s)", errEnded, codeOf(err))
	}
	return apiError("IAM Identity Center", err)
}

type account struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (a *awsAPI) ssoAccounts(ctx context.Context, region, token string) ([]account, error) {
	var out []account
	p := sso.NewListAccountsPaginator(a.sso(region), &sso.ListAccountsInput{AccessToken: &token, MaxResults: aws.Int32(100)})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, ssoError(err)
		}
		for _, x := range page.AccountList {
			out = append(out, account{aws.ToString(x.AccountId), aws.ToString(x.AccountName)})
		}
	}
	return out, nil
}

func (a *awsAPI) ssoRoles(ctx context.Context, region, token, account string) ([]string, error) {
	var out []string
	p := sso.NewListAccountRolesPaginator(a.sso(region), &sso.ListAccountRolesInput{AccessToken: &token, AccountId: &account, MaxResults: aws.Int32(100)})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, ssoError(err)
		}
		for _, x := range page.RoleList {
			out = append(out, aws.ToString(x.RoleName))
		}
	}
	return out, nil
}

func (a *awsAPI) ssoCredentials(ctx context.Context, region, token, account, role string) (awsCreds, error) {
	out, err := a.sso(region).GetRoleCredentials(ctx, &sso.GetRoleCredentialsInput{AccessToken: &token, AccountId: &account, RoleName: &role})
	if isCode(err, "ForbiddenException") {
		return awsCreds{}, deny("IAM Identity Center does not give you %s in account %s", role, account)
	}
	if err != nil {
		return awsCreds{}, ssoError(err)
	}
	c := out.RoleCredentials
	if c == nil || c.AccessKeyId == nil || c.SecretAccessKey == nil || c.SessionToken == nil {
		return awsCreds{}, errors.New("IAM Identity Center answered without credentials")
	}
	return awsCreds{KeyID: *c.AccessKeyId, Secret: *c.SecretAccessKey, Token: *c.SessionToken, Expires: time.UnixMilli(c.Expiration)}, nil
}

func ssoError(err error) error {
	var unauth *ssotypes.UnauthorizedException
	if errors.As(err, &unauth) {
		return fmt.Errorf("%w (UnauthorizedException)", errEnded)
	}
	return apiError("IAM Identity Center", err)
}

// ---- aws login

// The AWS CLI's public client for signing in from a machine without a browser (`aws login --remote`).
const loginClient = "arn:aws:signin:::devtools/cross-device"

func (a *awsAPI) loginBase(ctx context.Context, region string) (string, error) {
	if a.endpoint != "" {
		return a.endpoint, nil
	}
	var ep smithyendpoints.Endpoint
	ep, err := signin.NewDefaultEndpointResolverV2().ResolveEndpoint(ctx, signin.EndpointParameters{Region: &region})
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(ep.URI.String(), "/"), nil
}

func loginRedirect(base string) string { return base + "/v1/sessions/confirmation" }

// startLogin makes a sign-in and the AWS page to do it on, which ends by showing a code to paste.
func (a *awsAPI) startLogin(ctx context.Context, region string) (secret, string, error) {
	base, err := a.loginBase(ctx, region)
	if err != nil {
		return secret{}, "", err
	}
	key, err := newDPoPKey()
	if err != nil {
		return secret{}, "", err
	}
	s := secret{DPoPKey: key, Verifier: rand.Text() + rand.Text(), State: rand.Text()}
	sum := sha256.Sum256([]byte(s.Verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {loginClient}, "state": {s.State}, "scope": {"openid"},
		"code_challenge_method": {"SHA-256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "redirect_uri": {loginRedirect(base)}}
	return s, base + "/v1/authorize?" + q.Encode(), nil
}

// loginCode takes the code out of what AWS had the user copy: base64 of state=...&code=...
func loginCode(pasted, state string) (string, error) {
	bad := deny("that is not the code AWS showed; copy all of it")
	raw := strings.TrimRight(strings.Join(strings.Fields(pasted), ""), "=")
	b, err := base64.RawStdEncoding.DecodeString(raw)
	if err != nil {
		if b, err = base64.RawURLEncoding.DecodeString(raw); err != nil {
			return "", bad
		}
	}
	q, err := url.ParseQuery(string(b))
	if err != nil || q.Get("code") == "" {
		return "", bad
	}
	if state == "" || q.Get("state") != state {
		return "", deny("that code is from another sign-in; start again")
	}
	return q.Get("code"), nil
}

func (a *awsAPI) finishLogin(ctx context.Context, region string, s secret, code string, now time.Time) (secret, error) {
	base, err := a.loginBase(ctx, region)
	if err != nil {
		return s, err
	}
	return a.loginToken(ctx, region, s, now, &signintypes.CreateOAuth2TokenRequestBody{GrantType: aws.String("authorization_code"),
		Code: &code, CodeVerifier: &s.Verifier, RedirectUri: aws.String(loginRedirect(base))})
}

func (a *awsAPI) refreshLogin(ctx context.Context, region string, s secret, now time.Time) (secret, error) {
	return a.loginToken(ctx, region, s, now, &signintypes.CreateOAuth2TokenRequestBody{GrantType: aws.String("refresh_token"), RefreshToken: &s.RefreshToken})
}

func (a *awsAPI) loginToken(ctx context.Context, region string, s secret, now time.Time, in *signintypes.CreateOAuth2TokenRequestBody) (secret, error) {
	in.ClientId = aws.String(loginClient)
	c := signin.New(signin.Options{Region: region, HTTPClient: a.client, BaseEndpoint: a.base()})
	out, err := c.CreateOAuth2Token(ctx, &signin.CreateOAuth2TokenInput{TokenInput: in}, withDPoP(s.DPoPKey))
	var refused *signintypes.AccessDeniedException
	var grant *signintypes.InvalidGrantException
	switch {
	case errors.As(err, &refused) && refused.Error_ == signintypes.OAuth2ErrorCodeInsufficientPermissions:
		return s, deny("AWS did not allow this: the identity you signed in with needs the managed policy SignInLocalDevelopmentAccess")
	case errors.As(err, &refused), errors.As(err, &grant):
		return s, fmt.Errorf("%w (%s)", errEnded, codeOf(err))
	case err != nil:
		return s, apiError("AWS sign-in", err)
	}
	t := out.TokenOutput
	if t == nil || t.AccessToken == nil || t.AccessToken.AccessKeyId == nil || t.AccessToken.SecretAccessKey == nil ||
		t.AccessToken.SessionToken == nil || t.ExpiresIn == nil || t.RefreshToken == nil {
		return s, errors.New("AWS sign-in answered without credentials")
	}
	s.Expires = now.Add(time.Duration(*t.ExpiresIn) * time.Second)
	s.Creds = &awsCreds{KeyID: *t.AccessToken.AccessKeyId, Secret: *t.AccessToken.SecretAccessKey, Token: *t.AccessToken.SessionToken, Expires: s.Expires}
	s.RefreshToken = *t.RefreshToken
	return s, nil
}

// ---- errors

func codeOf(err error) string {
	var e smithy.APIError
	if errors.As(err, &e) {
		return e.ErrorCode()
	}
	return ""
}

func isCode(err error, code string) bool { return err != nil && codeOf(err) == code }

// apiError keeps what AWS said and drops the SDK's wrapping.
func apiError(what string, err error) error {
	var e smithy.APIError
	if errors.As(err, &e) {
		status := 0
		var r *smithyhttp.ResponseError
		if errors.As(err, &r) {
			status = r.HTTPStatusCode()
		}
		if status >= 400 && status < 500 {
			return deny("%s refused: %s (%s)", what, e.ErrorMessage(), e.ErrorCode())
		}
		return fmt.Errorf("%s: %s: %s", what, e.ErrorCode(), e.ErrorMessage())
	}
	return fmt.Errorf("%s: %w", what, err)
}
