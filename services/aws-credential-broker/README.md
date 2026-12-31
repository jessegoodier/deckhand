# aws-credential-broker

Gives a user's workspaces temporary AWS credentials, for the AWS CLI, SDKs and agents. It is an add-on: one per team, from
[charts/deckhand-aws](../../charts/deckhand-aws/values.yaml) ([setup](../../docs/install.md#aws-in-workspaces)). It has no AWS
identity of its own. Users sign in to AWS with theirs at `/deckhand/settings/aws` and choose which workspaces get which profile.

```
aws --profile dev ...  --credential_process--> workspace-aws-credentials --Authorization: placeholder-->
  atenet-egress (http rule: replace with actor JWT) --> aws-credential-broker.deckhand-<team>:8080
  (verify JWT, policy.go, mint) --> AWS STS / IAM Identity Center / sign-in
browser --> workspace-gateway --mTLS--> :8443 (sign in, list accounts, add profiles)
```

SigV4 signs each request with the secret key, so the egress gateway cannot add AWS credentials to a request as it does GitHub's
or an API key. Temporary credentials therefore do enter the workspace. What lasts does not: IAM keys and refresh tokens stay
here, sealed in the team's database.

## Ways to sign in

| | IAM Identity Center | AWS web login (`aws login`) | IAM access key |
| --- | --- | --- | --- |
| The user | approves a code at their start URL | signs in to the console, pastes the code it shows | saves a key |
| Kept here | access and refresh token | refresh token and its DPoP key | the key |
| Credentials last | what the permission set says | 15 min, or 1 h for an assumed role | 36 h, or up to 12 h for a role |
| Sign-in lasts | what Identity Center says | up to 12 h | until it is removed |
| Read-only by | a permission set in `readOnlyRoles` | a role, with a session policy | session policy |
| Bedrock calls denied | no: the permission set must | for a role | for a role, or a read-only key |

Credentials last as long as AWS allows, unless the user picks less for a profile. An IAM user needs `sts:GetFederationToken` to
have a read-only profile without a role. `aws login` needs `SignInLocalDevelopmentAccess`.

## Who gets credentials

All of it is in [policy.go](policy.go), as pure functions with a test for every boundary. Each request for credentials asks again:

* The actor JWT (`aud` ∋ `aws-credentials`, `sub` = `actor/<team>-u-<id>/<name>`) names the workspace. Another team's is refused.
* The user is in one of `groups`, and was seen by SSO within `ssoStaleAfter`.
* The profile is on for this workspace. A new workspace has none.
* The account is in `allowedAccounts`. Root users are refused.
* What cannot be held to reading is called write, and the user has to agree to it for each workspace.

A refusal is text that the `aws` command shows. Every mint is in the team's request log with the profile, account and access.

## Know this before turning it on

* **Turning a profile off stops new credentials, not those already handed out.** They work until they expire: up to 36 hours for
  a key's own. Shorten the profile, or revoke the sessions in AWS.
* **Anything in the workspace can use them,** agents included. That is the purpose; it is why read-only is the default.
* **A write profile straight from an access key, `aws login` or Identity Center carries no session policy.** What it may do, and
  the Bedrock rule in [AGENTS.md](../../AGENTS.md), are then up to its own IAM policies.
* **Identity Center's code can be used for phishing**, as in every device sign-in: whoever approves a code signs in the person who
  started it, and a victim never sees our page. Tell users to approve only a code they have just asked for.
* **`aws login` uses the AWS CLI's own public client.** AWS documents that for the CLI, not for a web app. If AWS changes it, this
  way to sign in stops and the others carry on.
* A workspace with the Bedrock grant has `AWS_REGION` set, and that wins over a profile's region. Use `--region`.

## Refreshing

Refresh tokens may work once. A lease on the row (`aws_connections.lease_until`) lets one replica refresh, and the new token is
stored before anything else, also when the caller has left or the pod is stopping.

## Network

NetworkPolicy lets in atenet-egress (`:8080`) and the team's workspace-gateway (`:8443`, whose SPIFFE ID the broker checks as
well), and lets the broker out to Substrate's IdP, the database and public HTTPS. When workspaces lose the open internet, add the
AWS APIs' hosts to [egress-rules-aws.yaml](../../charts/deckhand/files/workspaces/egress-rules-aws.yaml): only workspaces with a
profile get those rules.

## Tests

`just services-test`. They run against `internal/fakeaws` with the database rights of the broker's own login. `cmd/fake-aws`
serves the same fake, to try it on a cluster without an AWS account: `testEndpoint` in the chart points the broker at it.
