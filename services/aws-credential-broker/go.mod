module aws-credential-broker

go 1.27.4

require (
	github.com/aws/aws-sdk-go-v2 v1.51.2
	github.com/aws/aws-sdk-go-v2/credentials v1.22.2
	github.com/aws/aws-sdk-go-v2/service/signin v1.16.3
	github.com/aws/aws-sdk-go-v2/service/sso v1.41.2
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.46.2
	github.com/aws/aws-sdk-go-v2/service/sts v1.57.2
	github.com/aws/smithy-go v1.32.0
	github.com/coreos/go-oidc/v3 v3.22.0
	github.com/go-jose/go-jose/v4 v4.1.9
	github.com/jackc/pgx/v5 v5.13.0
	shared v0.0.0
)

require (
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.20 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.20 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.19 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.31 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.19 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.3 // indirect
	golang.org/x/oauth2 v0.36.0 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/text v0.41.0 // indirect
)

replace shared => ../shared
