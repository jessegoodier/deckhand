{{/* The team, from the namespace: both releases must be in deckhand-<team>. */}}
{{- define "aws.team" -}}
{{- $team := trimPrefix "deckhand-" .Release.Namespace -}}
{{- if or (eq $team .Release.Namespace) (not (regexMatch "^[a-z0-9]{1,12}$" $team)) -}}
{{- fail (printf "install this next to a team's deckhand release, in deckhand-<team>, not %s" .Release.Namespace) -}}
{{- end -}}
{{- $team -}}
{{- end }}

{{- define "aws.validate" -}}
{{- $v := .Values -}}
{{- if not $v.groups -}}
{{- fail "set groups: the SSO groups that may use AWS" -}}
{{- end -}}
{{- if not $v.allowedAccounts -}}
{{- fail "set allowedAccounts: AWS account ids, or \"*\" for any" -}}
{{- end -}}
{{- if and (not $v.postgres.bundled) (not (and $v.postgres.external.host $v.postgres.external.cidrs)) -}}
{{- fail "postgres.bundled is false: set postgres.external.host and .cidrs" -}}
{{- end -}}
{{- end }}
