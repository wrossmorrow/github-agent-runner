{{/*
Chart name helper: base resource name. Defaults to the reference-manifest
name (addons/config-validator-mcp/deploy/*.yaml) so a default install into
namespace `config-validator-mcp` reproduces
config-validator-mcp.config-validator-mcp.svc; override with nameOverride.
*/}}
{{- define "config-validator-mcp.name" -}}
{{- default "config-validator-mcp" .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Selector labels — must match deploy/ manifests semantics: the NetworkPolicy
podSelector and the Service selector select on app.kubernetes.io/name only.
*/}}
{{- define "config-validator-mcp.selectorLabels" -}}
app.kubernetes.io/name: {{ include "config-validator-mcp.name" . }}
{{- end -}}

{{/*
Common labels (mirrors the deploy/ manifests: name + part-of, plus the
standard Helm provenance labels). Call sites include it and never append
their own app.kubernetes.io/name or part-of lines on top (duplicate YAML
mapping keys; strict parsers like kubeconform reject the render).

  include "config-validator-mcp.labels" (dict "ctx" $)
*/}}
{{- define "config-validator-mcp.labels" -}}
app.kubernetes.io/name: {{ include "config-validator-mcp.name" .ctx }}
app.kubernetes.io/part-of: agentrunner
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/managed-by: {{ .ctx.Release.Service }}
app.kubernetes.io/version: {{ .ctx.Chart.AppVersion | default .ctx.Chart.Version | quote }}
helm.sh/chart: {{ printf "%s-%s" .ctx.Chart.Name .ctx.Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}

{{/*
Path the optional bearer-token Secret is mounted at (wired to
--auth-token-file).
*/}}
{{- define "config-validator-mcp.authTokenPath" -}}
/etc/config-validator-mcp/auth/token
{{- end -}}