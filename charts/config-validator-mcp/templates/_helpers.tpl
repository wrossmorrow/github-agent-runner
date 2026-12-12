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
Port derived from an addr-style value (e.g. ":8080" -> 8080).

The chart's wiring (container ports, probes via the named ports, Service
targetPort, NetworkPolicy ingress port) is derived from listenAddr /
healthAddr so overriding them cannot silently desync the wiring. An empty
addr (flag omitted, binary default applies) falls back to .default. Any
value whose last ":"-separated component is not a port number fails the
render instead of silently blackholing traffic.

  include "config-validator-mcp.portFromAddr" (dict "addr" $v "default" 8080 "name" "listenAddr")
*/}}
{{- define "config-validator-mcp.portFromAddr" -}}
{{- $addr := toString (.addr | default "") -}}
{{- if not $addr -}}
{{- .default -}}
{{- else -}}
{{- $port := ($addr | splitList ":") | last -}}
{{- if not ($port | regexMatch "^[0-9]+$") -}}
{{- fail (printf "%s must end in :<port> (e.g. :%d); got %q" .name (.default | int) $addr) -}}
{{- end -}}
{{- $port -}}
{{- end -}}
{{- end -}}

{{/* MCP listener port (containerPort, Service targetPort, NetworkPolicy ingress). */}}
{{- define "config-validator-mcp.mcpPort" -}}
{{- include "config-validator-mcp.portFromAddr" (dict "addr" .Values.listenAddr "default" 8080 "name" "listenAddr") -}}
{{- end -}}

{{/* Health/metrics listener port (containerPort; probes use the named port). */}}
{{- define "config-validator-mcp.healthPort" -}}
{{- include "config-validator-mcp.portFromAddr" (dict "addr" .Values.healthAddr "default" 9090 "name" "healthAddr") -}}
{{- end -}}

{{/*
Path the optional bearer-token Secret is mounted at (wired to
--auth-token-file).
*/}}
{{- define "config-validator-mcp.authTokenPath" -}}
/etc/config-validator-mcp/auth/token
{{- end -}}