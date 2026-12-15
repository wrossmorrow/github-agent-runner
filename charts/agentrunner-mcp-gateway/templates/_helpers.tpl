{{/*
Chart name helper: base resource name. Override with nameOverride to
install side-by-side variants.
*/}}
{{- define "mcpgateway.name" -}}
{{- default "agentrunner-mcp-gateway" .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Selector labels — the NetworkPolicy podSelector and the Service selector
select on app.kubernetes.io/name only.
*/}}
{{- define "mcpgateway.selectorLabels" -}}
app.kubernetes.io/name: {{ include "mcpgateway.name" . }}
{{- end -}}

{{/*
Common labels. Takes a dict: {"ctx": <root context>} plus an optional
"component" (defaults to "mcp-gateway"). The component is set HERE ONLY —
call sites must never append their own app.kubernetes.io/component line on
top of this include (duplicate YAML mapping keys; strict parsers like
kubeconform reject the render).

  include "mcpgateway.labels" (dict "ctx" $)
  include "mcpgateway.labels" (dict "ctx" $ "component" "approver")
*/}}
{{- define "mcpgateway.labels" -}}
app.kubernetes.io/name: {{ include "mcpgateway.name" .ctx }}
app.kubernetes.io/component: {{ default "mcp-gateway" .component }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/managed-by: {{ .ctx.Release.Service }}
app.kubernetes.io/version: {{ .ctx.Chart.AppVersion | quote }}
helm.sh/chart: {{ printf "%s-%s" .ctx.Chart.Name .ctx.Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}

{{/*
ConfigMap name: existingConfigMap wins; then configMap.name; then the base
resource name.
*/}}
{{- define "mcpgateway.configMapName" -}}
{{- $name := include "mcpgateway.name" . -}}
{{- with .Values.configMap.name }}{{- $name = . }}{{- end -}}
{{- with .Values.existingConfigMap }}{{- $name = . }}{{- end -}}
{{- $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Fail-closed CIDR guard: every /0 spelling (0.0.0.0/0, ::/0, 0000::/0,
multi-zero prefixes like /00) is an any-source/any-destination wildcard and
must never render into an ingress/egress rule. Takes a list of CIDRs.
*/}}
{{- define "mcpgateway.validateCidrs" -}}
{{- range . }}
{{- if or (eq . "") (regexMatch "/0+$" .) }}
{{- fail (printf "cidr %q is an empty or wildcard CIDR — refusing to render an any-source/any-destination rule" .) }}
{{- end }}
{{- end }}
{{- end -}}