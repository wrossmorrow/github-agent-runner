{{/*
Chart name helper: base resource name. Defaults to "usage-sink" (the name
used by the addons/usage-sink README sample objects) so a default install
into namespace `ai-gateway` reproduces usage-sink.ai-gateway.svc; override
with nameOverride.
*/}}
{{- define "usage-sink.name" -}}
{{- default "usage-sink" .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Selector labels. Carries both the README sample selector (app) and the
standard app.kubernetes.io/name so externally authored objects (e.g. the
README's sample Service/NetworkPolicy) keep matching a default install.
*/}}
{{- define "usage-sink.selectorLabels" -}}
app: {{ include "usage-sink.name" . }}
app.kubernetes.io/name: {{ include "usage-sink.name" . }}
{{- end -}}

{{/*
Common labels (standard Helm provenance labels). Call sites include it and
never append their own app.kubernetes.io/name or app lines on top
(duplicate YAML mapping keys; strict parsers like kubeconform reject the
render).

  include "usage-sink.labels" (dict "ctx" $)
*/}}
{{- define "usage-sink.labels" -}}
app: {{ include "usage-sink.name" .ctx }}
app.kubernetes.io/name: {{ include "usage-sink.name" .ctx }}
app.kubernetes.io/part-of: agentrunner
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/managed-by: {{ .ctx.Release.Service }}
app.kubernetes.io/version: {{ .ctx.Chart.AppVersion | default .ctx.Chart.Version | quote }}
helm.sh/chart: {{ printf "%s-%s" .ctx.Chart.Name .ctx.Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}