{{/*
Chart name helper: base resource name. Defaults to "egress-sink" (the name
used by the add-on README sample Service and the core render's NetworkPolicy
sink egress rule) so a default install into namespace `egress-sink`
reproduces egress-sink.egress-sink.svc; override with nameOverride.
*/}}
{{- define "egress-sink.name" -}}
{{- default "egress-sink" .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Selector labels. Carries app.kubernetes.io/name: egress-sink — the exact
label the core render's NetworkPolicy sink egress rule podSelector matches
(pkg/render render.go: "app.kubernetes.io/name": "egress-sink"); without it
Envoy's h2c dials to the sink ClusterIP fail closed under every mode.
chart_test.go guards both this and the h2c appProtocol on the Service.
*/}}
{{- define "egress-sink.selectorLabels" -}}
app: {{ include "egress-sink.name" . }}
app.kubernetes.io/name: {{ include "egress-sink.name" . }}
{{- end -}}

{{/*
Common labels (standard Helm provenance labels). Call sites include it and
never append their own app.kubernetes.io/name or app lines on top
(duplicate YAML mapping keys; strict parsers like kubeconform reject the
render).

  include "egress-sink.labels" (dict "ctx" $)
*/}}
{{- define "egress-sink.labels" -}}
app: {{ include "egress-sink.name" .ctx }}
app.kubernetes.io/name: {{ include "egress-sink.name" .ctx }}
app.kubernetes.io/part-of: agentrunner
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/managed-by: {{ .ctx.Release.Service }}
app.kubernetes.io/version: {{ .ctx.Chart.AppVersion | default .ctx.Chart.Version | quote }}
helm.sh/chart: {{ printf "%s-%s" .ctx.Chart.Name .ctx.Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}