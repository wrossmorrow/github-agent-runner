{{/*
Chart name helper: base resource name. Defaults to the reference-manifest
name (addons/egress-gate/deploy/*.yaml) so a default install into namespace
`egress-gate` reproduces egress-gate.egress-gate.svc; override with
nameOverride.
*/}}
{{- define "egress-gate.name" -}}
{{- default "egress-gate" .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Selector labels — must match deploy/manifests semantics: the NetworkPolicy
podSelector and the Service selector select on app.kubernetes.io/name only.
*/}}
{{- define "egress-gate.selectorLabels" -}}
app.kubernetes.io/name: {{ include "egress-gate.name" . }}
{{- end -}}

{{/*
Common labels (mirrors the deploy/ manifests: name + part-of, plus the
standard Helm provenance labels). Call sites include it and never append
their own app.kubernetes.io/name or part-of lines on top (duplicate YAML
mapping keys; strict parsers like kubeconform reject the render).

  include "egress-gate.labels" (dict "ctx" $)
*/}}
{{- define "egress-gate.labels" -}}
app.kubernetes.io/name: {{ include "egress-gate.name" .ctx }}
app.kubernetes.io/part-of: agentrunner-egress
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/managed-by: {{ .ctx.Release.Service }}
app.kubernetes.io/version: {{ .ctx.Chart.AppVersion | default .ctx.Chart.Version | quote }}
helm.sh/chart: {{ printf "%s-%s" .ctx.Chart.Name .ctx.Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}

{{/*
CA distribution job name (hook job + its RBAC).
*/}}
{{- define "egress-gate.caDistName" -}}
{{- printf "%s-ca-dist" (include "egress-gate.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}