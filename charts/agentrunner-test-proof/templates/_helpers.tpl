{{/*
Chart name helper: base resource name. Defaults to "agentrunner-test-proof";
override with nameOverride.
*/}}
{{- define "agentrunner-test-proof.name" -}}
{{- default "agentrunner-test-proof" .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Selector labels.
*/}}
{{- define "agentrunner-test-proof.selectorLabels" -}}
app: {{ include "agentrunner-test-proof.name" . }}
app.kubernetes.io/name: {{ include "agentrunner-test-proof.name" . }}
{{- end -}}

{{/*
Common labels (standard Helm provenance labels). Call sites include it and
never append their own app.kubernetes.io/name or app lines on top
(duplicate YAML mapping keys; strict parsers like kubeconform reject the
render).

  include "agentrunner-test-proof.labels" (dict "ctx" $)
*/}}
{{- define "agentrunner-test-proof.labels" -}}
app: {{ include "agentrunner-test-proof.name" .ctx }}
app.kubernetes.io/name: {{ include "agentrunner-test-proof.name" .ctx }}
app.kubernetes.io/part-of: agentrunner
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/managed-by: {{ .ctx.Release.Service }}
app.kubernetes.io/version: {{ .ctx.Chart.AppVersion | default .ctx.Chart.Version | quote }}
helm.sh/chart: {{ printf "%s-%s" .ctx.Chart.Name .ctx.Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}

{{/*
Persistence is active when an existing PVC is referenced OR the chart should
provision one via persistence.size. Active persistence forces replicas: 1 +
strategy: Recreate (SQLite has no multi-writer support).
*/}}
{{- define "agentrunner-test-proof.persistenceEnabled" -}}
{{- if or .Values.persistence.existingClaim .Values.persistence.size }}true{{- end -}}
{{- end -}}

{{/*
Name of the PVC the Deployment mounts: the operator-provided
persistence.existingClaim when set, otherwise the chart-created
"<name>-data" claim.
*/}}
{{- define "agentrunner-test-proof.persistenceClaimName" -}}
{{- if .Values.persistence.existingClaim -}}
{{- .Values.persistence.existingClaim -}}
{{- else -}}
{{- printf "%s-data" (include "agentrunner-test-proof.name" .) -}}
{{- end -}}
{{- end -}}