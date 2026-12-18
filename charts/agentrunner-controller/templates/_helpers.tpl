{{- define "agentrunner-controller.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "agentrunner-controller.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "agentrunner-controller.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "agentrunner-controller.labels" -}}
helm.sh/chart: {{ include "agentrunner-controller.chart" . }}
{{ include "agentrunner-controller.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "agentrunner-controller.selectorLabels" -}}
app.kubernetes.io/name: {{ include "agentrunner-controller.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "agentrunner-controller.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "agentrunner-controller.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- /*
RBAC delegator (issue #428): the chart-installed identity that legitimately holds
the arc-manager Role's verbs, which the controller ServiceAccount must never hold
(issue #417: zero secrets read verbs). The controller impersonates it
(--rbac-impersonate-as) when applying the bundle's Role/RoleBinding.
*/ -}}
{{- define "agentrunner-controller.rbacDelegatorName" -}}
{{- default (printf "%s-rbac-delegator" (include "agentrunner-controller.fullname" .)) .Values.rbac.delegatorServiceAccountName | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "agentrunner-controller.rbacDelegatorClusterRoleName" -}}
{{- printf "%s-rbac-delegator" (include "agentrunner-controller.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- /*
Impersonation grant (issue #433): namespace-scoped Role/RoleBinding in the
controller's own namespace — the delegator ServiceAccount always lives there,
and `impersonate` on a namespaced resource can be granted from a Role in that
resource's namespace with resourceNames still working. The name is unchanged
from the ClusterRole era, so a helm upgrade only churns the object kinds once.
*/ -}}
{{- define "agentrunner-controller.rbacImpersonatorName" -}}
{{- printf "%s-rbac-impersonator" (include "agentrunner-controller.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
