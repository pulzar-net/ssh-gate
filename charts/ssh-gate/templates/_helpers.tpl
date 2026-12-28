{{- define "ssh-gate.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "ssh-gate.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "ssh-gate.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "ssh-gate.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "ssh-gate.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ssh-gate.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "ssh-gate.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "ssh-gate.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "ssh-gate.hostKeySecret" -}}
{{- if .Values.hostKey.existingSecret -}}
{{- .Values.hostKey.existingSecret -}}
{{- else -}}
{{- printf "%s-host-key" (include "ssh-gate.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "ssh-gate.hostKeyKey" -}}
{{- if .Values.hostKey.existingSecret -}}
{{- .Values.hostKey.existingSecretKey -}}
{{- else -}}
ssh_host_ed25519_key
{{- end -}}
{{- end -}}
