{{- define "tenant-guard.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "tenant-guard.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "tenant-guard.selectorLabels" -}}
app.kubernetes.io/name: {{ include "tenant-guard.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "tenant-guard.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "tenant-guard.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "tenant-guard.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "tenant-guard.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "tenant-guard.configMapName" -}}
{{- default (include "tenant-guard.fullname" .) .Values.existingConfigMap }}
{{- end }}

{{- define "tenant-guard.secretName" -}}
{{- default (include "tenant-guard.fullname" .) .Values.secrets.existingSecret }}
{{- end }}

{{/* Address of the MySQL listener, for the config. */}}
{{- define "tenant-guard.listenAddr" -}}
{{- $host := .Values.listenHost | default (ternary "127.0.0.1" "0.0.0.0" (eq .Values.mode "sidecar")) }}
{{- printf "%s:%v" $host .Values.ports.mysql }}
{{- end }}

{{/* Address of the admin endpoint: all addresses only when metrics are scraped. */}}
{{- define "tenant-guard.adminAddr" -}}
{{- $open := and .Values.metrics.enabled (eq .Values.mode "standalone") }}
{{- printf "%s:%v" (ternary "0.0.0.0" "127.0.0.1" $open) .Values.ports.admin }}
{{- end }}

{{- define "tenant-guard.image" -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) }}
{{- end }}

{{/* Stops the render on values that cannot work. */}}
{{- define "tenant-guard.validate" -}}
{{- if not (has .Values.mode (list "standalone" "sidecar")) }}
{{- fail (printf "mode must be standalone or sidecar, not %q" .Values.mode) }}
{{- end }}
{{- if and (not .Values.secrets.existingSecret) (empty .Values.secrets.files) }}
{{- fail "set secrets.existingSecret (a Secret with the files the config names in /etc/tenant-guard/secrets) or secrets.files" }}
{{- end }}
{{- if and (not .Values.existingConfigMap) (not .Values.config) }}
{{- fail "set config (the tenant-guard.toml) or existingConfigMap" }}
{{- end }}
{{- if and .Values.metrics.enabled (eq .Values.mode "sidecar") }}
{{- fail "metrics.enabled is for standalone mode; in sidecar mode, scrape the pod you add the container to" }}
{{- end }}
{{- end }}

{{/* Restart the pods when what they mount changes (rollOnConfigChange). */}}
{{- define "tenant-guard.checksums" -}}
{{- if .Values.rollOnConfigChange }}
{{- if not .Values.existingConfigMap }}
checksum/config: {{ tpl .Values.config . | sha256sum }}
{{- end }}
{{- if not .Values.secrets.existingSecret }}
checksum/secrets: {{ toJson .Values.secrets.files | sha256sum }}
{{- end }}
{{- end }}
{{- end }}

{{/*
The proxy container, shared by the Deployment and the sidecar snippet in NOTES.
The health probes run `tenant-guard health` in the container, so the admin
endpoint can stay on 127.0.0.1.
*/}}
{{- define "tenant-guard.container" -}}
name: tenant-guard
image: {{ include "tenant-guard.image" . }}
imagePullPolicy: {{ .Values.image.pullPolicy }}
args: ["run"]
env:
  - name: TENANT_GUARD_CONFIG
    value: /etc/tenant-guard/config/tenant-guard.toml
{{- with .Values.env }}
  {{- toYaml . | nindent 2 }}
{{- end }}
ports:
  - name: mysql
    containerPort: {{ .Values.ports.mysql }}
  - name: admin
    containerPort: {{ .Values.ports.admin }}
startupProbe:
  exec:
    command: ["tenant-guard", "health"]
  periodSeconds: 1
  failureThreshold: 30
# Ready only while the database answers too (GET /readyz).
readinessProbe:
  exec:
    command: ["tenant-guard", "health", "--ready"]
  periodSeconds: 10
  timeoutSeconds: 5
livenessProbe:
  exec:
    command: ["tenant-guard", "health"]
  periodSeconds: 20
  timeoutSeconds: 5
  failureThreshold: 3
{{- with .Values.resources }}
resources:
  {{- toYaml . | nindent 2 }}
{{- end }}
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
  seccompProfile:
    type: RuntimeDefault
volumeMounts:
  - name: tenant-guard-config
    mountPath: /etc/tenant-guard/config
    readOnly: true
  - name: tenant-guard-secrets
    mountPath: /etc/tenant-guard/secrets
    readOnly: true
  - name: tenant-guard-run
    mountPath: /run/tenant-guard
{{- end }}

{{/* The volumes the container mounts. tenant-guard-run holds a Unix socket, if
the config names one there; mount it in the application container too to use it. */}}
{{- define "tenant-guard.volumes" -}}
- name: tenant-guard-config
  configMap:
    name: {{ include "tenant-guard.configMapName" . }}
- name: tenant-guard-secrets
  secret:
    secretName: {{ include "tenant-guard.secretName" . }}
    defaultMode: 0444
- name: tenant-guard-run
  emptyDir: {}
{{- end }}
