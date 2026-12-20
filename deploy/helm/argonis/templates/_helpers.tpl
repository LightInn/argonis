{{- define "argonis.name" -}}{{ .Release.Name }}{{- end -}}
{{- define "argonis.labels" -}}
app.kubernetes.io/name: argonis
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Values.image.tag | default .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}
{{- define "argonis.selector" -}}
app.kubernetes.io/name: argonis
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "argonis.sa" -}}{{ if .Values.serviceAccount.create }}{{ default (include "argonis.name" .) .Values.serviceAccount.name }}{{ else }}{{ default "default" .Values.serviceAccount.name }}{{ end }}{{- end -}}
{{- define "argonis.image" -}}{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}{{- end -}}
{{- define "argonis.authSecret" -}}{{ default (printf "%s-auth" (include "argonis.name" .)) .Values.auth.existingSecret }}{{- end -}}
{{- define "argonis.env" -}}
- {name: ARGONIS_KUBERNETES, value: "true"}
- {name: ARGONIS_NODE_NAME, value: {{ .Values.clusterName | quote }}}
- {name: ARGONIS_CLUSTER_NAME, value: {{ .Values.clusterName | quote }}}
- {name: ARGONIS_SCAN_INTERVAL, value: {{ .Values.scanInterval | quote }}}
- {name: ARGONIS_MATCH_INTERVAL, value: {{ .Values.matchInterval | quote }}}
- {name: ARGONIS_BUMP_INTERVAL, value: {{ .Values.bumpInterval | quote }}}
{{- with .Values.ignoreNamespaces }}
- {name: ARGONIS_KUBE_IGNORE_NAMESPACES, value: {{ . | quote }}}
{{- end }}
{{- with .Values.ownImages }}
- {name: ARGONIS_OWN_IMAGES, value: {{ . | quote }}}
{{- end }}
{{- with .Values.bumpRepos }}
- {name: ARGONIS_BUMP_REPOS, value: {{ . | quote }}}
{{- end }}
{{- with .Values.webhooks }}
- {name: ARGONIS_WEBHOOKS, value: {{ . | quote }}}
- {name: ARGONIS_NOTIFY_MIN, value: {{ $.Values.notifyMin | quote }}}
{{- end }}
{{- if or .Values.github.token .Values.github.existingSecret }}
- name: ARGONIS_GITHUB_TOKEN
  valueFrom: {secretKeyRef: {name: {{ default (printf "%s-github" (include "argonis.name" .)) .Values.github.existingSecret }}, key: token}}
{{- end }}
{{- with .Values.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end -}}
