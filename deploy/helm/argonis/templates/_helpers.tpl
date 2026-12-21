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
{{- /* Mode de la release : « secondaire » ou « principal » (toute autre valeur est refusée). */ -}}
{{- define "argonis.secondary" -}}
{{- if not (has .Values.mode (list "principal" "secondaire")) }}{{ fail (printf "mode : %q, attendu principal ou secondaire" .Values.mode) }}{{ end -}}
{{- if eq .Values.mode "secondaire" }}true{{ end -}}
{{- end -}}
{{- define "argonis.keySecret" -}}{{ default (printf "%s-key" (include "argonis.name" .)) .Values.join.existingKeySecret }}{{- end -}}
{{- define "argonis.joinSecret" -}}{{ default (printf "%s-join" (include "argonis.name" .)) .Values.join.existingSecret }}{{- end -}}
{{- /* Ce qui, changé, recrée le pod : droits sur les secrets de registre, compte du registre, jeton. */ -}}
{{- define "argonis.checksum" -}}
{{- printf "%v|%v|%v|%v|%v|%v" .Values.rbac.pullSecrets .Values.rbac.readPullSecrets .Values.registry.existingSecret .Values.join.token .Values.join.existingSecret .Values.join.url | sha256sum | trunc 16 | quote -}}
{{- end -}}
{{- /* Ce que le principal et le secondaire partagent : le cluster lu et comment. */ -}}
{{- define "argonis.envCluster" -}}
- {name: ARGONIS_KUBERNETES, value: "true"}
- {name: ARGONIS_NODE_NAME, value: {{ .Values.clusterName | quote }}}
- {name: ARGONIS_CLUSTER_NAME, value: {{ .Values.clusterName | quote }}}
- {name: ARGONIS_SCAN_INTERVAL, value: {{ .Values.scanInterval | quote }}}
- {name: ARGONIS_HELM_RELEASE, value: {{ .Release.Name | quote }}}
- name: ARGONIS_POD_NAMESPACE
  valueFrom: {fieldRef: {fieldPath: metadata.namespace}}
{{- with .Values.ignoreNamespaces }}
- {name: ARGONIS_KUBE_IGNORE_NAMESPACES, value: {{ . | quote }}}
{{- end }}
{{- with .Values.ownImages }}
- {name: ARGONIS_OWN_IMAGES, value: {{ . | quote }}}
{{- end }}
{{- if .Values.registry.existingSecret }}
- {name: DOCKER_CONFIG, value: /etc/argonis/registre}
{{- end }}
{{- end -}}
{{- define "argonis.env" -}}
{{ include "argonis.envCluster" . }}
- {name: ARGONIS_MATCH_INTERVAL, value: {{ .Values.matchInterval | quote }}}
- {name: ARGONIS_BUMP_INTERVAL, value: {{ .Values.bumpInterval | quote }}}
{{- with .Values.bumpRepos }}
- {name: ARGONIS_BUMP_REPOS, value: {{ . | quote }}}
{{- end }}
{{- if .Values.ingress.enabled }}
{{- /* Adresse du dashboard d'après l'Ingress : liens des alertes, domaine des passkeys ;
       le contrôleur d'Ingress est un proxy de confiance, qui dit si le visiteur est en HTTPS. */}}
- {name: ARGONIS_DASHBOARD_URL, value: {{ printf "%s://%s" (ternary "https" "http" (gt (len .Values.ingress.tls) 0)) .Values.ingress.host | quote }}}
{{- with .Values.ingress.trustedProxies }}
- {name: ARGONIS_TRUSTED_PROXIES, value: {{ . | quote }}}
{{- end }}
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
