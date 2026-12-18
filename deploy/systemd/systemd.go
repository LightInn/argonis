// Package systemd embarque les unités systemd et les fichiers de configuration par
// défaut, pour que "argonis setup" installe tout depuis le seul binaire.
package systemd

import "embed"

// Files contient les unités systemd et les modèles de configuration.
//
//go:embed *.service *.env
var Files embed.FS
