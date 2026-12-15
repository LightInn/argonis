// Package config lit la configuration depuis les variables d'environnement
// (fichiers EnvironmentFile des services systemd).
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config regroupe tous les réglages. Chaque processus n'utilise que les siens.
type Config struct {
	DBPath string // ARGONIS_DB

	// Collecteur (root)
	HostRoot      string        // ARGONIS_HOST_ROOT
	Docker        bool          // ARGONIS_DOCKER
	TmpDir        string        // ARGONIS_TMP_DIR
	ScanInterval  time.Duration // ARGONIS_SCAN_INTERVAL : inventaire complet
	MatchInterval time.Duration // ARGONIS_MATCH_INTERVAL : nouvelle correspondance OSV seule
	OSVURL        string        // ARGONIS_OSV_URL
	CoolifyURL    string        // ARGONIS_COOLIFY_URL
	CoolifyToken  string        // ARGONIS_COOLIFY_TOKEN ou ARGONIS_COOLIFY_TOKEN_FILE

	// Dashboard (utilisateur sans privilèges)
	Listen   string // ARGONIS_LISTEN
	Password string // ARGONIS_PASSWORD ou ARGONIS_PASSWORD_FILE (authentification HTTP Basic, utilisateur "argonis")
}

// FromEnv lit la configuration et applique les valeurs par défaut.
func FromEnv() (Config, error) {
	c := Config{
		DBPath:     env("ARGONIS_DB", "/var/lib/argonis/argonis.db"),
		HostRoot:   env("ARGONIS_HOST_ROOT", "/"),
		TmpDir:     env("ARGONIS_TMP_DIR", "/var/lib/argonis/tmp"),
		OSVURL:     env("ARGONIS_OSV_URL", "https://api.osv.dev"),
		CoolifyURL: strings.TrimRight(os.Getenv("ARGONIS_COOLIFY_URL"), "/"),
		Listen:     env("ARGONIS_LISTEN", "127.0.0.1:8484"),
	}
	var err error
	if c.Docker, err = strconv.ParseBool(env("ARGONIS_DOCKER", "true")); err != nil {
		return c, fmt.Errorf("ARGONIS_DOCKER: %w", err)
	}
	if c.ScanInterval, err = time.ParseDuration(env("ARGONIS_SCAN_INTERVAL", "6h")); err != nil {
		return c, fmt.Errorf("ARGONIS_SCAN_INTERVAL: %w", err)
	}
	if c.MatchInterval, err = time.ParseDuration(env("ARGONIS_MATCH_INTERVAL", "1h")); err != nil {
		return c, fmt.Errorf("ARGONIS_MATCH_INTERVAL: %w", err)
	}
	if c.ScanInterval < time.Minute || c.MatchInterval < time.Minute {
		return c, fmt.Errorf("les intervalles doivent être d'au moins 1 minute")
	}
	if c.CoolifyToken, err = secret("ARGONIS_COOLIFY_TOKEN"); err != nil {
		return c, err
	}
	if c.Password, err = secret("ARGONIS_PASSWORD"); err != nil {
		return c, err
	}
	if (c.CoolifyURL == "") != (c.CoolifyToken == "") {
		return c, fmt.Errorf("ARGONIS_COOLIFY_URL et ARGONIS_COOLIFY_TOKEN vont ensemble")
	}
	return c, nil
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

// secret lit NAME, ou le contenu du fichier NAME_FILE.
func secret(name string) (string, error) {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v, nil
	}
	if p := strings.TrimSpace(os.Getenv(name + "_FILE")); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return "", nil
}
