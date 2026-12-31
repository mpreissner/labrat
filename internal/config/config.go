// Package config loads labrat settings from the environment.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

type Config struct {
	Listen         string
	DataDir        string
	PVEURL         string
	PVETokenID     string
	PVETokenSecret string
	PVEInsecure    bool
	PVECAFile      string
	SSHUser        string
	SSHKeyFile     string
	SSHKnownHosts  string
	AdminPassword  string
	LLMAPIKey      string
	TrivyBin       string
	ScanInterval   time.Duration
	Workers        int
}

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && v != "" {
		return v
	}
	return def
}

// Load reads configuration from LABRAT_* environment variables.
func Load() (*Config, error) {
	c := &Config{
		Listen:         env("LABRAT_LISTEN", ":8080"),
		DataDir:        env("LABRAT_DATA", "./data"),
		PVEURL:         env("LABRAT_PVE_URL", ""),
		PVETokenID:     env("LABRAT_PVE_TOKEN_ID", ""),
		PVETokenSecret: env("LABRAT_PVE_TOKEN_SECRET", ""),
		PVECAFile:      env("LABRAT_PVE_CA", ""),
		SSHUser:        env("LABRAT_SSH_USER", "root"),
		SSHKeyFile:     env("LABRAT_SSH_KEY", ""),
		SSHKnownHosts:  env("LABRAT_SSH_KNOWN_HOSTS", ""),
		AdminPassword:  env("LABRAT_ADMIN_PASSWORD", ""),
		LLMAPIKey:      env("LABRAT_LLM_API_KEY", ""),
		TrivyBin:       env("LABRAT_TRIVY", "trivy"),
	}
	var err error
	if c.PVEInsecure, err = strconv.ParseBool(env("LABRAT_PVE_INSECURE", "false")); err != nil {
		return nil, fmt.Errorf("LABRAT_PVE_INSECURE: %w", err)
	}
	if c.ScanInterval, err = time.ParseDuration(env("LABRAT_SCAN_INTERVAL", "6h")); err != nil {
		return nil, fmt.Errorf("LABRAT_SCAN_INTERVAL: %w", err)
	}
	if c.Workers, err = strconv.Atoi(env("LABRAT_WORKERS", "4")); err != nil || c.Workers < 1 {
		return nil, fmt.Errorf("LABRAT_WORKERS must be a positive integer")
	}
	if c.SSHKeyFile == "" {
		c.SSHKeyFile = filepath.Join(c.DataDir, "id_ed25519")
	}
	return c, nil
}

// DBPath is the SQLite database location.
func (c *Config) DBPath() string { return filepath.Join(c.DataDir, "labrat.db") }

// TrivyCacheDir holds trivy's vulnerability database (about 2 GB).
func (c *Config) TrivyCacheDir() string { return filepath.Join(c.DataDir, "trivy") }

// PVEConfigured reports whether Proxmox credentials are present.
func (c *Config) PVEConfigured() bool {
	return c.PVEURL != "" && c.PVETokenID != "" && c.PVETokenSecret != ""
}
