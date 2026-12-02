package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Config configures engine resolution with strict precedence:
// explicit API option > env > config file > default.
type Config struct {
	Engine         string
	LightpandaPath string
	ChromePath     string
	ExecPath       string
	ConfigPath     string
	Getenv         func(string) string
}

// FileConfig represents the optional JSON config file ($NABD_CONFIG or XDG nbrowse/config.json).
type FileConfig struct {
	Engine         string `json:"engine,omitempty"`
	LightpandaPath string `json:"lightpanda_path,omitempty"`
	ChromePath     string `json:"chrome_path,omitempty"`
}

// ResolvedConfig captures the effective validated configuration and the origin layer
// that determined the requested engine.
type ResolvedConfig struct {
	Requested      Kind   `json:"requested_engine"`
	EngineSource   string `json:"engine_source"` // "api" | "env" | "config" | "default"
	ChromePath     string `json:"chrome_path,omitempty"`
	ChromeSource   string `json:"chrome_source,omitempty"`
	LightpandaPath string `json:"lightpanda_path,omitempty"`
	LightpandaSrc  string `json:"lightpanda_source,omitempty"`
	ConfigFile     string `json:"config_file,omitempty"`
}

// ParseKind validates raw engine names. Empty returns "", nil.
func ParseKind(raw string) (Kind, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "":
		return "", nil
	case string(KindChromium):
		return KindChromium, nil
	case string(KindLightpanda):
		return KindLightpanda, nil
	case string(KindAuto):
		return KindAuto, nil
	default:
		return "", &ConfigError{
			Field:  "engine",
			Value:  raw,
			Detail: "must be one of: chromium, lightpanda, auto",
		}
	}
}

// ResolveConfig validates all layers and computes effective settings using:
// explicit API option > environment variables > config file > DefaultKind.
func ResolveConfig(cfg Config, defaultEngine Kind) (ResolvedConfig, error) {
	if defaultEngine == "" || defaultEngine == KindAuto {
		defaultEngine = DefaultKind
	}
	getenv := cfg.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	apiEngine, err := ParseKind(cfg.Engine)
	if err != nil {
		return ResolvedConfig{}, err
	}
	envEngineRaw := getenv(EnvBrowserEngine)
	envEngine, err := ParseKind(envEngineRaw)
	if err != nil {
		return ResolvedConfig{}, &ConfigError{
			Field:  EnvBrowserEngine,
			Value:  envEngineRaw,
			Detail: "must be one of: chromium, lightpanda, auto",
		}
	}

	fileCfg, cfgPath, err := loadFileConfig(cfg.ConfigPath, getenv)
	if err != nil {
		return ResolvedConfig{}, err
	}
	fileEngine, err := ParseKind(fileCfg.Engine)
	if err != nil {
		return ResolvedConfig{}, &ConfigError{
			Field:  "config.engine",
			Value:  fileCfg.Engine,
			Detail: "must be one of: chromium, lightpanda, auto",
		}
	}

	requested := defaultEngine
	source := "default"
	switch {
	case apiEngine != "":
		requested = apiEngine
		source = "api"
	case envEngine != "":
		requested = envEngine
		source = "env"
	case fileEngine != "":
		requested = fileEngine
		source = "config"
	}

	// Resolve Chromium path: explicit ChromePath > ExecPath (unless explicitly lightpanda) > NABD_CHROME > file.
	execForChrome := ""
	if requested != KindLightpanda {
		execForChrome = cfg.ExecPath
	}
	chromePath, chromeSrc := firstPathWithSource(
		pathCandidate{cfg.ChromePath, "api"},
		pathCandidate{execForChrome, "exec_path"},
		pathCandidate{getenv(EnvChrome), "env"},
		pathCandidate{fileCfg.ChromePath, "config"},
	)

	// Resolve Lightpanda path: explicit LightpandaPath > ExecPath (only when explicitly lightpanda) > NABD_LIGHTPANDA > file.
	execForLP := ""
	if requested == KindLightpanda {
		execForLP = cfg.ExecPath
	}
	lpPath, lpSrc := firstPathWithSource(
		pathCandidate{cfg.LightpandaPath, "api"},
		pathCandidate{execForLP, "exec_path"},
		pathCandidate{getenv(EnvLightpanda), "env"},
		pathCandidate{fileCfg.LightpandaPath, "config"},
	)

	return ResolvedConfig{
		Requested:      requested,
		EngineSource:   source,
		ChromePath:     chromePath,
		ChromeSource:   chromeSrc,
		LightpandaPath: lpPath,
		LightpandaSrc:  lpSrc,
		ConfigFile:     cfgPath,
	}, nil
}

type pathCandidate struct {
	val string
	src string
}

func firstPathWithSource(cands ...pathCandidate) (string, string) {
	for _, c := range cands {
		if v := strings.TrimSpace(c.val); v != "" {
			return v, c.src
		}
	}
	return "", ""
}

func loadFileConfig(explicitPath string, getenv func(string) string) (FileConfig, string, error) {
	explicit := strings.TrimSpace(explicitPath) != ""
	path := strings.TrimSpace(explicitPath)
	if path == "" {
		if envPath := strings.TrimSpace(getenv(EnvConfigPath)); envPath != "" {
			path = envPath
			explicit = true
		}
	}
	if path == "" {
		if xdg := strings.TrimSpace(getenv("XDG_CONFIG_HOME")); xdg != "" {
			path = filepath.Join(xdg, "nbrowse", "config.json")
		} else if home := strings.TrimSpace(getenv("HOME")); home != "" {
			path = filepath.Join(home, ".config", "nbrowse", "config.json")
		} else if dir, err := os.UserConfigDir(); err == nil && dir != "" {
			path = filepath.Join(dir, "nbrowse", "config.json")
		}
	}
	if path == "" {
		return FileConfig{}, "", nil
	}

	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicit {
			return FileConfig{}, "", nil
		}
		return FileConfig{}, path, &ConfigError{Field: "config_file", Value: path, Err: err}
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return FileConfig{}, path, &ConfigError{
			Field:  "config_file",
			Value:  path,
			Detail: "symlink config files are rejected",
		}
	}
	if !fi.Mode().IsRegular() {
		return FileConfig{}, path, &ConfigError{
			Field:  "config_file",
			Value:  path,
			Detail: "must be a regular file",
		}
	}
	if fi.Size() > 64*1024 {
		return FileConfig{}, path, &ConfigError{
			Field:  "config_file",
			Value:  path,
			Detail: "config file exceeds 64 KiB limit",
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return FileConfig{}, path, &ConfigError{Field: "config_file", Value: path, Err: err}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var fc FileConfig
	if err := dec.Decode(&fc); err != nil {
		return FileConfig{}, path, &ConfigError{Field: "config_file", Value: path, Err: err}
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return FileConfig{}, path, &ConfigError{
			Field:  "config_file",
			Value:  path,
			Detail: fmt.Sprintf("unexpected trailing JSON content in %s", path),
		}
	}
	return fc, path, nil
}
