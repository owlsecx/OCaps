package main

import (
	"path/filepath"
	"strings"
)

const (
	appName    = "OCaps"
	appVersion = "1.0.1"
	appAuthor  = "khaled.s.haddad"
	appWebsite = "owlsec.org"
	appTagline = "Linux Capabilities Auditor"
	appModules = "Decode │ Process │ File xattr │ Scan │ Recommend │ Explain"
	bannerWord = "OCAPS"
)

type Config struct {
	ScanRoots  []string `json:"scan_roots"`
	MaxFiles   int      `json:"max_scan_files"`
	SaveDir    string   `json:"save_dir"`
	Clipboard  bool     `json:"clipboard"`
	MaxHistory int      `json:"max_history"`
	UTC        bool     `json:"utc_timestamps"`
}

func defaultConfig() Config {
	return Config{ScanRoots: []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"}, MaxFiles: 200000,
		SaveDir: filepath.Join(homeDir, "Documents"), Clipboard: true, MaxHistory: 500}
}

func (c *Config) sanitize() {
	if len(c.ScanRoots) == 0 {
		c.ScanRoots = defaultConfig().ScanRoots
	}
	c.MaxFiles = max(1000, min(c.MaxFiles, 5000000))
}

func toolSettings() []setting {
	return []setting{
		{"Scan roots", func() string { return strings.Join(CFG.ScanRoots, ", ") }, func() {
			s := askDefault("Scan roots (comma separated)", strings.Join(CFG.ScanRoots, ","))
			CFG.ScanRoots = nil
			for _, p := range strings.Split(s, ",") {
				if p = strings.TrimSpace(p); p != "" {
					CFG.ScanRoots = append(CFG.ScanRoots, p)
				}
			}
		}},
		{"Max files per scan", func() string { return groupDigits(int64(CFG.MaxFiles)) }, func() {
			CFG.MaxFiles = askInt("Max files per scan", CFG.MaxFiles, 1000, 5000000)
		}},
	}
}
