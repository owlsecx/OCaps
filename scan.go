package main

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type scanHit struct {
	path string
	kind string // filecap | setuid | setgid
	caps capSet
	eff  bool
	mode os.FileMode
}

func scanRoots(ctx context.Context, roots []string, show bool) ([]scanHit, int, error) {
	var hits []scanHit
	count := 0
	prog := startProgress("files", 0, 0, show)
	defer prog.Stop()
	for _, root := range roots {
		if _, err := os.Stat(root); err != nil && len(roots) == 1 {
			return nil, 0, err
		}
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil || d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			count++
			prog.items.Store(int64(count))
			if count > CFG.MaxFiles {
				return filepath.SkipAll
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			mode := info.Mode()
			if v, has, _ := getFileCap(p); has && !v.Permitted.empty() {
				hits = append(hits, scanHit{p, "filecap", v.Permitted, v.Effective, mode})
			}
			if mode&os.ModeSetuid != 0 {
				hits = append(hits, scanHit{p, "setuid", capSet{}, false, mode})
			} else if mode&os.ModeSetgid != 0 {
				hits = append(hits, scanHit{p, "setgid", capSet{}, false, mode})
			}
			return nil
		})
		if ctx.Err() != nil {
			return hits, count, ctx.Err()
		}
	}
	return hits, count, nil
}

func scanReport(hits []scanHit, count int, roots []string) *Report {
	r := newReport("Capability & SUID Scan", strings.Join(roots, ", "))
	fc, su, sg := 0, 0, 0
	// highest-risk first
	risk := func(h scanHit) int {
		m := 0
		for _, b := range h.caps.bits() {
			if d, ok := capByBit(b); ok {
				m = max(m, d.Risk)
			}
		}
		if h.kind == "setuid" {
			m = max(m, 7)
		}
		if h.kind == "setgid" {
			m = max(m, 5)
		}
		return m
	}
	sort.SliceStable(hits, func(i, j int) bool { return risk(hits[i]) > risk(hits[j]) })
	var rows [][]string
	for _, h := range hits {
		switch h.kind {
		case "filecap":
			fc++
			var names []string
			for _, b := range h.caps.bits() {
				if d, ok := capByBit(b); ok {
					names = append(names, d.Short)
				}
			}
			eff := ""
			if h.eff {
				eff = " +eff"
			}
			sev := riskSeverity(risk(h))
			r.AddFinding(Finding{ID: "SCAN-FCAP", Severity: sev, Title: "File caps on " + filepath.Base(h.path) + ": " + strings.Join(names, ",") + eff,
				Subject: h.path, ATTCK: []string{"T1548"}, Description: "getcap " + h.path})
			if len(rows) < CFG.Rows() {
				rows = append(rows, []string{color("filecap", cMagenta), filepath.Base(h.path), color(strconv.Itoa(risk(h)), riskColor(risk(h))), trunc(strings.Join(names, ","), 36) + eff, h.path})
			}
		case "setuid":
			su++
			if len(rows) < CFG.Rows() {
				rows = append(rows, []string{color("setuid", cRed), filepath.Base(h.path), "7", h.mode.String(), h.path})
			}
		case "setgid":
			sg++
			if len(rows) < CFG.Rows() {
				rows = append(rows, []string{color("setgid", cOrange), filepath.Base(h.path), "5", h.mode.String(), h.path})
			}
		}
	}
	r.Add("Files scanned", groupDigits(int64(count)))
	r.AddHL("File-capability binaries", strconv.Itoa(fc))
	r.AddHL("setuid binaries", strconv.Itoa(su))
	r.AddHL("setgid binaries", strconv.Itoa(sg))
	r.SetTable([]string{"Kind", "Binary", "Risk", "Detail", "Path"}, rows)
	r.Note("File capabilities are a least-privilege alternative to setuid root — but a dangerous cap can still be full compromise.")
	if count > CFG.MaxFiles {
		r.Note(fmt.Sprintf("Scan stopped at the %s-file limit (Settings).", groupDigits(int64(CFG.MaxFiles))))
	}
	if fc+su+sg == 0 {
		r.AddFinding(Finding{Severity: SevInfo, Title: "No file-capability or setuid/setgid binaries found", Subject: strings.Join(roots, ", ")})
	}
	return r
}

func (c Config) Rows() int { return 200 }
