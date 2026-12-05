package main

import (
	"context"
	"os"
	"sort"
	"strconv"
	"strings"
)

func moduleDecode(ctx context.Context) {
	printHeader("Decode a Capability Set")
	hintMsg("A hex mask (0000003fffffffff), or names (cap_net_raw,cap_setuid), or 'all'.")
	section("Input")
	r, err := runDecode(askRequired("Mask or names"))
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleProcess(ctx context.Context) {
	printHeader("Audit a Process")
	section("Input")
	ch := menuChoice([][2]string{{"1", "By PID (reads /proc/PID/status)"}, {"2", "Paste a /proc/PID/status"}}, "Source")
	if ch == "1" {
		pid := askInt("PID (0 = this process)", 0, 0, 1<<30)
		p, err := readProc(pid)
		if !handleErr(err) {
			return
		}
		finishReport(procReport(p, "Process Capabilities"))
		return
	}
	p, err := parseStatus(askMultiline("Paste the status text (needs the Cap* lines)"))
	if handleErr(err) {
		finishReport(procReport(p, "Process Capabilities"))
	}
}

func moduleFileCap(ctx context.Context) {
	printHeader("File Capabilities (xattr)")
	section("Input")
	path := askFile("Binary path")
	v, has, err := getFileCap(path)
	if !handleErr(err) {
		return
	}
	if !has {
		infoMsg("No security.capability xattr on this file.")
		if st, e := os.Stat(path); e == nil && (st.Mode()&os.ModeSetuid != 0 || st.Mode()&os.ModeSetgid != 0) {
			warnMsg("It is setuid/setgid though: " + st.Mode().String())
		}
		return
	}
	finishReport(fileCapReport(path, v))
}

func moduleScan(ctx context.Context) {
	printHeader("Scan for File-Caps and SUID Binaries")
	section("Options")
	rootsStr := askDefault("Roots to scan (comma separated)", strings.Join(CFG.ScanRoots, ","))
	var roots []string
	for _, p := range strings.Split(rootsStr, ",") {
		if p = strings.TrimSpace(p); p != "" {
			roots = append(roots, p)
		}
	}
	hits, count, err := scanRoots(ctx, roots, true)
	if handleErr(err) {
		finishReport(scanReport(hits, count, roots))
	}
}

func moduleRecommend(ctx context.Context) {
	printHeader("Recommend a Minimal Set")
	section("Workload")
	var names []string
	for k := range workloads {
		names = append(names, k)
	}
	sort.Strings(names)
	hintMsg("Workloads: " + strings.Join(names, ", "))
	r, err := runRecommend(askDefault("Workload", "web"))
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleSelf(ctx context.Context) {
	printHeader("Audit This Process (OCaps itself)")
	p, err := readProc(0)
	if !handleErr(err) {
		return
	}
	finishReport(procReport(p, "Self Capabilities"))
}

func moduleCompare(ctx context.Context) {
	printHeader("Compare Two Capability Sets")
	section("Input")
	r, err := runCompare(askRequired("Set A (hex or names)"), askRequired("Set B (hex or names)"))
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleExplain(ctx context.Context) {
	printHeader("Explain a Capability")
	section("Input")
	r, err := runExplain(askRequired("Capability name or keyword"))
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleEncyclopedia(ctx context.Context) {
	printHeader("Capability Encyclopedia")
	var rows [][]string
	caps := append([]CapDef(nil), capDB...)
	sort.SliceStable(caps, func(i, j int) bool { return caps[i].Risk > caps[j].Risk })
	for _, c := range caps {
		rows = append(rows, []string{strconv.Itoa(c.Bit), c.Name, color(strconv.Itoa(c.Risk), riskColor(c.Risk)), trunc(c.Escalation, 52)})
	}
	table([]string{"Bit", "Capability", "Risk", "Escalation path"}, rows, []string{cDim, cWhite, cYellow, cDim})
	hintMsg("Sorted by risk. 'Explain' gives the full description, ATT&CK and CWE for one capability.")
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "Decode Set", "Hex mask or names → capability list", moduleDecode},
		{"2", cGreen, "Audit Process", "/proc/PID/status capability sets", moduleProcess},
		{"3", cGreen, "File Capabilities", "Read a binary's security.capability", moduleFileCap},
		{"4", cCyan, "Scan Filesystem", "Find file-cap + setuid/setgid binaries", moduleScan},
		{"5", cCyan, "Recommend Minimal", "Least-privilege set for a workload", moduleRecommend},
		{"6", cCyan, "Audit Self", "This process's capabilities", moduleSelf},
		{"7", cMagenta, "Compare Sets", "Diff two capability sets", moduleCompare},
		{"8", cMagenta, "Explain", "Full detail for one capability", moduleExplain},
		{"9", cMagenta, "Encyclopedia", "All 41 capabilities by risk", moduleEncyclopedia},
		{"S", cYellow, "Settings", "Scan roots, limits", moduleSettings},
		{"H", cYellow, "History", "View & search past operations", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("CAPABILITY SETS")
	h.Rows("Eff = effective (active now)   Prm = permitted (may raise)",
		"Inh = inheritable   Bnd = bounding (ceiling)   Amb = ambient (survives exec)",
		"See a process:  cat /proc/self/status | grep Cap",
		"See a file:     getcap /usr/bin/ping")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OCaps --help",
		"OCaps --decode 0000003fffffffff      OCaps --decode cap_net_raw,cap_setuid",
		"OCaps --pid 1                        OCaps --self",
		"OCaps --file /usr/bin/ping           OCaps --scan /usr/bin,/usr/sbin",
		"OCaps --recommend web                OCaps --explain cap_sys_admin",
		"OCaps --compare 0000003fffffffff cap_net_bind_service",
		"OCaps --scan --json   (exit 3 if HIGH/CRITICAL file-caps found)")
	h.End()
}
