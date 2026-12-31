package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

type procCaps struct {
	PID                     int
	Name                    string
	Inh, Prm, Eff, Bnd, Amb capSet
}

func parseStatus(text string) (procCaps, error) {
	var p procCaps
	seen := false
	for _, ln := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "Name":
			p.Name = v
		case "CapInh":
			p.Inh, _ = parseCapHex(v)
			seen = true
		case "CapPrm":
			p.Prm, _ = parseCapHex(v)
		case "CapEff":
			p.Eff, _ = parseCapHex(v)
		case "CapBnd":
			p.Bnd, _ = parseCapHex(v)
		case "CapAmb":
			p.Amb, _ = parseCapHex(v)
		}
	}
	if !seen {
		return p, errors.New("no Cap* lines found in the status text")
	}
	return p, nil
}

func readProc(pid int) (procCaps, error) {
	path := "/proc/self/status"
	if pid > 0 {
		path = fmt.Sprintf("/proc/%d/status", pid)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return procCaps{}, err
	}
	p, err := parseStatus(string(data))
	p.PID = pid
	return p, err
}

func procReport(p procCaps, title string) *Report {
	r := newReport(title, fmt.Sprintf("pid %d %s", p.PID, p.Name))
	r.Add("Effective", fmt.Sprintf("%s (%d caps)", p.Eff.hex(), len(p.Eff.bits())))
	r.Add("Permitted", p.Prm.hex())
	r.Add("Inheritable", p.Inh.hex())
	r.Add("Bounding", fmt.Sprintf("%s (%d caps)", p.Bnd.hex(), len(p.Bnd.bits())))
	r.Add("Ambient", p.Amb.hex())
	if p.Eff.empty() {
		r.AddHL("Assessment", "no effective capabilities (good)")
	} else if (p.Eff == fullSet()) || len(p.Eff.bits()) >= capCount-1 {
		r.AddFinding(Finding{ID: "PROC-FULL", Severity: SevHigh, Title: "Process holds the FULL capability set (root-equivalent)",
			Subject: p.Name, ATTCK: []string{"T1548"}, Remediation: "Drop capabilities after startup, or run with a restricted bounding set."})
	}
	rows := setFindings(r, p.Eff, " in effective set", "PROC")
	if !p.Amb.empty() {
		r.AddFinding(Finding{ID: "PROC-AMB", Severity: SevMedium, Title: fmt.Sprintf("Ambient capabilities set (%d) — inherited across execve", len(p.Amb.bits())),
			Subject: p.Name, Description: "Ambient caps pass to non-privileged children; unusual outside specific daemons."})
	}
	if full := fullSet(); p.Bnd == full && !p.Eff.empty() {
		r.AddFinding(Finding{ID: "PROC-BND", Severity: SevLow, Title: "Bounding set is unrestricted (all capabilities)",
			Subject: p.Name, Remediation: "Lower the bounding set so dropped caps can never be regained."})
	}
	if len(rows) > 0 {
		r.SetTable([]string{"Bit", "Capability", "Risk", "What it allows"}, rows)
	}
	if len(r.Findings) == 0 {
		r.AddFinding(Finding{Severity: SevInfo, Title: "No risky capabilities in the effective set", Subject: p.Name})
	}
	return r
}
