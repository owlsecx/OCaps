package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

var workloads = map[string][]string{
	"web":        {"cap_net_bind_service"},
	"proxy":      {"cap_net_bind_service"},
	"dns":        {"cap_net_bind_service"},
	"ping":       {"cap_net_raw"},
	"packet":     {"cap_net_raw", "cap_net_admin"},
	"firewall":   {"cap_net_admin", "cap_net_raw"},
	"vpn":        {"cap_net_admin"},
	"container":  {"cap_sys_admin", "cap_net_admin", "cap_sys_chroot", "cap_setuid", "cap_setgid"},
	"debugger":   {"cap_sys_ptrace"},
	"timekeeper": {"cap_sys_time"},
	"backup":     {"cap_dac_read_search", "cap_fowner"},
	"none":       {},
}

func runRecommend(workload string) (*Report, error) {
	keep, ok := workloads[strings.ToLower(workload)]
	if !ok {
		var names []string
		for k := range workloads {
			names = append(names, k)
		}
		sort.Strings(names)
		return nil, fmt.Errorf("unknown workload %q (have: %s)", workload, strings.Join(names, ", "))
	}
	var keepSet capSet
	var keepNames []string
	for _, n := range keep {
		if d, found := capByName(n); found {
			keepSet.set(d.Bit)
			keepNames = append(keepNames, d.Name)
		}
	}
	r := newReport("Recommended Capabilities", workload)
	if len(keepNames) == 0 {
		r.AddHL("Keep", "none — drop ALL capabilities")
	} else {
		r.AddHL("Keep", strings.Join(keepNames, ", "))
	}
	r.Add("Drop", fmt.Sprintf("the other %d capabilities", capCount-len(keepNames)))
	// setcap line
	var permParts []string
	for _, n := range keepNames {
		permParts = append(permParts, strings.ToLower(n)+"+ep")
	}
	setcap := "setcap -r <binary>   # drop all file caps"
	if len(permParts) > 0 {
		setcap = "setcap " + strings.Join(permParts, " ") + " <binary>"
	}
	dockerDrop := "docker run --cap-drop=ALL"
	for _, n := range keepNames {
		dockerDrop += " --cap-add=" + strings.ToUpper(strings.TrimPrefix(n, "CAP_"))
	}
	bounding := "--cap-drop=ALL"
	var body strings.Builder
	fmt.Fprintf(&body, "# setcap (file capabilities)\n%s\n\n", setcap)
	fmt.Fprintf(&body, "# Docker / Podman\n%s\n\n", dockerDrop)
	fmt.Fprintf(&body, "# systemd unit\n[Service]\nCapabilityBoundingSet=%s\nAmbientCapabilities=%s\nNoNewPrivileges=yes\n",
		firstNonEmpty(strings.Join(mapStr2(keepNames, func(s string) string { return "CAP_" + strings.ToUpper(strings.TrimPrefix(s, "CAP_")) }), " "), ""),
		"")
	_ = bounding
	r.Body = body.String()
	var rows [][]string
	for _, n := range keepNames {
		if d, ok := capByName(n); ok {
			rows = append(rows, []string{d.Name, color(strconv.Itoa(d.Risk), riskColor(d.Risk)), trunc(d.Escalation, 60)})
		}
	}
	if len(rows) > 0 {
		r.SetTable([]string{"Keep capability", "Risk", "Why the workload needs it"}, rows)
	}
	r.Copy = body.String()
	return r, nil
}

func mapStr2(in []string, f func(string) string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = f(s)
	}
	return out
}
