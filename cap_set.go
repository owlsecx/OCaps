package main

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type capSet struct{ Lo, Hi uint32 }

func (c capSet) has(b int) bool {
	if b < 32 {
		return c.Lo&(1<<uint(b)) != 0
	}
	return c.Hi&(1<<uint(b-32)) != 0
}

func (c *capSet) set(b int) {
	if b < 32 {
		c.Lo |= 1 << uint(b)
	} else {
		c.Hi |= 1 << uint(b-32)
	}
}

func (c capSet) bits() []int {
	var out []int
	for b := 0; b < capCount; b++ {
		if c.has(b) {
			out = append(out, b)
		}
	}
	return out
}

func (c capSet) empty() bool { return c.Lo == 0 && c.Hi == 0 }

func (c capSet) hex() string { return fmt.Sprintf("%08x%08x", c.Hi, c.Lo) }

func (c capSet) diff(o capSet) capSet {
	return capSet{Lo: c.Lo &^ o.Lo, Hi: c.Hi &^ o.Hi}
}

func fullSet() capSet {
	var c capSet
	for b := 0; b < capCount; b++ {
		c.set(b)
	}
	return c
}

var capByBitIdx map[int]CapDef

var capByNameIdx map[string]CapDef

func init() {
	capByBitIdx = map[int]CapDef{}
	capByNameIdx = map[string]CapDef{}
	for _, c := range capDB {
		capByBitIdx[c.Bit] = c
		capByNameIdx[strings.ToLower(c.Name)] = c
		capByNameIdx[strings.ToLower(c.Short)] = c
		capByNameIdx[strings.ToLower(strings.TrimPrefix(c.Name, "CAP_"))] = c
	}
}

func capByBit(b int) (CapDef, bool) { d, ok := capByBitIdx[b]; return d, ok }

func capByName(n string) (CapDef, bool) {
	d, ok := capByNameIdx[strings.ToLower(strings.TrimSpace(n))]
	return d, ok
}

func parseCapHex(s string) (capSet, error) {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	if s == "" {
		return capSet{}, errors.New("empty capability mask")
	}
	if strings.Trim(s, "0123456789abcdef") != "" {
		return capSet{}, fmt.Errorf("not a hex mask: %q", s)
	}
	if len(s) > 16 {
		s = s[len(s)-16:]
	}
	for len(s) < 16 {
		s = "0" + s
	}
	hi, _ := strconv.ParseUint(s[:8], 16, 32)
	lo, _ := strconv.ParseUint(s[8:], 16, 32)
	return capSet{Lo: uint32(lo), Hi: uint32(hi)}, nil
}

func parseCapNames(s string) (capSet, []string, error) {
	var c capSet
	var unknown []string
	for _, tok := range regexp.MustCompile(`[,\s]+`).Split(strings.TrimSpace(s), -1) {
		if tok == "" {
			continue
		}
		if strings.EqualFold(tok, "all") || strings.EqualFold(tok, "cap_full_set") {
			return fullSet(), nil, nil
		}
		if d, ok := capByName(tok); ok {
			c.set(d.Bit)
		} else {
			unknown = append(unknown, tok)
		}
	}
	return c, unknown, nil
}

func riskColor(r int) string {
	switch {
	case r >= 9:
		return cRed + cBold
	case r >= 7:
		return cRed
	case r >= 5:
		return cOrange
	case r >= 3:
		return cYellow
	}
	return cGreen
}

func riskSeverity(r int) string {
	switch {
	case r >= 9:
		return SevCritical
	case r >= 7:
		return SevHigh
	case r >= 5:
		return SevMedium
	case r >= 2:
		return SevLow
	}
	return SevInfo
}

// setFindings adds a finding per capability in the set and returns the rows.
func setFindings(r *Report, c capSet, where, idKind string) [][]string {
	var rows [][]string
	bits := c.bits()
	for _, b := range bits {
		d, ok := capByBit(b)
		if !ok {
			rows = append(rows, []string{strconv.Itoa(b), fmt.Sprintf("CAP_%d", b), "?", "unknown capability"})
			continue
		}
		rows = append(rows, []string{strconv.Itoa(b), d.Name, color(strconv.Itoa(d.Risk), riskColor(d.Risk)), trunc(d.Escalation, 60)})
		if d.Risk >= 5 {
			r.AddFinding(Finding{ID: idKind + "-" + d.Short, Severity: riskSeverity(d.Risk),
				Title: d.Name + " present" + where, Subject: d.Name, Description: d.Escalation,
				ATTCK: d.ATTCK, CWE: d.CWE, Remediation: "Drop " + d.Name + " unless the workload needs it."})
		}
	}
	return rows
}
