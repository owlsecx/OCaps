package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

func toSet(s string) (capSet, error) {
	s = strings.TrimSpace(s)
	if regexp.MustCompile(`^(0x)?[0-9a-fA-F]+$`).MatchString(s) && !strings.ContainsAny(s, "_, ") {
		return parseCapHex(s)
	}
	c, unknown, _ := parseCapNames(s)
	if len(unknown) > 0 {
		return c, fmt.Errorf("unknown capability name(s): %s", strings.Join(unknown, ", "))
	}
	return c, nil
}

// unknownBits names the bits of a hex mask that stand for no capability.
func unknownBits(input string) string {
	s := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(input)), "0x")
	v, err := strconv.ParseUint(s, 16, 64)
	if err != nil {
		return ""
	}
	var out []string
	for b := capCount; b < 64; b++ {
		if v>>uint(b)&1 == 1 {
			out = append(out, strconv.Itoa(b))
		}
	}
	if len(out) > 3 {
		return out[0] + " … " + out[len(out)-1]
	}
	return strings.Join(out, ", ")
}

func runDecode(input string) (*Report, error) {
	c, err := toSet(input)
	if err != nil {
		return nil, err
	}
	r := newReport("Decode Capability Set", input)
	r.AddHL("Hex mask", c.hex())
	r.Add("Count", fmt.Sprintf("%d of %d capabilities", len(c.bits()), capCount))
	if extra := unknownBits(input); extra != "" {
		r.Note("Bits without a capability on Linux up to 6.12: " + extra)
	}
	if c == fullSet() {
		r.Add("Note", "this is the FULL set (= root)")
	}
	rows := setFindings(r, c, "", "CAP")
	r.SetTable([]string{"Bit", "Capability", "Risk", "What it allows"}, rows)
	if len(c.bits()) == 0 {
		r.Note("Empty set — no capabilities.")
	}
	r.Copy = c.hex()
	return r, nil
}

func runCompare(a, b string) (*Report, error) {
	sa, err := toSet(a)
	if err != nil {
		return nil, fmt.Errorf("A: %v", err)
	}
	sb, err := toSet(b)
	if err != nil {
		return nil, fmt.Errorf("B: %v", err)
	}
	r := newReport("Compare Capability Sets", "")
	r.Add("A", sa.hex())
	r.Add("B", sb.hex())
	onlyA := sa.diff(sb)
	onlyB := sb.diff(sa)
	name := func(bits []int) string {
		var n []string
		for _, b := range bits {
			if d, ok := capByBit(b); ok {
				n = append(n, d.Short)
			}
		}
		if len(n) == 0 {
			return "(none)"
		}
		return strings.Join(n, ", ")
	}
	if sa == sb {
		r.AddHL("Result", "IDENTICAL")
	} else {
		r.AddHL("Result", "DIFFERENT")
		r.Add("Only in A", name(onlyA.bits()))
		r.Add("Only in B", name(onlyB.bits()))
		r.exitCode = 1
	}
	return r, nil
}

func runExplain(name string) (*Report, error) {
	d, ok := capByName(name)
	if !ok {
		// search descriptions
		var rows [][]string
		q := strings.ToLower(name)
		for _, c := range capDB {
			if strings.Contains(strings.ToLower(c.Name+c.Desc+c.Escalation), q) {
				rows = append(rows, []string{c.Name, color(strconv.Itoa(c.Risk), riskColor(c.Risk)), trunc(c.Desc, 56)})
			}
		}
		if len(rows) == 0 {
			return nil, fmt.Errorf("no capability matches %q", name)
		}
		r := newReport("Capability Search", name)
		r.SetTable([]string{"Capability", "Risk", "Description"}, rows)
		return r, nil
	}
	r := newReport("Capability: "+d.Name, d.Name)
	r.AddHL("Risk", fmt.Sprintf("%d / 10", d.Risk))
	r.Add("Bit", strconv.Itoa(d.Bit))
	r.Add("Since kernel", d.KernelSince)
	r.Add("Description", d.Desc)
	r.Add("Escalation path", d.Escalation)
	if len(d.ATTCK) > 0 {
		r.Add("ATT&CK", strings.Join(d.ATTCK, ", "))
	}
	r.Add("CWE", d.CWE)
	if d.Risk >= 7 {
		r.Note("High-risk: granting this is often equivalent to root. Avoid it; use a narrower capability if one exists.")
	}
	return r, nil
}
