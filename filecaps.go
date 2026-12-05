package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"syscall"
)

const (
	vfsCapRev1  = 0x01000000
	vfsCapRev2  = 0x02000000
	vfsCapRev3  = 0x03000000
	vfsFlagMask = 0x000000ff
	vfsEffBit   = 0x000000001
)

type vfsCap struct {
	Version     int
	Effective   bool
	Permitted   capSet
	Inheritable capSet
	RootUID     uint32
}

func parseVfsCap(data []byte) (vfsCap, error) {
	var v vfsCap
	if len(data) < 4 {
		return v, errors.New("xattr too short")
	}
	magic := binary.LittleEndian.Uint32(data[0:4])
	v.Effective = magic&vfsEffBit != 0
	switch magic &^ uint32(vfsFlagMask) {
	case vfsCapRev1:
		v.Version = 1
		if len(data) < 12 {
			return v, errors.New("v1 truncated")
		}
		v.Permitted.Lo = binary.LittleEndian.Uint32(data[4:8])
		v.Inheritable.Lo = binary.LittleEndian.Uint32(data[8:12])
	case vfsCapRev2, vfsCapRev3:
		v.Version = 2
		if len(data) < 20 {
			return v, errors.New("v2 truncated")
		}
		v.Permitted.Lo = binary.LittleEndian.Uint32(data[4:8])
		v.Inheritable.Lo = binary.LittleEndian.Uint32(data[8:12])
		v.Permitted.Hi = binary.LittleEndian.Uint32(data[12:16])
		v.Inheritable.Hi = binary.LittleEndian.Uint32(data[16:20])
		if magic&^uint32(vfsFlagMask) == vfsCapRev3 {
			v.Version = 3
			if len(data) >= 24 {
				v.RootUID = binary.LittleEndian.Uint32(data[20:24])
			}
		}
	default:
		return v, fmt.Errorf("unknown VFS cap revision 0x%08x", magic&^uint32(vfsFlagMask))
	}
	return v, nil
}

func getFileCap(path string) (vfsCap, bool, error) {
	buf := make([]byte, 64)
	sz, err := syscall.Getxattr(path, "security.capability", buf)
	if err != nil {
		if err == syscall.ENODATA || err == syscall.ENOTSUP {
			return vfsCap{}, false, nil
		}
		return vfsCap{}, false, err
	}
	v, err := parseVfsCap(buf[:sz])
	return v, true, err
}

func fileCapReport(path string, v vfsCap) *Report {
	r := newReport("File Capabilities", path)
	r.AddHL("Version", fmt.Sprintf("v%d", v.Version))
	r.Add("Effective bit", map[bool]string{true: "set (caps apply even to non-root)", false: "clear"}[v.Effective])
	if v.Version == 3 {
		r.Add("Root UID", strconv.Itoa(int(v.RootUID)))
	}
	rows := setFindings(r, v.Permitted, " as a file capability on "+filepath.Base(path), "FCAP")
	r.Add("Permitted", fmt.Sprintf("%d caps", len(v.Permitted.bits())))
	if !v.Inheritable.empty() {
		r.Add("Inheritable", fmt.Sprintf("%d caps", len(v.Inheritable.bits())))
	}
	if v.Effective && !v.Permitted.empty() {
		r.AddFinding(Finding{ID: "FCAP-EFF", Severity: SevMedium, Title: "File caps are effective — they apply without any privilege",
			Subject: path, Description: "Any user running this binary gains the permitted capabilities immediately."})
	}
	r.SetTable([]string{"Bit", "Capability", "Risk", "What it allows"}, rows)
	return r
}
