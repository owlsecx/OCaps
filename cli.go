package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OCaps [ACTION] [OPTIONS]        (no arguments = interactive menu)")
	u.H("Actions")
	u.F("--decode MASK|NAMES", "Decode a hex mask or capability names")
	u.F("--pid N", "Audit a process (0 = this one)")
	u.F("--self", "Audit this process")
	u.F("--file PATH", "Show a binary's file capabilities")
	u.F("--scan [ROOTS]", "Scan for file-cap / setuid binaries")
	u.F("--recommend WORKLOAD", "Minimal set + setcap/Docker/systemd")
	u.F("--explain NAME", "Describe one capability")
	u.F("--compare A B", "Diff two sets")
	u.F("--list", "Capability encyclopedia")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Save as .txt .json .md .csv .sarif .html")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
	u.P("")
	u.P("Exit status for --scan/--pid: 0 = clean, 3 = HIGH/CRITICAL findings.")
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		decode, file, scan, recommend, explain, saveFile string
		self, compare, list, jsonOut, noCol, ver, help   bool
		pid                                              int
	)
	fs.StringVar(&decode, "decode", "", "")
	fs.IntVar(&pid, "pid", -1, "")
	fs.BoolVar(&self, "self", false, "")
	fs.StringVar(&file, "file", "", "")
	fs.StringVar(&scan, "scan", "\x00", "")
	fs.StringVar(&recommend, "recommend", "", "")
	fs.StringVar(&explain, "explain", "", "")
	fs.BoolVar(&compare, "compare", false, "")
	fs.BoolVar(&list, "list", false, "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&ver, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	if help {
		cliUsage()
		return 0
	}
	if ver {
		fmt.Println(appName, appVersion)
		return 0
	}
	strong := func(r *Report, err error) int {
		code := cliFinish(r, err, jsonOut, saveFile)
		if code == 0 && r != nil {
			for _, f := range r.Findings {
				if sevRank(f.Severity) >= 4 {
					return 3
				}
			}
		}
		return code
	}
	switch {
	case list:
		var rows [][]string
		for _, c := range capDB {
			rows = append(rows, []string{strconv.Itoa(c.Bit), c.Name, strconv.Itoa(c.Risk), trunc(c.Escalation, 56)})
		}
		table([]string{"Bit", "Capability", "Risk", "Escalation"}, rows, []string{cDim, cWhite, cYellow, cDim})
		return 0
	case decode != "":
		r, err := runDecode(decode)
		return cliFinish(r, err, jsonOut, saveFile)
	case explain != "":
		r, err := runExplain(explain)
		return cliFinish(r, err, jsonOut, saveFile)
	case recommend != "":
		r, err := runRecommend(recommend)
		return cliFinish(r, err, jsonOut, saveFile)
	case compare:
		if len(pos) < 2 {
			return cliFail("--compare needs two sets")
		}
		r, err := runCompare(pos[0], pos[1])
		return cliFinish(r, err, jsonOut, saveFile)
	case self || pid >= 0:
		p, err := readProc(max(pid, 0))
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		return strong(procReport(p, "Process Capabilities"), nil)
	case file != "":
		v, has, err := getFileCap(cleanPath(file))
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		if !has {
			return cliFinish(nil, fmt.Errorf("no file capabilities on %s", file), jsonOut, "")
		}
		return strong(fileCapReport(cleanPath(file), v), nil)
	case scan != "\x00":
		installSignals()
		ctx := beginOp()
		defer endOp()
		roots := CFG.ScanRoots
		if scan != "" {
			roots = nil
			for _, p := range strings.Split(scan, ",") {
				if p = strings.TrimSpace(p); p != "" {
					roots = append(roots, p)
				}
			}
		}
		if len(pos) > 0 {
			roots = append(roots, pos...)
		}
		hits, count, err := scanRoots(ctx, roots, !jsonOut && stdoutTTY)
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		return strong(scanReport(hits, count, roots), nil)
	default:
		return cliFail("no action selected (try --decode, --pid, --file, --scan or --recommend)")
	}
}

// ═══ Linux capability database (41 entries, CAP_LAST_CAP as of 5.9) ═══
type CapDef struct {
	Bit         int
	Name        string
	Short       string
	Desc        string
	Risk        int
	Escalation  string
	ATTCK       []string
	CWE         string
	KernelSince string
}

const capCount = 41

var capDB = []CapDef{
	{0, "CAP_CHOWN", "chown", "Make arbitrary changes to file UIDs and GIDs", 6, "Change ownership of any file (steal secrets by rewriting ownership)", []string{"T1222"}, "CWE-732", "2.2"},
	{1, "CAP_DAC_OVERRIDE", "dac_override", "Bypass file read/write/execute permission checks", 9, "Read or write any file regardless of DAC permissions", []string{"T1005", "T1083"}, "CWE-284", "2.2"},
	{2, "CAP_DAC_READ_SEARCH", "dac_read_search", "Bypass file read permission checks and directory read/execute", 8, "Read any file on the system (credential harvesting)", []string{"T1005", "T1552"}, "CWE-284", "2.2"},
	{3, "CAP_FOWNER", "fowner", "Bypass permission checks on operations that normally require the file UID to match the caller's", 7, "Change permissions / xattrs on any file; fcntl locks", []string{"T1222"}, "CWE-732", "2.2"},
	{4, "CAP_FSETID", "fsetid", "Don't clear setuid/setgid bits when a file is modified; set setuid bits", 6, "Preserve or set the setuid bit enabling later privilege escalation", []string{"T1548.001"}, "CWE-732", "2.2"},
	{5, "CAP_KILL", "kill", "Bypass permission checks for sending signals", 5, "Kill or signal any process (DoS / force dump)", []string{"T1489"}, "CWE-284", "2.2"},
	{6, "CAP_SETGID", "setgid", "Make arbitrary manipulations of process GIDs and supplementary GID list", 8, "Assume any group identity (access group-restricted resources)", []string{"T1134"}, "CWE-269", "2.2"},
	{7, "CAP_SETUID", "setuid", "Make arbitrary manipulations of process UIDs", 10, "Become root (or any UID) — total privilege escalation", []string{"T1548", "T1134"}, "CWE-269", "2.2"},
	{8, "CAP_SETPCAP", "setpcap", "Grant or remove capabilities in the caller's permitted set to/from other processes; modify bounding set", 9, "Transfer capabilities to another process or raise its privileges", []string{"T1548"}, "CWE-269", "2.2"},
	{9, "CAP_LINUX_IMMUTABLE", "linux_immutable", "Set FS_APPEND_FL and FS_IMMUTABLE_FL inode flags", 3, "Make files immutable (anti-forensics / persistence)", []string{"T1564"}, "CWE-732", "2.2"},
	{10, "CAP_NET_BIND_SERVICE", "net_bind_service", "Bind a socket to Internet domain privileged ports (<1024)", 4, "Listen on privileged ports (impersonate system services)", []string{"T1090"}, "CWE-250", "2.2"},
	{11, "CAP_NET_BROADCAST", "net_broadcast", "Make socket broadcasts and listen to multicasts", 2, "Network broadcast/multicast (rarely useful alone)", nil, "CWE-250", "2.2"},
	{12, "CAP_NET_ADMIN", "net_admin", "Perform various network-related operations (interface config, routing, firewall)", 9, "Reconfigure networking, firewall, tunnels — MITM / escape", []string{"T1557", "T1599"}, "CWE-250", "2.2"},
	{13, "CAP_NET_RAW", "net_raw", "Use RAW and PACKET sockets", 7, "Craft arbitrary packets, sniff traffic (MITM / spoof)", []string{"T1040", "T1557"}, "CWE-250", "2.2"},
	{14, "CAP_IPC_LOCK", "ipc_lock", "Lock memory (mlock/mlockall/mmap MAP_LOCKED)", 3, "Pin memory for crypto / anti-dump, or DoS via locked pages", nil, "CWE-400", "2.2"},
	{15, "CAP_IPC_OWNER", "ipc_owner", "Bypass permission checks for SysV IPC object operations", 4, "Access any SysV IPC object", nil, "CWE-284", "2.2"},
	{16, "CAP_SYS_MODULE", "sys_module", "Load and unload kernel modules", 10, "Insert a rootkit / take over the kernel", []string{"T1547.006", "T1014"}, "CWE-250", "2.2"},
	{17, "CAP_SYS_RAWIO", "sys_rawio", "Perform I/O port operations (ioperm/iopl) and access /dev/mem,/dev/port", 10, "Direct hardware / physical memory access — total compromise", []string{"T1014"}, "CWE-250", "2.2"},
	{18, "CAP_SYS_CHROOT", "sys_chroot", "Use chroot()", 4, "Change root; weak jail / escape aid when combined with other caps", []string{"T1611"}, "CWE-269", "2.2"},
	{19, "CAP_SYS_PTRACE", "sys_ptrace", "Trace arbitrary processes using ptrace", 9, "Attach to any process, inject code, steal credentials from memory", []string{"T1055", "T1003"}, "CWE-269", "2.2"},
	{20, "CAP_SYS_PACCT", "sys_pacct", "Use acct()", 2, "Enable process accounting (write to arbitrary file)", nil, "CWE-250", "2.2"},
	{21, "CAP_SYS_ADMIN", "sys_admin", "Catch-all: mount, swapon, setdomainname, quotactl, and many others", 10, "Nearly equivalent to root — mount, namespaces, BPF-ish ops", []string{"T1611", "T1548"}, "CWE-250", "2.2"},
	{22, "CAP_SYS_BOOT", "sys_boot", "Use reboot() and kexec_load()", 8, "Reboot/halt host or kexec a new kernel", []string{"T1529", "T1014"}, "CWE-250", "2.2"},
	{23, "CAP_SYS_NICE", "sys_nice", "Raise process nice value, set realtime scheduling, set CPU affinity of others", 4, "Starve other processes or force realtime priority", []string{"T1499"}, "CWE-400", "2.2"},
	{24, "CAP_SYS_RESOURCE", "sys_resource", "Override resource limits, set reserved space on ext*, etc.", 5, "Bypass quotas and rlimits", nil, "CWE-770", "2.2"},
	{25, "CAP_SYS_TIME", "sys_time", "Set the system clock", 5, "Change the clock (anti-forensics, Kerberos ticket tricks)", []string{"T1070.006"}, "CWE-250", "2.2"},
	{26, "CAP_SYS_TTY_CONFIG", "sys_tty_config", "Use vhangup(); privileged ioctls on virtual terminals", 3, "Hang up terminals / manipulate TTY devices", nil, "CWE-250", "2.2"},
	{27, "CAP_MKNOD", "mknod", "Create special files using mknod()", 6, "Create device nodes that map to host devices (escape)", []string{"T1611"}, "CWE-250", "2.2"},
	{28, "CAP_LEASE", "lease", "Establish leases on arbitrary files (fcntl F_SETLEASE)", 2, "Take leases on any file", nil, "CWE-284", "2.2"},
	{29, "CAP_AUDIT_WRITE", "audit_write", "Write records to the kernel auditing log", 3, "Inject audit records (noise / cover tracks)", []string{"T1562.001"}, "CWE-778", "2.6"},
	{30, "CAP_AUDIT_CONTROL", "audit_control", "Enable/disable kernel auditing; change audit filter rules", 7, "Disable or rewrite audit rules — impair defenses", []string{"T1562.001"}, "CWE-778", "2.6"},
	{31, "CAP_SETFCAP", "setfcap", "Set file capabilities on arbitrary files", 8, "Grant capabilities to other binaries (persistence / privesc)", []string{"T1548"}, "CWE-269", "2.6"},
	{32, "CAP_MAC_OVERRIDE", "mac_override", "Override Mandatory Access Control (rarely used outside LSM authors)", 7, "Bypass SELinux/AppArmor MAC", []string{"T1562"}, "CWE-284", "2.6"},
	{33, "CAP_MAC_ADMIN", "mac_admin", "Allow MAC configuration or state changes", 8, "Reconfigure MAC policy", []string{"T1562"}, "CWE-284", "2.6"},
	{34, "CAP_SYSLOG", "syslog", "Perform privileged syslog(2) operations; read kernel log via dmesg", 5, "Read kernel log (KASLR leaks, secrets)", []string{"T1082"}, "CWE-200", "2.6"},
	{35, "CAP_WAKE_ALARM", "wake_alarm", "Trigger something that will wake the system", 1, "Set wake alarms", nil, "CWE-250", "3.0"},
	{36, "CAP_BLOCK_SUSPEND", "block_suspend", "Prevent system suspends (epoll EPOLLWAKEUP, etc.)", 2, "Keep the system awake (battery DoS)", nil, "CWE-400", "3.5"},
	{37, "CAP_AUDIT_READ", "audit_read", "Allow reading the audit log via a multicast netlink socket", 4, "Read audit log (sensitive events)", []string{"T1005"}, "CWE-200", "3.16"},
	{38, "CAP_PERFMON", "perfmon", "Allow system performance and observability privileged operations", 6, "Open perf events; side-channel / KASLR leak aid", []string{"T1082"}, "CWE-200", "5.8"},
	{39, "CAP_BPF", "bpf", "Allow BPF operations beyond what CAP_PERFMON grants", 9, "Load eBPF programs — kernel-level tracing/tampering", []string{"T1562", "T1014"}, "CWE-269", "5.8"},
	{40, "CAP_CHECKPOINT_RESTORE", "checkpoint_restore", "Allow checkpoint/restore related operations (clone3, set_tid, etc.)", 5, "Set arbitrary TIDs / restore process state", nil, "CWE-269", "5.9"},
}

const (
	cRed     = "\033[91m"
	cGreen   = "\033[92m"
	cYellow  = "\033[93m"
	cCyan    = "\033[96m"
	cWhite   = "\033[97m"
	cBold    = "\033[1m"
	cReset   = "\033[0m"
	cMagenta = "\033[95m"
	cBlue    = "\033[94m"
	cDim     = "\033[2m"
	cOrange  = "\033[38;5;214m"

	cursorHide = "\033[?25l"
	cursorShow = "\033[?25h"
	eraseLine  = "\033[2K"
)

var (
	stdoutTTY = isTTY(os.Stdout)
	noColor   = os.Getenv("NO_COLOR") != "" || !stdoutTTY
	ansiRe    = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func color(text string, clrs ...string) string {
	if noColor || len(clrs) == 0 {
		return text
	}
	return strings.Join(clrs, "") + text + cReset
}

// stripANSI removes escape codes so widths can be measured.
func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

func visLen(s string) int { return utf8.RuneCountInString(stripANSI(s)) }

func padRight(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func padLeft(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return strings.Repeat(" ", d) + s
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if n < 2 || len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func clearScreen() {
	if stdoutTTY {
		fmt.Print("\033[H\033[2J\033[3J")
	}
}

type winsize struct{ Row, Col, Xpixel, Ypixel uint16 }

func terminalWidth() int {
	ws := &winsize{}
	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stdin.Fd(), os.Stderr.Fd()} {
		r, _, _ := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(ws)))
		if r == 0 && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		return c
	}
	return 80
}

func lineWidth() int { return min(terminalWidth(), 70) }
