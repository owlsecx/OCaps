// OCaps — Linux capabilities auditor.
//
// Enumerates capabilities on running processes and on files (VFS
// security.capability xattr), scans the filesystem for setcap/SUID binaries,
// decodes and compares capability sets, and recommends least-privilege
// reductions. Read-only — it inspects the system without changing anything.
//
// Author  : khaled.s.haddad
// Website : owlsec.org
// License : GPL-3.0
// Go      : 1.21+ (standard library only)
package main
