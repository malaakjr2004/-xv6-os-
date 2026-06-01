# xv6 Medical Device OS Security

**Arab Academy for Science, Technology and Maritime Transport**
**College of Computing and Information Technology**

| Field | Info |
|-------|------|
| Course | Operating Systems Security — CCY4304 |
| Lecturer | Prof. Dr. Ayman Adel |
| TA | Abdelrahman Solyman |
| Semester | 2026 Spring |

---

## Project Goal

Extend the xv6 teaching OS with three kernel-level security layers simulating the
security architecture required by FDA and IEC 62443 for life-critical embedded
medical devices (insulin pumps, pacemakers, CGMs):

1. **Role-based user authentication**
2. **UNIX-style file access control**
3. **Syscall audit log**

---

## Roles & Protected Files

| Role | UID | Access |
|------|-----|--------|
| ADMIN | 0 | Full system access |
| PATIENT | 1 | Own records (read-only) |
| DOCTOR | 2 | Dosage logs, patient records |

| File | Owner | Mode | Access |
|------|-------|------|--------|
| `/patient/records` | uid=1 | 0440 | Patient read-only |
| `/dosage/insulin.log` | uid=2 | 0640 | Doctor write / Patient read |
| `/device/config` | uid=0 | 0600 | Admin only |
| `/audit/syscall.log` | uid=0 | 0600 | Admin only |

---

## How to Build and Run

```bash
# Install dependencies (Ubuntu/Debian)
sudo apt-get install qemu gcc make

# Build and run
cd xv6-public
make qemu-nox
```

**Default credentials:**
```
admin   / admin
patient / patient
doctor  / doctor
```

---

## Phase 1 — User Authentication (8 marks)

### What was implemented

- `struct proc` extended with `uid`, `gid`, `username` fields (`proc.h`)
- `/etc/passwd` file created at boot with hashed credentials (`mkfs.c`)
- Password hashing using djb2 algorithm — plaintext never stored (`sysauth.c`)
- Syscalls: `login`, `logout`, `whoami`, `useradd`, `userdel`, `passwd`
- `init.c` enforces login — shell only starts after valid credentials

### Demo commands

```sh
whoami                        # shows current user
useradd newuser pass123 1     # admin adds user
userdel newuser               # admin deletes user
```

### Key files changed

- `proc.h` — uid, gid, username added to struct proc
- `sysauth.c` — all auth syscalls implemented
- `sysproc.c` — sys_logout implemented
- `init.c` — login prompt loop
- `mkfs.c` — /etc/passwd with hashed entries

---

## Phase 2 — File Access Control (8 marks)

### What was implemented

- `struct dinode` extended with `mode`, `uid`, `gid` (`fs.h`)
- In-memory `struct inode` extended with `mode`, `uid`, `gid` (`file.h`)
- `check_perm(inode, access)` function in `fs.c` — UNIX-style permission check
- `fileread`, `filewrite`, `sys_open`, `exec` all enforce permissions
- `chmod` and `chown` syscalls — only owner or admin may change
- All 4 protected medical files pre-created with correct ownership

### Permission check logic

```
uid=0 (admin)  → bypasses all checks
T_DEV inode    → bypasses (console/devices always accessible)
owner bits     → (mode >> 6) & 7  if caller is file owner
other bits     → mode & 7         if caller is not owner
```

### Demo commands

```sh
# As patient
cat /patient/records      # works (uid=1 owns it, mode=0440)
cat /device/config        # blocked (uid=0, patient has no access)

# As doctor
cat /dosage/insulin.log   # works (uid=2 owns it, mode=0640)
cat /patient/records      # blocked (other bits = 0)

# As admin
cat /device/config        # works (admin bypasses all)
chmod /patient/records 444
chown /dosage/insulin.log 2 2
```

### Key files changed

- `fs.h` — mode, uid, gid added to struct dinode
- `file.h` — mode, uid, gid added to in-memory inode
- `fs.c` — check_perm() function
- `file.c` — permission checks in fileread/filewrite
- `sysfile.c` — permission checks in sys_open, sys_chmod, sys_chown
- `exec.c` — permission check for execute
- `mkfs.c` — protected files with content and ownership

---

## Phase 3 — Syscall Audit Log (4 marks)

### What was implemented

- `trapnames[]` array maps trap numbers to readable strings (`trap.c`)
- `[TRAP]` line printed to console for every security syscall (≥22)
- Kernel ring buffer (256 entries) logs every syscall — PID, UID, tick (`audit.c`)
- `audit_log_denied_login()` — logs failed login attempts
- `audit_log_perm_denied()` — logs permission denials
- `sys_audit_read()` — returns EPERM for non-admin (uid ≠ 0)

### Demo commands

```sh
audit_viewer    # admin only — shows 32 most recent log entries
```

### Sample audit log output

```
[TRAP] pid=1 uid=0 trap=SYSCALL eip=0x4ca syscall=22
[AUDIT] DENIED login-denied user=admin
audit_read: EPERM (uid=1)
```

### Key files changed

- `trap.c` — trapnames array, pretty printing
- `audit.c` — ring buffer, audit_log, audit_log_denied_login, audit_log_perm_denied
- `audit.h` — struct audit_entry definition
- `sysaudit.c` — sys_audit_read syscall
- `syscall.c` — audit_log() called after every syscall dispatch
- `defs.h` — audit function declarations

---

## Bonus Phase — Compliance Test (5 marks)

### What was implemented

Automated testing program (`compliance_test.c`) with **28 test cases** covering
all 3 phases, an integration attack scenario, and audit log evidence display.

### Run it

```sh
compliance_test
```

### Output

```
================================================
  Medical Device OS - Compliance Report
  FDA / IEC 62443 Security Validation
================================================

[ PHASE 1: User Authentication ]
  [PASS] TC-01: Admin login returns uid=0
  [PASS] TC-02: Wrong password is rejected
  [PASS] TC-03: Unknown username is rejected
  [PASS] TC-04: Patient login returns uid=1
  [PASS] TC-05: Doctor login returns uid=2
  [PASS] TC-06: whoami() returns correct username
  [PASS] TC-07a: Admin can add a new user
  [PASS] TC-07b: Admin can delete a user
  [PASS] TC-08a: Admin can change a user password
  [PASS] TC-08b: Login succeeds with new password
  [PASS] TC-08c: Old password rejected after passwd
  [PASS] TC-09: Non-admin cannot useradd

[ PHASE 2: File Access Control ]
  [PASS] TC-10: Patient can read /patient/records
  [PASS] TC-11: Patient cannot write /patient/records
  [PASS] TC-12: Patient blocked from /device/config
  [PASS] TC-13: Patient blocked from /audit/syscall.log
  [PASS] TC-14: Doctor can write /dosage/insulin.log
  [PASS] TC-15: Doctor cannot write /device/config
  [PASS] TC-16a: Admin bypasses /patient/records restriction
  [PASS] TC-16b: Admin bypasses /device/config restriction
  [PASS] TC-17a: Admin can chmod /patient/records
  [PASS] TC-17b: Admin can chown /dosage/insulin.log
  [PASS] TC-18: Non-owner cannot chmod /device/config

[ PHASE 3: Syscall Audit Log ]
  [PASS] TC-19: Patient blocked from audit buffer (EPERM)
  [PASS] TC-20: Doctor blocked from audit buffer (EPERM)
  [PASS] TC-21: Admin can read audit buffer

[ INTEGRATION: Attack Scenario ]
  [PASS] TC-22: Audit log captured events during attack
  [PASS] TC-23: Log has >= 4 entries (3 failed logins + denial)

================================================
  Tests run : 28
  Passed    : 28
  Failed    : 0
  STATUS    : COMPLIANT
  EXIT_CODE : 0
================================================
```

---

## Files Modified Summary

| File | Change |
|------|--------|
| `proc.h` | Added uid, gid, username to struct proc |
| `fs.h` | Added mode, uid, gid to struct dinode |
| `file.h` | Added mode, uid, gid to in-memory inode |
| `sysauth.c` | login, logout, whoami, useradd, userdel, passwd syscalls |
| `sysproc.c` | sys_logout clears uid/gid/username |
| `sysfile.c` | sys_open permission check, sys_chmod, sys_chown |
| `file.c` | check_perm in fileread and filewrite |
| `fs.c` | check_perm() function |
| `exec.c` | check_perm for execute permission |
| `trap.c` | Trap pretty printing with trapnames array |
| `audit.c` | Ring buffer, audit_log, denied_login, perm_denied |
| `audit.h` | struct audit_entry |
| `syscall.c` | audit_log() call in syscall dispatcher |
| `syscall.h` | New syscall numbers 22-30 |
| `defs.h` | Audit and auth function declarations |
| `init.c` | Login prompt — shell denied without credentials |
| `mkfs.c` | Protected files with content, ownership, mode=0755 on binaries |
| `compliance_test.c` | 28-case automated compliance test |
| `audit_viewer.c` | Reads and displays audit ring buffer |
| `useradd.c` | Shell command for adding users |
| `userdel.c` | Shell command for deleting users |
| `Makefile` | Added new binaries to UPROGS |
