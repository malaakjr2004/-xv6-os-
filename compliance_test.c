#include "types.h"
#include "user.h"
#include "fcntl.h"
#include "audit.h"

static int passed = 0;
static int failed = 0;

static void
check(int cond, char *msg)
{
  if(cond){
    printf(1, "  [PASS] %s\n", msg);
    passed++;
  } else {
    printf(1, "  [FAIL] %s\n", msg);
    failed++;
  }
}

int
main(void)
{
  int fd, r;
  char name[16];

  printf(1, "\n================================================\n");
  printf(1, "  Medical Device OS - Compliance Report\n");
  printf(1, "  FDA / IEC 62443 Security Validation\n");
  printf(1, "================================================\n\n");

  // ─── Phase 1: User Authentication ──────────────────────────────────────────
  printf(1, "[ PHASE 1: User Authentication ]\n");

  r = login("admin", "admin");
  check(r == 0, "TC-01: Admin login returns uid=0");

  logout();
  r = login("admin", "wrongpass");
  check(r < 0, "TC-02: Wrong password is rejected");

  r = login("nobody", "pass");
  check(r < 0, "TC-03: Unknown username is rejected");

  r = login("patient", "patient");
  check(r == 1, "TC-04: Patient login returns uid=1");
  logout();

  r = login("doctor", "doctor");
  check(r == 2, "TC-05: Doctor login returns uid=2");
  logout();

  login("admin", "admin");
  name[0] = 0;
  whoami(name);
  check(strcmp(name, "admin") == 0, "TC-06: whoami() returns correct username");

  r = useradd("tmpuser", "pass1", 1);
  check(r == 0, "TC-07a: Admin can add a new user");
  r = userdel("tmpuser");
  check(r == 0, "TC-07b: Admin can delete a user");

  useradd("tmpuser2", "oldpass", 1);
  r = passwd("tmpuser2", "newpass");
  check(r == 0, "TC-08a: Admin can change a user password");
  r = login("tmpuser2", "newpass");
  check(r >= 0, "TC-08b: Login succeeds with new password");
  login("admin", "admin");
  r = login("tmpuser2", "oldpass");
  check(r < 0, "TC-08c: Old password rejected after passwd");
  login("admin", "admin");
  userdel("tmpuser2");

  login("patient", "patient");
  r = useradd("hack", "hack", 0);
  check(r < 0, "TC-09: Non-admin cannot useradd");

  // ─── Phase 2: File Access Control ──────────────────────────────────────────
  printf(1, "\n[ PHASE 2: File Access Control ]\n");

  login("patient", "patient");
  fd = open("/patient/records", O_RDONLY);
  check(fd >= 0, "TC-10: Patient can read /patient/records");
  if(fd >= 0) close(fd);

  fd = open("/patient/records", O_WRONLY);
  check(fd < 0, "TC-11: Patient cannot write /patient/records (read-only)");
  if(fd >= 0) close(fd);

  fd = open("/device/config", O_RDONLY);
  check(fd < 0, "TC-12: Patient blocked from /device/config");
  if(fd >= 0) close(fd);

  fd = open("/audit/syscall.log", O_RDONLY);
  check(fd < 0, "TC-13: Patient blocked from /audit/syscall.log");
  if(fd >= 0) close(fd);

  login("doctor", "doctor");
  fd = open("/dosage/insulin.log", O_WRONLY);
  check(fd >= 0, "TC-14: Doctor can write /dosage/insulin.log");
  if(fd >= 0){ write(fd, "dose:4U\n", 8); close(fd); }

  fd = open("/device/config", O_WRONLY);
  check(fd < 0, "TC-15: Doctor cannot write /device/config");
  if(fd >= 0) close(fd);

  login("admin", "admin");
  fd = open("/patient/records", O_RDONLY);
  check(fd >= 0, "TC-16a: Admin bypasses /patient/records restriction");
  if(fd >= 0) close(fd);

  fd = open("/device/config", O_RDWR);
  check(fd >= 0, "TC-16b: Admin bypasses /device/config restriction");
  if(fd >= 0) close(fd);

  r = chmod("/patient/records", 0440);
  check(r == 0, "TC-17a: Admin can chmod /patient/records");
  r = chown("/dosage/insulin.log", 2, 2);
  check(r == 0, "TC-17b: Admin can chown /dosage/insulin.log");

  login("patient", "patient");
  r = chmod("/device/config", 0777);
  check(r < 0, "TC-18: Non-owner cannot chmod /device/config");

  // ─── Phase 3: Syscall Audit Log ────────────────────────────────────────────
  printf(1, "\n[ PHASE 3: Syscall Audit Log ]\n");

  struct audit_entry alog[32];

  login("patient", "patient");
  r = audit_read((char*)alog, 32);
  check(r < 0, "TC-19: Patient blocked from audit buffer (EPERM)");

  login("doctor", "doctor");
  r = audit_read((char*)alog, 32);
  check(r < 0, "TC-20: Doctor blocked from audit buffer (EPERM)");

  login("admin", "admin");
  r = audit_read((char*)alog, 32);
  check(r >= 0, "TC-21: Admin can read audit buffer");

  // ─── Integration: Attack → Denial → Log → Detection ───────────────────────
  printf(1, "\n[ INTEGRATION: Attack Scenario ]\n");
  printf(1, "  Simulating: brute-force login + privilege escalation...\n");

  logout();
  login("admin", "HACK1");
  login("admin", "HACK2");
  login("admin", "HACK3");
  login("patient", "patient");
  open("/device/config", O_RDONLY);
  login("admin", "admin");

  r = audit_read((char*)alog, 32);
  check(r > 0, "TC-22: Audit log captured events during attack");
  check(r >= 4, "TC-23: Log has >= 4 entries (3 failed logins + denial)");

  printf(1, "\n  --- Audit Log Evidence (%d entries) ---\n", r);
  int show = r < 10 ? r : 10;
  for(int i = 0; i < show; i++){
    printf(1, "  tick=%d pid=%d uid=%d result=%d note=%s\n",
           alog[i].tick, alog[i].pid, alog[i].uid,
           alog[i].result, alog[i].note);
  }
  if(r > 10)
    printf(1, "  ... (%d more entries)\n", r - 10);

  // ─── Summary ───────────────────────────────────────────────────────────────
  printf(1, "\n================================================\n");
  printf(1, "  Tests run : %d\n", passed + failed);
  printf(1, "  Passed    : %d\n", passed);
  printf(1, "  Failed    : %d\n", failed);
  if(failed == 0){
    printf(1, "  STATUS    : COMPLIANT\n");
    printf(1, "  EXIT_CODE : 0\n");
  } else {
    printf(1, "  STATUS    : NON-COMPLIANT (%d failures)\n", failed);
    printf(1, "  EXIT_CODE : 1\n");
  }
  printf(1, "================================================\n\n");

  exit();
}
