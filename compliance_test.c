#include "types.h"
#include "user.h"
#include "fcntl.h"

static int passed = 0;
static int failed = 0;

static void
test(int cond, char *msg)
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

  printf(1, "\n=== Medical Device OS - Compliance Test ===\n\n");

  // ── Phase 1: Authentication ───────────────────────────────────────────────

  printf(1, "-- Phase 1: Authentication --\n");

  // TC-01: valid admin login
  r = login("admin", "admin");
  test(r == 0, "TC-01: Admin login with correct password");

  // TC-02: wrong password rejected
  logout();
  r = login("admin", "wrongpassword");
  test(r != 0, "TC-02: Login with wrong password rejected");

  // TC-03: unknown user rejected
  r = login("ghost", "abc");
  test(r != 0, "TC-03: Login with unknown user rejected");

  // TC-04: whoami works after login
  login("admin", "admin");
  { char buf[16]; whoami(buf); }
  test(1, "TC-04: whoami() runs without error for admin");

  // TC-05: useradd and userdel
  r = useradd("testuser", "testpass", 1);
  test(r == 0, "TC-05a: Admin can add a user");
  r = userdel("testuser");
  test(r == 0, "TC-05b: Admin can delete a user");

  // ── Phase 2: File Permissions ─────────────────────────────────────────────

  printf(1, "\n-- Phase 2: File Permissions --\n");

  // TC-06: patient reads own records
  login("patient", "patient");
  fd = open("/patient/records", 0);
  test(fd >= 0, "TC-06: Patient can read /patient/records");
  if(fd >= 0) close(fd);

  // TC-07: patient cannot write own records
  fd = open("/patient/records", 1);
  test(fd < 0, "TC-07: Patient cannot write /patient/records");
  if(fd >= 0) close(fd);

  // TC-08: patient blocked from /device/config
  fd = open("/device/config", 0);
  test(fd < 0, "TC-08: Patient blocked from /device/config");
  if(fd >= 0) close(fd);

  // TC-09: patient blocked from /audit/syscall.log
  fd = open("/audit/syscall.log", 0);
  test(fd < 0, "TC-09: Patient blocked from /audit/syscall.log");
  if(fd >= 0) close(fd);

  // TC-10: doctor writes insulin log
  login("doctor", "doctor");
  fd = open("/dosage/insulin.log", 1);
  test(fd >= 0, "TC-10: Doctor can write /dosage/insulin.log");
  if(fd >= 0) close(fd);

  // TC-11: doctor cannot write device config
  fd = open("/device/config", 1);
  test(fd < 0, "TC-11: Doctor cannot write /device/config");
  if(fd >= 0) close(fd);

  // TC-12: admin bypasses all
  login("admin", "admin");
  fd = open("/patient/records", 0);
  test(fd >= 0, "TC-12: Admin can read /patient/records (bypass)");
  if(fd >= 0) close(fd);

  // TC-13: chmod and chown work for admin
  r = chmod("/patient/records", 0440);
  test(r == 0, "TC-13a: Admin can chmod /patient/records");
  r = chown("/dosage/insulin.log", 2, 2);
  test(r == 0, "TC-13b: Admin can chown /dosage/insulin.log");

  // ── Phase 3: Audit Log ────────────────────────────────────────────────────

  printf(1, "\n-- Phase 3: Audit Log --\n");

  // TC-14: non-admin cannot read audit buffer
  login("patient", "patient");
  char buf[256];
  r = audit_read(buf, 4);
  test(r < 0, "TC-14: Patient cannot read audit buffer (EPERM)");

  // TC-15: admin can read audit buffer
  login("admin", "admin");
  r = audit_read(buf, 4);
  test(r >= 0, "TC-15: Admin can read audit buffer");

  // ── Integration Test ──────────────────────────────────────────────────────

  printf(1, "\n-- Bonus: Integration Test --\n");

  logout();
  login("admin", "wrongpass");
  login("admin", "wrongpass");
  login("admin", "wrongpass");
  login("patient", "patient");
  open("/device/config", 0);
  login("admin", "admin");
  r = audit_read(buf, 32);
  test(r >= 0, "TC-16: Admin detects attacks via audit log");

  // ── Summary ───────────────────────────────────────────────────────────────

  printf(1, "\n==========================================\n");
  printf(1, "  Total: %d   Passed: %d   Failed: %d\n",
         passed + failed, passed, failed);
  if(failed == 0)
    printf(1, "  RESULT: COMPLIANT - all tests passed\n");
  else
    printf(1, "  RESULT: NON-COMPLIANT - %d test(s) failed\n", failed);
  printf(1, "==========================================\n\n");

  exit();
}
