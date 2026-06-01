#include "types.h"
#include "defs.h"
#include "param.h"
#include "mmu.h"
#include "proc.h"
#include "audit.h"

int
sys_audit_read(void)
{
  char *buf;
  int n;

  // get the two arguments the user passed
  if(argptr(0, &buf, sizeof(struct audit_entry) * AUDIT_SIZE) < 0)
    return -1;
  if(argint(1, &n) < 0)
    return -1;

  // BLOCK anyone who is not admin (uid != 0)
  if(myproc()->uid != 0)
    return -1;   // permission denied

  // admin is allowed — copy the log into user buffer
  return audit_read_buf(buf, n);
}
