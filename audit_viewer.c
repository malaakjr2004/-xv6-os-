#include "types.h"
#include "user.h"
#include "audit.h"

int main(void)
{
  struct audit_entry entries[512];
  int n = audit_read((char*)entries, 512);
  if(n < 0){
    printf(1, "Permission denied — not admin\n");
    exit();
  }
  printf(1, "=== Audit Log (%d entries) ===\n", n);
  for(int i = 0; i < n; i++){
    printf(1, "[%d] PID=%d UID=%d TICK=%d TRAP=%d EIP=%x\n",
      i, entries[i].pid, entries[i].uid,
      entries[i].tick, entries[i].trapno, entries[i].eip);
  }
  exit();
}
