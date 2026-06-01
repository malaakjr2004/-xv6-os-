#include "types.h"
#include "defs.h"
#include "param.h"
#include "mmu.h"
#include "proc.h"
#include "spinlock.h"
#include "x86.h"

#define AUDIT_BUF_SIZE  256
#define AUDIT_BUF_MASK  (AUDIT_BUF_SIZE - 1)

struct audit_entry {
  uint  tick;
  int   pid;
  int   uid;
  int   result;
  char  note[48];
};

static struct audit_entry audit_buf[AUDIT_BUF_SIZE];
static uint               audit_head = 0;
static uint               audit_tail = 0;
static struct spinlock     audit_lock;
static int                 audit_ready = 0;

void
audit_init(void)
{
  initlock(&audit_lock, "audit");
  audit_head = 0;
  audit_tail = 0;
  audit_ready = 1;
  cprintf("audit: ring buffer ready (%d slots)\n", AUDIT_BUF_SIZE);
}

static void
audit_write(int result, const char *note)
{
  if(!audit_ready) return;
  struct proc *p = myproc();
  int pid = p ? p->pid : 0;
  int uid = p ? p->uid : -1;

  acquire(&audit_lock);
  struct audit_entry *e = &audit_buf[audit_head & AUDIT_BUF_MASK];
  e->tick   = ticks;
  e->pid    = pid;
  e->uid    = uid;
  e->result = result;
  int i = 0;
  if(note)
    while(i < 47 && note[i]){ e->note[i] = note[i]; i++; }
  e->note[i] = '\0';
  audit_head++;
  if((audit_head - audit_tail) > AUDIT_BUF_SIZE)
    audit_tail = audit_head - AUDIT_BUF_SIZE;
  release(&audit_lock);
}

void
audit_log_denied_login(const char *username)
{
  char note[48];
  int i = 0;
  const char *prefix = "login-denied user=";
  while(i < 47 && prefix[i]){ note[i] = prefix[i]; i++; }
  int j = 0;
  while(i < 47 && username && username[j]){ note[i++] = username[j++]; }
  note[i] = '\0';
  audit_write(-1, note);
  cprintf("[AUDIT] DENIED %s\n", note);
}

void
audit_log_perm_denied(int caller_uid, int file_uid, int is_write)
{
  char note[48];
  const char *op = is_write ? "write" : "read";
  int i = 0;
  const char *s = "perm-denied uid=";
  while(i < 47 && *s) note[i++] = *s++;
  if(caller_uid >= 10) note[i++] = '0' + (caller_uid / 10);
  note[i++] = '0' + (caller_uid % 10);
  s = " file_uid=";
  while(i < 47 && *s) note[i++] = *s++;
  if(file_uid >= 10) note[i++] = '0' + (file_uid / 10);
  note[i++] = '0' + (file_uid % 10);
  s = " op=";
  while(i < 47 && *s) note[i++] = *s++;
  while(i < 47 && *op) note[i++] = *op++;
  note[i] = '\0';
  audit_write(-1, note);
  cprintf("[AUDIT] DENIED %s\n", note);
}

void
audit_log(int pid, int uid, uint tick, int trapno, uint eip)
{
  if(!audit_ready) return;
  acquire(&audit_lock);
  struct audit_entry *e = &audit_buf[audit_head & AUDIT_BUF_MASK];
  e->tick   = tick;
  e->pid    = pid;
  e->uid    = uid;
  e->result = trapno;
  const char *s = "syscall";
  int i = 0;
  while(i < 47 && s[i]) { e->note[i] = s[i]; i++; }
  e->note[i] = '\0';
  audit_head++;
  if((audit_head - audit_tail) > AUDIT_BUF_SIZE)
    audit_tail = audit_head - AUDIT_BUF_SIZE;
  release(&audit_lock);
}

int
sys_audit_read(void)
{
  char *ubuf;
  int count;
  if(argptr(0, &ubuf, sizeof(struct audit_entry)) < 0 || argint(1, &count) < 0)
    return -1;
  struct proc *p = myproc();
  if(p->uid != 0){
    cprintf("audit_read: EPERM (uid=%d)\n", p->uid);
    return -1;
  }
  acquire(&audit_lock);
  int avail = (int)(audit_head - audit_tail);
  if(count > avail) count = avail;
  for(int i = 0; i < count; i++){
    struct audit_entry *src = &audit_buf[(audit_tail + i) & AUDIT_BUF_MASK];
    if(copyout(p->pgdir,
               (uint)(ubuf + i * (int)sizeof(struct audit_entry)),
               src,
               sizeof(struct audit_entry)) < 0){
      release(&audit_lock);
      return -1;
    }
  }
  audit_tail += count;
  release(&audit_lock);
  return count;
}
