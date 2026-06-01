#define AUDIT_SIZE 512

struct audit_entry {
  int  pid;
  int  uid;
  uint tick;
  int  trapno;
  uint eip;
};
