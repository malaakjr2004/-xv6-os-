#define AUDIT_SIZE 256

struct audit_entry {
  uint tick;
  int  pid;
  int  uid;
  int  result;
  char note[48];
};
