#include "types.h"
#include "user.h"

int
main(void)
{
  char buf[16];
  int uid = whoami(buf);
  if(uid == 0)
    printf(1, "admin\n");
  else if(uid == 1)
    printf(1, "patient\n");
  else if(uid == 2)
    printf(1, "doctor\n");
  else
    printf(1, "not logged in\n");
  exit();
}
