#include "types.h"
#include "user.h"

int
main(int argc, char *argv[])
{
  if(argc != 4){
    printf(2, "usage: chown path uid gid\n");
    exit();
  }
  int uid = atoi(argv[2]);
  int gid = atoi(argv[3]);
  if(chown(argv[1], uid, gid) < 0)
    printf(2, "chown: failed\n");
  else
    printf(1, "chown: done\n");
  exit();
}
