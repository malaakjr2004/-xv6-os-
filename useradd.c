#include "types.h"
#include "user.h"

int main(int argc, char *argv[])
{
  if(argc != 4){
    printf(2, "usage: useradd <username> <password> <uid>\n");
    exit();
  }
  int uid = atoi(argv[3]);
  int r = useradd(argv[1], argv[2], uid);
  if(r < 0){
    printf(2, "useradd: failed (not admin or error)\n");
    exit();
  }
  printf(1, "useradd: %s added (uid=%d)\n", argv[1], uid);
  exit();
}
