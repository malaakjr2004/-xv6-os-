#include "types.h"
#include "user.h"

int main(int argc, char *argv[])
{
  if(argc != 2){
    printf(2, "usage: userdel <username>\n");
    exit();
  }
  int r = userdel(argv[1]);
  if(r < 0){
    printf(2, "userdel: failed (not admin or not found)\n");
    exit();
  }
  printf(1, "userdel: %s deleted\n", argv[1]);
  exit();
}
