#include "types.h"
#include "user.h"

static int
oct2int(char *s)
{
  int v = 0;
  while(*s >= '0' && *s <= '7')
    v = v * 8 + (*s++ - '0');
  return v;
}

int
main(int argc, char *argv[])
{
  if(argc != 3){
    printf(2, "usage: chmod path octal_mode\n");
    exit();
  }
  int mode = oct2int(argv[2]);
  if(chmod(argv[1], mode) < 0)
    printf(2, "chmod: failed\n");
  else
    printf(1, "chmod: done\n");
  exit();
}

