#include "types.h"
#include "stat.h"
#include "user.h"
#include "fcntl.h"

int
main(void)
{
  int pid, wpid;

  if(open("console", O_RDWR) < 0){
    mknod("console", 1, 1);
    open("console", O_RDWR);
  }
  dup(0);
  dup(0);

  for(;;){
    char username[16];
    char password[16];
    int i;

    write(1, "\nlogin: ", 8);
    gets(username, sizeof(username));
    i = 0;
    while(username[i] && username[i] != '\n') i++;
    username[i] = 0;

    write(1, "password: ", 10);
    gets(password, sizeof(password));
    i = 0;
    while(password[i] && password[i] != '\n') i++;
    password[i] = 0;

    if(login(username, password) < 0){
      write(1, "Login incorrect.\n", 17);
      continue;
    }

    write(1, "Login successful.\n", 18);

    pid = fork();
    if(pid < 0){
      printf(1, "init: fork failed\n");
      exit();
    }
    if(pid == 0){
      exec("sh", (char*[]){ "sh", 0 });
      printf(1, "init: exec sh failed\n");
      exit();
    }
    while((wpid=wait()) >= 0 && wpid != pid)
      ;
  }
}
