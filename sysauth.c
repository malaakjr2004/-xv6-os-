#include "types.h"
#include "defs.h"
#include "param.h"
#include "stat.h"
#include "mmu.h"
#include "proc.h"
#include "fs.h"
#include "spinlock.h"
#include "sleeplock.h"
#include "file.h"
#include "fcntl.h"

static unsigned int
hash_password(const char *s)
{
    unsigned int h = 5381;
    int c;
    while((c = *s++))
        h = ((h << 5) + h) + c;
    return h;
}

static int
kread_file(char *path, char *buf, int max)
{
    struct inode *ip;
    int n;
    ip = namei(path);
    if(ip == 0) return -1;
    ilock(ip);
    n = readi(ip, buf, 0, max - 1);
    iunlock(ip);
    iput(ip);
    if(n < 0) n = 0;
    buf[n] = 0;
    return n;
}

static int
kwrite_file(char *path, char *buf, int len)
{
    struct inode *ip;
    begin_op();
    ip = namei(path);
    if(ip == 0){ end_op(); return -1; }
    ilock(ip);
    int off = ip->size;
    writei(ip, buf, off, len);
    iunlockput(ip);
    end_op();
    return 0;
}

static int
koverwrite_file(char *path, char *buf, int len)
{
    struct inode *ip;
    begin_op();
    ip = namei(path);
    if(ip == 0){ end_op(); return -1; }
    ilock(ip);
    writei(ip, buf, 0, len);
    ip->size = len;
    iupdate(ip);
    iunlockput(ip);
    end_op();
    return 0;
}

static int
parse_line(char *line, char *uname, unsigned int *hash, int *uid, int *gid)
{
    char *p = line;
    int i = 0;
    while(*p && *p != ':') uname[i++] = *p++;
    uname[i] = 0;
    if(*p != ':') return -1;
    p++;
    unsigned int h = 0;
    while(*p && *p != ':'){
        h = h * 10 + (*p - '0');
        p++;
    }
    *hash = h;
    if(*p != ':') return -1;
    p++;
    *uid = 0;
    while(*p && *p != ':'){
        *uid = *uid * 10 + (*p - '0');
        p++;
    }
    if(*p != ':') return -1;
    p++;
    *gid = 0;
    while(*p && *p != '\n' && *p != 0){
        *gid = *gid * 10 + (*p - '0');
        p++;
    }
    return 0;
}

int
sys_login(void)
{
    char *username, *password;
    if(argstr(0, &username) < 0 || argstr(1, &password) < 0)
        return -1;

    unsigned int input_hash = hash_password(password);

    char buf[256];
    if(kread_file("/etc/passwd", buf, sizeof(buf)) < 0)
        return -1;

    char *line = buf;
    while(*line){
        char *end = line;
        while(*end && *end != '\n') end++;
        char saved = *end;
        *end = 0;

        char uname[16];
        unsigned int stored_hash;
        int uid, gid;

        if(parse_line(line, uname, &stored_hash, &uid, &gid) == 0){
            if(strncmp(uname, username, 16) == 0 && stored_hash == input_hash){
                struct proc *p = myproc();
                p->uid = uid;
                p->gid = gid;
                int ki = 0;
              while(ki < 15 && uname[ki]){
                  p->username[ki] = uname[ki];
                  ki++;
              }
              p->username[ki] = 0;
                *end = saved;
                return uid;
            }
        }

        *end = saved;
        if(*end == '\n') end++;
        line = end;
    }
    audit_log_denied_login(username);
    return -1;
}

int
sys_whoami(void)
{
    char *buf;
    if(argptr(0, &buf, 16) < 0)
        return -1;
    struct proc *p = myproc();
    strncpy(buf, p->username, 16);
    return p->uid;
}

int
sys_useradd(void)
{
    char *username, *password;
    int uid;
    if(argstr(0, &username) < 0 || argstr(1, &password) < 0 || argint(2, &uid) < 0)
        return -1;
    if(myproc()->uid != 0)
        return -1;

    unsigned int h = hash_password(password);

    char line[64];
    char *p = line;
    char *u = username;
    while(*u) *p++ = *u++;
    *p++ = ':';

    char tmp[12];
    int ti = 0;
    unsigned int hh = h;
    if(hh == 0){ tmp[ti++] = '0'; }
    else { while(hh){ tmp[ti++] = '0' + (hh % 10); hh /= 10; } }
    for(int i = ti-1; i >= 0; i--) *p++ = tmp[i];
    *p++ = ':';
    *p++ = '0' + uid;
    *p++ = ':';
    *p++ = '0' + uid;
    *p++ = '\n';
    *p   = 0;

    return kwrite_file("/etc/passwd", line, p - line);
}

int
sys_userdel(void)
{
    char *username;
    if(argstr(0, &username) < 0) return -1;
    if(myproc()->uid != 0) return -1;

    char buf[512];
    if(kread_file("/etc/passwd", buf, sizeof(buf)) < 0)
        return -1;

    char newbuf[512];
    char *src = buf;
    char *dst = newbuf;
    int found = 0;

    while(*src){
        char *line = src;
        char *end = src;
        while(*end && *end != '\n') end++;
        if(*end == '\n') end++;

        char uname[16];
        int ui = 0;
        char *p = line;
        while(*p && *p != ':' && ui < 15) uname[ui++] = *p++;
        uname[ui] = 0;

        if(strncmp(uname, username, 16) == 0){
            found = 1;
        } else {
            char *s = line;
            while(s < end) *dst++ = *s++;
        }
        src = end;
    }

    if(!found) return -1;
    return koverwrite_file("/etc/passwd", newbuf, dst - newbuf);
}

int
sys_passwd(void)
{
    char *username, *newpass;
    if(argstr(0, &username) < 0 || argstr(1, &newpass) < 0)
        return -1;
    struct proc *p = myproc();
    if(p->uid != 0 && strncmp(p->username, username, 16) != 0)
        return -1;

    unsigned int newhash = hash_password(newpass);

    char buf[512];
    if(kread_file("/etc/passwd", buf, sizeof(buf)) < 0)
        return -1;

    char newbuf[512];
    char *src = buf;
    char *dst = newbuf;
    int found = 0;

    while(*src){
        char *line = src;
        char *end = src;
        while(*end && *end != '\n') end++;
        if(*end == '\n') end++;

        char uname[16];
        int ui = 0;
        char *p2 = line;
        while(*p2 && *p2 != ':' && ui < 15) uname[ui++] = *p2++;
        uname[ui] = 0;

        if(strncmp(uname, username, 16) == 0){
            found = 1;
            char *u = uname;
            while(*u) *dst++ = *u++;
            *dst++ = ':';
            char tmp[12];
            int ti = 0;
            unsigned int hh = newhash;
            if(hh == 0){ tmp[ti++] = '0'; }
            else { while(hh){ tmp[ti++] = '0' + (hh % 10); hh /= 10; } }
            for(int i = ti-1; i >= 0; i--) *dst++ = tmp[i];
            p2++;
            while(*p2 && *p2 != ':') p2++;
            while(p2 < end) *dst++ = *p2++;
        } else {
            char *s = line;
            while(s < end) *dst++ = *s++;
        }
        src = end;
    }

    if(!found) return -1;
    return koverwrite_file("/etc/passwd", newbuf, dst - newbuf);
}
