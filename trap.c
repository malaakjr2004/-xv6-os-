#include "types.h"
#include "defs.h"
#include "param.h"
#include "memlayout.h"
#include "mmu.h"
#include "proc.h"
#include "x86.h"
#include "traps.h"
#include "spinlock.h"

// Interrupt descriptor table (shared by all CPUs).
struct gatedesc idt[256];
extern uint vectors[];  // in vectors.S: array of 256 entry pointers
struct spinlock tickslock;
uint ticks;

// -----------------------------------------------------------
// 3.1: Human-readable names for every trap/interrupt number.
// -----------------------------------------------------------
static char *trapnames[256] = {
  [0]          "DIVIDE_ERROR",
  [1]          "DEBUG",
  [2]          "NMI",
  [3]          "BREAKPOINT",
  [4]          "OVERFLOW",
  [5]          "BOUND_RANGE",
  [6]          "INVALID_OPCODE",
  [7]          "DEVICE_NOT_AVAIL",
  [8]          "DOUBLE_FAULT",
  [10]         "INVALID_TSS",
  [11]         "SEG_NOT_PRESENT",
  [12]         "STACK_FAULT",
  [13]         "GP_FAULT",
  [14]         "PAGE_FAULT",
  [16]         "FP_ERROR",
  [17]         "ALIGN_CHECK",
  [18]         "MACHINE_CHECK",
  [19]         "SIMD_FP",
  [T_SYSCALL]  "SYSCALL",
  [T_IRQ0+0]   "IRQ_TIMER",
  [T_IRQ0+1]   "IRQ_KEYBOARD",
  [T_IRQ0+2]   "IRQ_CASCADE",
  [T_IRQ0+3]   "IRQ_COM2",
  [T_IRQ0+4]   "IRQ_COM1",
  [T_IRQ0+6]   "IRQ_FLOPPY",
  [T_IRQ0+7]   "IRQ_SPURIOUS",
  [T_IRQ0+14]  "IRQ_IDE",
  [T_IRQ0+19]  "IRQ_ERROR",
  [T_IRQ0+31]  "IRQ_SPURIOUS2",
};

// -----------------------------------------------------------
// 3.1: Helper — returns readable name for a trap number.
// -----------------------------------------------------------
static char *
trapname(uint trapno)
{
  if(trapno < 256 && trapnames[trapno] != 0)
    return trapnames[trapno];
  return "UNKNOWN";
}

void
tvinit(void)
{
  int i;
  for(i = 0; i < 256; i++)
    SETGATE(idt[i], 0, SEG_KCODE<<3, vectors[i], 0);
  SETGATE(idt[T_SYSCALL], 1, SEG_KCODE<<3, vectors[T_SYSCALL], DPL_USER);
  initlock(&tickslock, "time");
}

void
idtinit(void)
{
  lidt(idt, sizeof(idt));
}

//PAGEBREAK: 41
void
trap(struct trapframe *tf)
{
  if(tf->trapno == T_SYSCALL){
    if(myproc()->killed)
      exit();
    myproc()->tf = tf;
    int sysnum = myproc()->tf->eax;
    if(sysnum >= 22)
      cprintf("[TRAP] pid=%d uid=%d trap=%s eip=0x%x syscall=%d\n",
              myproc()->pid, myproc()->uid, trapname(tf->trapno), tf->eip, sysnum);
    syscall();
    if(myproc()->killed)
      exit();
    return;
  }

  switch(tf->trapno){
  case T_IRQ0 + IRQ_TIMER:
    if(cpuid() == 0){
      acquire(&tickslock);
      ticks++;
      wakeup(&ticks);
      release(&tickslock);
    }
    lapiceoi();
    break;
  case T_IRQ0 + IRQ_IDE:
    ideintr();
    lapiceoi();
    break;
  case T_IRQ0 + IRQ_IDE+1:
    // Bochs generates spurious IDE1 interrupts.
    break;
  case T_IRQ0 + IRQ_KBD:
    kbdintr();
    lapiceoi();
    break;
  case T_IRQ0 + IRQ_COM1:
    uartintr();
    lapiceoi();
    break;
  case T_IRQ0 + 7:
  case T_IRQ0 + IRQ_SPURIOUS:
    cprintf("cpu%d: spurious interrupt at %x:%x\n",
            cpuid(), tf->cs, tf->eip);
    lapiceoi();
    break;

  //PAGEBREAK: 13
  default:
    if(myproc() == 0 || (tf->cs&3) == 0){
      // In kernel, it must be our mistake.
      cprintf("unexpected trap %d from cpu %d eip %x (cr2=0x%x)\n",
              tf->trapno, cpuid(), tf->eip, rcr2());
      panic("trap");
    }
    // 3.1: Use trapname() for readable crash messages.
    cprintf("pid %d uid %d %s: trap %d (%s) err %d on cpu %d "
            "eip 0x%x addr 0x%x -- kill proc\n",
            myproc()->pid, myproc()->uid, myproc()->name,
            tf->trapno, trapname(tf->trapno),
            tf->err, cpuid(), tf->eip, rcr2());
    myproc()->killed = 1;
  }

  if(myproc() && myproc()->killed && (tf->cs&3) == DPL_USER)
    exit();

  if(myproc() && myproc()->state == RUNNING &&
     tf->trapno == T_IRQ0+IRQ_TIMER)
    yield();

  if(myproc() && myproc()->killed && (tf->cs&3) == DPL_USER)
    exit();
}
