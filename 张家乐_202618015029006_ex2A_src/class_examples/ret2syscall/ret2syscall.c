/*
 * 实验 2A 课堂例题 ret2syscall：用静态链接程序里的机器指令片段拼出 execve("/bin/sh") 系统调用。
 *
 * 漏洞：main() 里用 gets() 读入任意长度的数据，缓冲区在栈上只有 100 字节，栈溢出。
 * 素材：程序是静态编译的，本身没有 system()，但带有完整的 libc 代码，
 *       里面能找到给 eax/ebx/ecx/edx 赋值的 gadget 和 int 0x80 指令。
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

const char *sh = "/bin/sh";

int main(int argc, char **argv, char **envp)
{
    int v4[25];           /* [esp+1Ch] [ebp-64h] */

    setvbuf(stdout, 0, 2, 0);
    setvbuf(stdin, 0, 1, 0);
    puts("This time, no system() and NO SHELLCODE!!!");
    puts("What do you plan to do?");
    gets((char *)v4);
    return 0;
}
