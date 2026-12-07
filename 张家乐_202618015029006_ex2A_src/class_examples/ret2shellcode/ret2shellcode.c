/*
 * 实验 2A 课堂例题 ret2shellcode：把 shellcode 写进 .bss 里的 buf2，再跳过去执行。
 *
 * 漏洞：main() 里用 gets(s) 读入任意长度的数据，s 只有 100 字节，栈溢出。
 * 素材：程序自己会执行 strncpy(buf2, s, 0x64)，把输入的前 100 字节复制到全局数组 buf2；
 *       编译时开启了可执行栈，程序没有 NX 保护，所以 buf2 所在的 .bss 可以执行。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

char buf2[100];          /* .bss 中的全局数组 */

int main(int argc, char **argv, char **envp)
{
    char s[100];          /* [esp+1Ch] [ebp-64h] */

    setvbuf(stdout, 0, 2, 0);
    setvbuf(stdin, 0, 1, 0);
    puts("No system for you this time !!!");
    gets(s);
    strncpy(buf2, s, 0x64u);
    printf("bye bye ~");
    return 0;
}
