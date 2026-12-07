/*
 * 实验 2A 课堂例题 ret2libc1：调用 PLT 里的 system()，参数用 .rodata 里的 "/bin/sh"。
 *
 * 漏洞：main() 里用 gets(s) 读入任意长度的数据，s 只有 100 字节，栈溢出。
 * 素材：secure() 里有 system() 调用，但参数是 "shell!?"，不是想要的 shell；
 *       .rodata 里留有一个 "/bin/sh" 字符串，可以当作 system() 的参数。
 */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

void secure()
{
    unsigned int v0;      /* eax */
    int input;            /* [esp+18h] [ebp-10h] */
    int secretcode;       /* [esp+1Ch] [ebp-Ch]  */

    v0 = time(0);
    srand(v0);
    secretcode = rand();
    scanf("%d", &input);
    if (input == secretcode)
        system("shell!?");
}

/* 题目素材：程序里没有任何地方使用这个指针，只是让 "/bin/sh" 留在 .rodata 里 */
const char *sh_path = "/bin/sh";

int main(int argc, char **argv, char **envp)
{
    char s[100];          /* [esp+1Ch] [ebp-64h] */

    setvbuf(stdout, 0, 2, 0);
    setvbuf(stdin, 0, 1, 0);
    puts("RET2LIBC >_<");
    gets(s);
    return 0;
}
