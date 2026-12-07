/*
 * 实验 2A 课堂例题 ret2text：把返回地址覆盖为程序自己的 system("/bin/sh") 调用指令。
 *
 * 漏洞：main() 里用 gets(s) 读入任意长度的数据，s 只有 100 字节，栈溢出。
 * 素材：secure() 里有一段 system("/bin/sh")，只是被“猜中随机数”的条件挡住了；
 *       利用时直接跳到判断之后的那条指令，条件检查就被绕过了。
 */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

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
        system("/bin/sh");
}

int main(int argc, char **argv, char **envp)
{
    char s[100];          /* [esp+1Ch] [ebp-64h] */

    setvbuf(stdout, 0, 2, 0);
    setvbuf(stdin, 0, 1, 0);
    puts("There is something amazing here, do you know anything?");
    gets(s);
    printf("Maybe I will tell you next time !");
    return 0;
}
