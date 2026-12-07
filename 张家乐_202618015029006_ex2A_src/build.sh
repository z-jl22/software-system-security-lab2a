#!/bin/bash
# 编译实验 2A 的四个课堂例题。
# 需要在 x86_64 Linux 上安装 32 位工具链：sudo apt install gcc-multilib
#
# 编译选项与课堂例题的保护情况一致：
#   -m32                 生成 32 位 i386 程序
#   -fno-pie -no-pie     关闭 PIE（No PIE，加载基址 0x08048000）
#   -fno-stack-protector 关闭栈保护（No canary）
#   -g                   带上调试符号，方便 gdb 调试
#   -mpreferred-stack-boundary=2
#                        i386 下只要求 4 字节栈对齐（i386 ABI 的规定）。
#                        不加的话，新版 gcc 会把 main() 编译成“先保存调用者的 esp，
#                        返回时从 [ebp-4] 恢复 esp 再 ret”，覆盖 [ebp+4] 的经典溢出不生效；
#                        加上之后 main() 的收尾就是标准的 leave; ret，与课堂例题一致。
#   -w                   关闭编译器告警：例题刻意用 gets() 制造溢出，而新版 glibc 不再在头文件里声明它，
#                        每处 gets() 调用都会报 “implicit declaration”。链接器仍会提示 gets 危险，属正常现象。
# RELRO 保持工具链默认的 Partial RELRO；NX 默认开启。
# 其中 ret2shellcode 额外加 -z execstack 关闭 NX；ret2syscall 采用静态编译。
#
# 另外说明 ret2shellcode 为什么编译后还要处理一下：
#   Linux 5.8 起，“可执行栈”不再让 32 位进程的 .bss / 堆变成可执行，
#   只有缺少 PT_GNU_STACK 段头的老程序才会被内核设置 READ_IMPLIES_EXEC。
#   课堂例题要把 shellcode 写进 .bss 执行，所以用 tools/remove_gnu_stack.py
#   把该段头去掉，得到与老工具链相同的效果。
set -euo pipefail
cd "$(dirname "$0")"

CFLAGS="-m32 -fno-pie -no-pie -fno-stack-protector -g -mpreferred-stack-boundary=2 -w"

gcc $CFLAGS -o class_examples/ret2text/ret2text \
    class_examples/ret2text/ret2text.c
gcc $CFLAGS -z execstack -o class_examples/ret2shellcode/ret2shellcode \
    class_examples/ret2shellcode/ret2shellcode.c
python3 tools/remove_gnu_stack.py class_examples/ret2shellcode/ret2shellcode
gcc $CFLAGS -static -o class_examples/ret2syscall/ret2syscall \
    class_examples/ret2syscall/ret2syscall.c
gcc $CFLAGS -o class_examples/ret2libc1/ret2libc1 \
    class_examples/ret2libc1/ret2libc1.c

ls -l class_examples/*/[rt]*
