#!/bin/bash
# 提取四个课堂例题在 exp 中要用到的地址（二进制由 build.sh 编译出来之后运行）。
# 每一项都给出获取方式，方便报告和 exp 里的注释相互对照。
#   用法: bash analyze.sh   （需要 pwntools 环境里的 checksec / ROPgadget）
set -euo pipefail
cd "$(dirname "$0")"
export TERM=xterm-256color

dis() { # dis <binary> <symbol>：打印某个函数的反汇编（读完整个输出，避免 objdump 被 SIGPIPE 打断）
    objdump -d -M intel "$1" | awk -v s="<$2>:" 'index($0,s){f=1} f&&/^$/{f=0} f{print}'
}

echo "================ checksec ================"
# pwntools 的 checksec 把结果打到 stderr，所以这里要 2>&1
for b in class_examples/ret2text/ret2text class_examples/ret2shellcode/ret2shellcode \
         class_examples/ret2syscall/ret2syscall class_examples/ret2libc1/ret2libc1; do
    echo "--- $b"; checksec --file="$b" 2>&1 | { grep -v -E '^(\[\*\]|Warning: _curses|Terminal features|$)' || true; }
done

echo "================ main(): 缓冲区位置与收尾指令 ================"
for b in class_examples/ret2text/ret2text class_examples/ret2shellcode/ret2shellcode \
         class_examples/ret2syscall/ret2syscall class_examples/ret2libc1/ret2libc1; do
    echo "--- $b"; dis "$b" main | grep -E "lea +eax,\[ebp|call.*<gets@plt>|leave|ret"
done

echo "================ ret2text: secure() 中 system(\"/bin/sh\") 的调用点 ================"
dis class_examples/ret2text/ret2text secure | grep -B3 "system@plt"

echo "================ ret2shellcode: .bss 中的 buf2 ================"
nm class_examples/ret2shellcode/ret2shellcode | grep -E " (buf2|main)$"

echo "================ ret2syscall: ROPgadget（exp 用到的片段；完整筛选见 tools/find_gadgets.py）==============="
# gets() 读到换行符就停，所以片段地址里不能有 0x0a；find_gadgets.py 会按这个条件过滤
ROPgadget --binary class_examples/ret2syscall/ret2syscall --depth 20 2>/dev/null \
    | grep -E ": (pop ecx ; add al, 0xf6 ; ret|pop ebx ; ret|xor edx, edx ; mov eax, edx ; ret|lea eax, \[edx \+ 0xb\] ; ret|int 0x80)$"
ROPgadget --binary class_examples/ret2syscall/ret2syscall --string "/bin/sh" 2>/dev/null | grep "/bin/sh"

echo "================ ret2libc1: PLT 与 .rodata 中的 \"/bin/sh\" ================"
objdump -d -j .plt -M intel class_examples/ret2libc1/ret2libc1 | grep -E "^0.*<system@plt>:"
objdump -s -j .rodata class_examples/ret2libc1/ret2libc1 | grep -B1 "bin/sh"
