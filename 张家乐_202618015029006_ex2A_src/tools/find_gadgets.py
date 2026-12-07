#!/usr/bin/env python3
# 按寄存器列出 ret2syscall 可以使用的指令片段（gadget）。
#
# 本题用 gets() 溢出，payload 里不能出现换行符（0x0a），否则输入会被截断；
# 地址里也不能有 0x00（读入的字符串以 NUL 结尾时后面的内容不会出错，但含 0x00 的地址本身
# 写不完整）。所以这里只列出地址中不含 0x0a / 0x00 的片段。
#
# 用法：python3 find_gadgets.py <静态链接的 ELF 文件>
# 依赖：ROPgadget（pwntools 环境自带）
import re
import subprocess
import sys

BAD = {0x0A, 0x00}
REGS = ['eax', 'ebx', 'ecx', 'edx']
# 以 ret 结尾、能给某个寄存器赋值的片段
PATTERNS = {
    'eax': r'pop eax|mov eax, 0x|add eax, 0x|xor eax, eax',
    'ebx': r'pop ebx|mov ebx, 0x',
    'ecx': r'pop ecx|mov ecx, 0x|xor ecx, ecx',
    'edx': r'pop edx|mov edx, 0x|xor edx, edx',
}
# 不以 ret 结尾、但配合一条 ret 指令也能用的片段
JOP = [r'pop (\w+) ; (call|jmp) (\w+)$']


def usable(addr):
    return not any(b in BAD for b in addr.to_bytes(4, 'little'))


def main():
    if len(sys.argv) != 2:
        sys.exit('用法: python3 find_gadgets.py <ELF 文件>')
    out = subprocess.run(['ROPgadget', '--binary', sys.argv[1], '--depth', '20', '--all'],
                         capture_output=True, text=True).stdout
    gadgets = []
    for line in out.splitlines():
        m = re.match(r'^(0x[0-9a-f]+) : (.*)$', line.strip())
        if m:
            gadgets.append((int(m.group(1), 16), m.group(2)))
    print('共 %d 个片段，其中地址不含 0x0a/0x00 的有 %d 个' % (
        len(gadgets), sum(1 for a, _ in gadgets if usable(a))))

    for reg in REGS:
        print('\n==== 设置 %s（以 ret 结尾）====' % reg)
        n = 0
        cands = sorted(((a, g) for a, g in gadgets
                        if usable(a) and g.endswith(' ; ret') and re.search(PATTERNS[reg], g)),
                       key=lambda t: (t[1].count(' ; '), len(t[1])))
        for addr, g in cands:
                # 只保留对内存没有写入副作用、长度较短的片段
                if re.search(r'\[.*\], ', g) or len(g) > 90:
                    continue
                print('0x%08x : %s' % (addr, g))
                n += 1
                if n >= 12:
                    break

    print('\n==== pop reg ; call/jmp reg（配合一条 ret 指令可当作 pop reg ; ret）====')
    for addr, g in sorted(gadgets):
        if usable(addr) and any(re.fullmatch(p, g) for p in JOP):
            print('0x%08x : %s' % (addr, g))

    print('\n==== int 0x80 / ret ====')
    for addr, g in sorted(gadgets):
        if usable(addr) and g in ('int 0x80', 'ret'):
            print('0x%08x : %s' % (addr, g))


if __name__ == '__main__':
    main()
