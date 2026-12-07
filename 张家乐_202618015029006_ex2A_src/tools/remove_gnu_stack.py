#!/usr/bin/env python3
# 把 ELF 文件中的 PT_GNU_STACK 段头改成 PT_NULL，即去掉这个段头。
#
# 背景：Linux 5.8 起，x86 上“可执行栈”(GNU_STACK = RWE) 不再让 32 位进程获得
#       READ_IMPLIES_EXEC，.bss / 堆仍然是不可执行的；只有当程序缺少 PT_GNU_STACK
#       段头时，内核才按老程序处理，给 32 位进程设置 READ_IMPLIES_EXEC。
#       ret2shellcode 例题需要 .bss 可执行，所以编译后用本工具去掉 GNU_STACK。
#
# 用法：python3 remove_gnu_stack.py <ELF 文件>   （原地修改）
import struct
import sys

PT_NULL = 0
PT_GNU_STACK = 0x6474E551


def remove_gnu_stack(path):
    with open(path, 'rb') as f:
        data = bytearray(f.read())
    if data[:4] != b'\x7fELF':
        sys.exit('不是 ELF 文件: %s' % path)

    is32 = data[4] == 1                 # EI_CLASS: 1 = ELF32, 2 = ELF64
    endian = '<' if data[5] == 1 else '>'
    if is32:
        e_phoff, = struct.unpack_from(endian + 'I', data, 0x1C)
        e_phentsize, e_phnum = struct.unpack_from(endian + 'HH', data, 0x2A)
    else:
        e_phoff, = struct.unpack_from(endian + 'Q', data, 0x20)
        e_phentsize, e_phnum = struct.unpack_from(endian + 'HH', data, 0x36)

    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, = struct.unpack_from(endian + 'I', data, off)
        if p_type == PT_GNU_STACK:
            struct.pack_into(endian + 'I', data, off, PT_NULL)
            with open(path, 'wb') as f:
                f.write(data)
            print('%s: 第 %d 个程序头 PT_GNU_STACK 已改为 PT_NULL' % (path, i))
            return
    print('%s: 没有 PT_GNU_STACK 段头，无需处理' % path)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit('用法: python3 remove_gnu_stack.py <ELF 文件>')
    remove_gnu_stack(sys.argv[1])
