#!/bin/bash
# 一键验证全部 exp：依次运行四个课堂例题和 ret2csu。
# 每个 exp 拿到 shell 后执行 id 和 cat flag 再退出（由 tools/verify_run.py 驱动），
# 这里打印每次运行的关键输出，最后汇总 PASS / FAIL。
#
# 用法：bash verify.sh            （需要 pwntools 环境；全程离线）
set -u
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

run_one() {  # run_one <目录> <exp 参数...>：在伪终端里运行 exp，拿到 shell 后执行 id、cat flag、exit
    local dir=$1; shift
    (cd "$dir" && timeout 240 python "$ROOT/tools/verify_run.py" "$@")
}

check() {  # check <名称> <输出>：打印 uid 和 flag 两行，再给出 PASS / FAIL
    local out; out=$(printf '%s\n' "$2" | tr -d '\r' | sed -E 's/\x1b\[[0-9;?]*[ -/]*[@-~]//g')
    echo "== $1"
    printf '%s\n' "$out" | grep -E 'uid=|flag\{' | sed -E 's/^[^a-zA-Z]*//' | tail -n 2
    if printf '%s\n' "$out" | grep -q 'uid=' && printf '%s\n' "$out" | grep -q 'flag{'; then
        echo "PASS  $1"; return 0
    fi
    echo "FAIL  $1"; return 1
}

pass=0; total=0
check_one() { if check "$@"; then pass=$((pass + 1)); fi; total=$((total + 1)); }

check_one ret2text      "$(run_one class_examples/ret2text exp.py)"
check_one ret2shellcode "$(run_one class_examples/ret2shellcode exp.py)"
check_one ret2syscall   "$(run_one class_examples/ret2syscall exp.py)"
check_one ret2libc1     "$(run_one class_examples/ret2libc1 exp.py)"
check_one ret2csu       "$(run_one ret2csu exp.py)"

echo "通过 $pass / $total"
[ "$pass" -eq "$total" ]
