#!/usr/bin/env python3
"""verify.sh 的辅助工具：在一个伪终端里运行 exp，等它拿到 shell 后依次执行 id、cat flag、exit。
不是"盲等固定秒数"，而是以实际输出为准（等到进入交互模式才发命令），exp 跑得慢也不会误判。

用法：python verify_run.py <exp 脚本> [<参数>...]     （在 exp 所在目录下运行，需要 pwntools）
退出码：0 = 输出里出现了 uid= 和 flag{；1 = 失败
"""
import os
import pty
import select
import signal
import sys
import time

os.environ.setdefault('TERM', 'xterm-256color')


def main():
    cmd = [sys.executable] + sys.argv[1:]
    pid, fd = pty.fork()
    if pid == 0:                                    # 子进程：exp 的标准输入输出都接到伪终端上
        os.execvp(cmd[0], cmd)

    out = b''

    def expect(needle, timeout):                    # 读取并转发 exp 的输出，直到出现 needle（或超时 / 结束）
        nonlocal out
        end = time.time() + timeout
        while needle not in out and time.time() < end:
            if not select.select([fd], [], [], 0.2)[0]:
                continue
            try:
                data = os.read(fd, 4096)
            except OSError:                         # 对端关闭（EIO）
                break
            if not data:
                break
            out += data
            sys.stdout.write(data.decode('utf-8', 'replace'))
            sys.stdout.flush()
        return needle in out

    def send(line):
        os.write(fd, line.encode() + b'\n')

    ok = expect(b'Switching to interactive mode', 90)
    time.sleep(0.5)                                 # 等目标进程把 shell 起起来
    send('id')
    ok = expect(b'uid=', 20) and ok
    send('cat flag')
    ok = expect(b'flag{', 20) and ok
    send('exit')
    deadline = time.time() + 10                     # 等 exp 自己退出（最多 10 秒），顺便把它剩下的输出读完
    gone = False
    while not gone and time.time() < deadline:
        if select.select([fd], [], [], 0.2)[0]:
            try:
                data = os.read(fd, 4096)
            except OSError:
                data = b''
            if data:
                sys.stdout.write(data.decode('utf-8', 'replace'))
                sys.stdout.flush()
        gone = os.waitpid(pid, os.WNOHANG)[0] == pid
    if not gone:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    os.close(fd)
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
