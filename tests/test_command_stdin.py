import os
import sys

from computesec import checks


def test_commands_do_not_wait_on_inherited_stdin(monkeypatch):
    monkeypatch.setattr(checks, "IN_FLATPAK", False)
    # 模拟从终端启动：父进程的 stdin 开着、且一直没有 EOF。
    read_end, write_end = os.pipe()
    saved = os.dup(0)
    try:
        os.dup2(read_end, 0)
        rc, out = checks.run([sys.executable, "-c", "import sys; print(repr(sys.stdin.read()))"], timeout=5)
    finally:
        os.dup2(saved, 0)
        for fd in (saved, read_end, write_end):
            os.close(fd)
    assert (rc, out) == (0, "''\n")
