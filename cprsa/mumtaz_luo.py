# -*- coding: utf-8 -*-
"""
场景: 小私钥指数 d —— Mumtaz-Luo / Jochemsz-May 三元格攻击的调用包装.
真正的 LLL/BKZ 与 GF(p) 求根在 mumtaz_luo.sage (需 SageMath); 本模块负责:
自动探测 sage (原生 + Windows 下自动探测 WSL Arch/Ubuntu) -> 落盘 params.json -> 子进程调用 -> 解析结果.
界限参考 (γ=gbits/nbits):
  Wiener:     δ < 1/4 - γ/2
  Mumtaz-Luo: δ < (4γ+1)/11 (γ>0.3) 或 (4+4γ-sqrt(4γ²+20γ+13))/4 (γ<=0.3) [Zheng 2024]
  维度:       ω = (s+1)^2 * (s+t+1)
"""
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
_SAGE_SCRIPT = os.path.join(_HERE, "mumtaz_luo.sage")

# 缓存自动探测结果, 避免重复起 wsl 进程
_AUTO_CACHE = {"probed": False, "cmd": None, "source": ""}


def _split_cmd(cmd):
    if isinstance(cmd, (list, tuple)):
        return [str(x) for x in cmd if str(x)]
    # Windows 路径含反斜杠, posix=False 保留反斜杠并去除外层引号
    parts = shlex.split(str(cmd), posix=(sys.platform != "win32"))
    return [p.strip('"').strip("'") for p in parts if p]


def _to_wsl_path(p):
    """将 Windows 盘符路径或 WSL UNC 路径转为 WSL Linux 路径.
    支持:
      F:\\a\\b                              -> /mnt/f/a/b
      \\\\wsl.localhost\\Arch\\home\\u\\f   -> /home/u/f
      \\\\wsl$\\Arch\\home\\u\\f            -> /home/u/f
    """
    s = str(p)
    m = re.match(r"^\\\\(?:wsl\.localhost|wsl\$)\\[^\\]+(.*)$", s, flags=re.IGNORECASE)
    if m:
        rest = m.group(1).replace("\\", "/")
        return rest if rest.startswith("/") else "/" + rest
    if len(s) >= 2 and s[1] == ":" and s[0].isalpha():
        drive, rest = s[0].lower(), s[2:].replace("\\", "/")
        if not rest.startswith("/"):
            rest = "/" + rest
        return "/mnt/%s%s" % (drive, rest)
    p_abs = os.path.abspath(s)
    if len(p_abs) >= 2 and p_abs[1] == ":" and p_abs[0].isalpha():
        drive, rest = p_abs[0].lower(), p_abs[2:].replace("\\", "/")
        return "/mnt/%s%s" % (drive, rest)
    return p_abs.replace("\\", "/")


def _probe_wsl_sage():
    """Windows 下自动探测 WSL 发行版中的 sage (优先 arch, 再默认/Ubuntu)."""
    if sys.platform != "win32" or shutil.which("wsl") is None:
        return None, ""
    candidates = [
        (["wsl", "-d", "arch", "--exec", "sage"], "WSL arch (自动探测)"),
        (["wsl", "--exec", "sage"], "WSL 默认发行版 (自动探测)"),
        (["wsl", "-d", "Ubuntu-22.04", "--exec", "sage"], "WSL Ubuntu-22.04 (自动探测)"),
        (["wsl", "-d", "Ubuntu", "--exec", "sage"], "WSL Ubuntu (自动探测)"),
    ]
    for cmd, desc in candidates:
        probe = cmd[:-1] + ["which", "sage"]
        try:
            proc = subprocess.run(
                probe, stdin=subprocess.DEVNULL, capture_output=True, timeout=6,
                encoding="utf-8", errors="replace",
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return cmd, desc
        except (OSError, subprocess.TimeoutExpired):
            continue
    return None, ""


def detect_sage(sage_cmd=None, force_reprobe=False):
    """按优先级探测可用 sage 命令:
      1. 显式参数 sage_cmd
      2. 环境变量 CPRSA_SAGE
      3. PATH 中原生 sage
      4. Windows 下自动探测 WSL (arch / 默认 / Ubuntu)
    返回 (cmd_list | None, description_str).
    """
    if sage_cmd is not None:
        cmd = _split_cmd(sage_cmd)
        if cmd and shutil.which(cmd[0]) is not None:
            return cmd, "参数指定 (%s)" % " ".join(cmd)
        return None, "指定命令不可用: %s" % sage_cmd

    env_val = os.environ.get("CPRSA_SAGE", "").strip()
    if env_val:
        cmd = _split_cmd(env_val)
        if cmd and shutil.which(cmd[0]) is not None:
            return cmd, "环境变量 CPRSA_SAGE (%s)" % " ".join(cmd)
        return None, "CPRSA_SAGE 不可用: %s" % env_val

    if shutil.which("sage") is not None:
        return ["sage"], "本机 PATH (sage)"

    if not _AUTO_CACHE["probed"] or force_reprobe:
        cmd, desc = _probe_wsl_sage()
        _AUTO_CACHE.update({"probed": True, "cmd": cmd, "source": desc})

    if _AUTO_CACHE["cmd"]:
        return list(_AUTO_CACHE["cmd"]), _AUTO_CACHE["source"]
    return None, "未找到 sage (未在 PATH 或 WSL 中检测到)"


def sage_available(sage_cmd=None):
    cmd, _ = detect_sage(sage_cmd)
    return cmd is not None


def attack_mumtaz_luo(N, e, dbits, gbits, ladders=None, sage_cmd=None,
                      verbose=True, timeout=None, reduce_op="LLL", bkz_block=20,
                      abits=None, bbits=None):
    """成功返回 (p, q, d), 失败/无 sage 返回 None.

    timeout:   单次 sage 子进程的秒级预算, 超时杀进程并返回 None (视为失败).
    reduce_op: "LLL"(默认) 或 "BKZ"(NTL 精确后端, 配合 bkz_block).
    abits/bbits: 可选, 非平衡素数 (a, b 不同量级) 时显式指定各自位宽以精确设定 X2/X3.
    """
    cmd, source = detect_sage(sage_cmd)
    if not cmd:
        if verbose:
            print("[-] 未找到可用 SageMath (%s). 两种做法:" % source)
            print("    1) 在已装 SageMath 的 WSL/Linux 环境下设置环境变量, 如:")
            print('       set CPRSA_SAGE=wsl -d arch --exec sage   (Windows+WSL)')
            print("    2) 手工: 把下面参数写入 params.json 后自行调用 sage mumtaz_luo.sage")
            print("       N=%d\ne=%d\ndbits=%d\ngbits=%d" % (N, e, dbits, gbits))
        return None
    via_wsl = sys.platform == "win32" and "wsl" in os.path.basename(cmd[0]).lower()
    if verbose and via_wsl:
        print("[*] mumtaz_luo: 使用 %s" % source)
    params = {"N": int(N), "e": int(e), "dbits": int(dbits), "gbits": int(gbits)}
    if ladders:
        params["ladders"] = [list(x) for x in ladders]
    if reduce_op != "LLL":
        params["reduce"] = reduce_op
        params["bkz_block"] = int(bkz_block)
    if abits is not None:
        params["abits"] = int(abits)
    if bbits is not None:
        params["bbits"] = int(bbits)

    fd, path = tempfile.mkstemp(suffix=".json", prefix="cprsa_")
    with os.fdopen(fd, "w", encoding="utf-8") as fp:
        json.dump(params, fp)
    script_arg = _to_wsl_path(_SAGE_SCRIPT) if via_wsl else _SAGE_SCRIPT
    params_arg = _to_wsl_path(path) if via_wsl else path
    run_kwargs = dict(
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    if not via_wsl:
        run_kwargs["cwd"] = _HERE
    try:
        t0 = time.time()
        try:
            proc = subprocess.run(cmd + [script_arg, params_arg], **run_kwargs)
        except subprocess.TimeoutExpired:
            if verbose:
                print("[-] mumtaz_luo: sage 超时 (%ss 预算), 记为失败" % timeout)
            return None
        out = proc.stdout or ""
        if verbose:
            for line in out.splitlines():
                if not line.startswith("CPRSA_RESULT"):
                    print("    " + line)
            if proc.stderr:
                err_txt = proc.stderr.strip()
                # 过滤常见 WSL/systemd 无害提示, 只打真正错误
                if err_txt:
                    print("    [stderr] " + err_txt[:500])
        for line in out.splitlines():
            if line.startswith("CPRSA_RESULT"):
                payload = line[len("CPRSA_RESULT"):].strip()
                if payload == "null" or not payload:
                    if verbose:
                        print("[-] mumtaz_luo: 未解出 (检查 dbits/gbits 估计, 或需更大 (s,t))")
                    return None
                r = json.loads(payload)
                if verbose:
                    print("[+] mumtaz_luo: 耗时 %.1fs, d = %s" % (time.time() - t0, r["d"]))
                return int(r["p"]), int(r["q"]), int(r["d"])
        if verbose:
            print("[-] mumtaz_luo: 无结果输出 (exit=%s)" % proc.returncode)
        return None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Mumtaz-Luo 三元格攻击单臂入口")
    ap.add_argument("N", type=int)
    ap.add_argument("e", type=int)
    ap.add_argument("dbits", type=int)
    ap.add_argument("gbits", type=int)
    ap.add_argument("--sage", default=None)
    ap.add_argument("--timeout", type=float, default=None)
    ap.add_argument("--reduce", default="LLL", choices=("LLL", "BKZ"))
    ap.add_argument("--bkz-block", type=int, default=20)
    a = ap.parse_args()
    print(attack_mumtaz_luo(a.N, a.e, a.dbits, a.gbits, sage_cmd=a.sage,
                            timeout=a.timeout, reduce_op=a.reduce, bkz_block=a.bkz_block))
