# -*- coding: utf-8 -*-
"""
场景: 小私钥指数 d —— Mumtaz-Luo / Jochemsz-May 三元格攻击的调用包装.
真正的 LLL 与求根在 mumtaz_luo.sage (需 SageMath); 本模块负责:
检测 sage -> 落盘 params.json -> 子进程调用 -> 解析机器可读结果.
界限提示(γ=gbits/nbits): Wiener δ<1/4-γ/2 ; Hinek δ<γ² ;
本攻击 δ < (4γ+1)/11 (修正界, Zheng 2024); 维度 (s,t)->(s+1)^2*(s+t+1).
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
_SAGE_SCRIPT = os.path.join(_HERE, "mumtaz_luo.sage")


def _sage_cmd_list(sage_cmd=None):
    """sage 命令解析: 参数 > 环境变量 CPRSA_SAGE > 'sage'.
    支持列表形式, 如 ['wsl','-d','arch','sage'] (Windows 经 WSL 调用)."""
    if sage_cmd is None:
        sage_cmd = os.environ.get("CPRSA_SAGE", "sage")
    if isinstance(sage_cmd, str):
        return sage_cmd.split()
    return list(sage_cmd)


def _to_wsl_path(p):
    """D:\\x\\y -> /mnt/d/x/y"""
    p = os.path.abspath(p)
    drive, rest = p.split(":", 1)
    return "/mnt/%s%s" % (drive.lower(), rest.replace("\\", "/"))


def sage_available(sage_cmd=None):
    cmd = _sage_cmd_list(sage_cmd)
    if shutil.which(cmd[0]) is not None:
        return True
    # wsl.exe 在 Windows 上通常能被 which 找到; 找不到再探测一次
    return shutil.which(cmd[0]) is not None


def attack_mumtaz_luo(N, e, dbits, gbits, ladders=None, sage_cmd=None,
                      verbose=True, timeout=None, reduce_op="LLL", bkz_block=20):
    """成功返回 (p, q, d), 失败/无 sage 返回 None.

    timeout: 单次 sage 子进程的秒级预算, 超时杀进程并返回 None (视为失败).
    reduce_op: "LLL"(默认) 或 "BKZ"(更强归约, 配合 bkz_block, 慢但可推高可解 δ).
    """
    cmd = _sage_cmd_list(sage_cmd)
    if not shutil.which(cmd[0]):
        if verbose:
            print("[-] 未找到命令: %s. 两种做法:" % " ".join(cmd))
            print("    1) 装有 SageMath 的环境(含 WSL)里设置环境变量后重跑, 如:")
            print("       set CPRSA_SAGE=wsl -d arch sage   (Windows+WSL)")
            print("    2) 手工: 把下面参数写入 params.json 后自行调用 sage mumtaz_luo.sage")
            print("       N=%d\ne=%d\ndbits=%d\ngbits=%d" % (N, e, dbits, gbits))
        return None
    via_wsl = sys.platform == "win32" and "wsl" in cmd[0].lower()
    params = {"N": int(N), "e": int(e), "dbits": int(dbits), "gbits": int(gbits)}
    if ladders:
        params["ladders"] = [list(x) for x in ladders]
    if reduce_op != "LLL":
        params["reduce"] = reduce_op
        params["bkz_block"] = int(bkz_block)
    fd, path = tempfile.mkstemp(suffix=".json", prefix="cprsa_")
    with os.fdopen(fd, "w") as fp:
        json.dump(params, fp)
    script_arg = _to_wsl_path(_SAGE_SCRIPT) if via_wsl else _SAGE_SCRIPT
    params_arg = _to_wsl_path(path) if via_wsl else path
    try:
        t0 = time.time()
        try:
            proc = subprocess.run(cmd + [script_arg, params_arg],
                                  capture_output=True, cwd=_HERE,
                                  encoding="utf-8", errors="replace",
                                  timeout=timeout)
        except subprocess.TimeoutExpired:
            if verbose:
                print("[-] mumtaz_luo: sage 超时 (%ss 预算), 记为失败" % timeout)
            return None
        out = proc.stdout or ""
        if via_wsl and out.startswith("\\r\\n"):  # wsl 输出的 CRLF 修正
            out = out.replace("\\r\\n", "\\n")
        if verbose:
            for line in out.splitlines():
                if not line.startswith("CPRSA_RESULT"):
                    print("    " + line)
            if proc.stderr:
                print("    [stderr] " + proc.stderr.strip()[:500])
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
    ap = argparse.ArgumentParser()
    ap.add_argument("N", type=int)
    ap.add_argument("e", type=int)
    ap.add_argument("dbits", type=int)
    ap.add_argument("gbits", type=int)
    ap.add_argument("--sage", default="sage")
    a = ap.parse_args()
    print(attack_mumtaz_luo(a.N, a.e, a.dbits, a.gbits, sage_cmd=a.sage))
