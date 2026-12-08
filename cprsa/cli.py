# -*- coding: utf-8 -*-
"""
Common Prime RSA Attack Toolkit —— 现代 CLI + 增强交互式启动终端

快捷用法:
  cprsa                                     # 启动增强交互终端 (自动探测 Python / SageMath)
  cprsa auto chal.txt                       # 从文件/JSON 自动诊断并全自动攻击 + 解密
  cprsa auto --N <N> --e <e> --c <c>        # 命令行直接传参全自动攻击
  cprsa analyze chal.txt                    # 秒级参数指纹诊断 + 理论/实测边界 + 推荐命令
  cprsa attack wiener --N <N> --e <e>       # 直接调用指定攻击臂 (wiener/known_g/known_ab/mumtaz_luo/rho/factor_nm1)
  cprsa doctor                              # 环境体检 (Python / 原生 Sage / WSL Sage 探测)
  cprsa bench                               # 端到端基准自测 (examples/*.json)
  cprsa gen                                 # 重新生成测试样例
"""
import argparse
import glob
import json
import os
import subprocess
import sys
import time

from . import __version__
from .common import (
    decrypt_rsa,
    extract_cprsa_params,
    load_challenge,
    parse_challenge_text,
    parse_int,
)
from .factor_nm1 import attack_factor_nm1
from .known_ab import attack_known_ab
from .known_g import attack_known_g
from .mumtaz_luo import attack_mumtaz_luo, detect_sage
from .rho_mckee_pinch import attack_rho
from .solver import AttackResult, analyze, auto_attack
from .wiener import attack_wiener


class _Color:
    """自动检测 TTY 与 NO_COLOR 的轻量 ANSI 着色器 (纯标准库)."""

    def __init__(self):
        self.enabled = (
            sys.stdout.isatty()
            and not os.environ.get("NO_COLOR")
            and os.environ.get("TERM") != "dumb"
        )
        if self.enabled and sys.platform == "win32":
            # 启用 Windows 10+ 控制台 VT 转义支持 (失败则优雅降级无色)
            try:
                import ctypes
                k32 = ctypes.windll.kernel32
                h = k32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
                mode = ctypes.c_uint32()
                if k32.GetConsoleMode(h, ctypes.byref(mode)):
                    k32.SetConsoleMode(h, mode.value | 0x0004)
            except Exception:
                self.enabled = False

    def _wrap(self, code, s):
        return "\033[%sm%s\033[0m" % (code, s) if self.enabled else str(s)

    def bold(self, s): return self._wrap("1", s)
    def dim(self, s): return self._wrap("2", s)
    def cyan(self, s): return self._wrap("36", s)
    def green(self, s): return self._wrap("32", s)
    def yellow(self, s): return self._wrap("33", s)
    def red(self, s): return self._wrap("31", s)
    def magenta(self, s): return self._wrap("35", s)


C = _Color()


def _parse_ladders(items):
    if not items:
        return None
    out = []
    for item in items:
        parts = item.replace("(", "").replace(")", "").split(",")
        if len(parts) != 2:
            raise ValueError("阶梯格式应为 s,t (如 2,0 3,0), 收到: %r" % (item,))
        out.append((int(parts[0].strip()), int(parts[1].strip())))
    return out


def _print_diagnosis(diag):
    print(C.bold(C.cyan("\n--- 参数指纹诊断 ---")))
    print("  N 位宽     : %d bit" % diag.nbits)
    if diag.ebits is not None:
        fp_map = {
            "common_prime_small_d": C.green("共素数小私钥指纹 (e ≈ N^(1-γ))"),
            "small_public_e": C.yellow("标准小公钥 e (非小 d 指纹)"),
            "near_full_e": "接近 N (标准/极小 γ)",
            "none": "未提供",
        }
        print("  e 位宽     : %d bit  [%s]" % (diag.ebits, fp_map.get(diag.e_fingerprint, diag.e_fingerprint)))
    if diag.gamma is not None:
        src_map = {
            "known_g": "已知精确 g",
            "explicit_gbits": "用户指定 gbits",
            "estimated_from_e": "由 log₂N - log₂e 估算",
        }
        print("  γ 估计     : %.4f  (g ≈ %d bit, 来源: %s)"
              % (diag.gamma, diag.gbits, src_map.get(diag.gamma_source, diag.gamma_source)))
    else:
        print("  γ 估计     : 未知")
    if diag.wiener_dbits is not None:
        print("  Wiener 界  : d <= %d bit  (纯 Python 毫秒级)" % diag.wiener_dbits)
    if diag.ml_theory_dbits is not None:
        lstr = " -> ".join("(%d,%d)" % x for x in diag.recommended_ladders)
        print("  格攻击界   : 理论 <= %d bit | 64维甜点 <= %d bit | 125维 <= %d bit"
              % (diag.ml_theory_dbits, diag.ml_64_dbits or 0, diag.ml_125_dbits or 0))
        print("  推荐阶梯   : %s" % lstr)
    sage_tag = C.green("就绪 (%s)" % diag.sage_source) if diag.sage_cmd else C.yellow("不可用 (%s)" % diag.sage_source)
    print("  SageMath   : %s" % sage_tag)
    if diag.recommended_arms:
        print("  建议顺序   :")
        for idx, (arm, reason) in enumerate(diag.recommended_arms, 1):
            print("    %d. %-11s %s" % (idx, C.bold(arm), reason))
    for w in diag.warnings:
        print("  %s %s" % (C.yellow("[!]"), w))


def _print_result(res, N=None):
    if not res or not res.ok:
        elapsed = res.elapsed if res else 0.0
        print(C.red("\n[-] 攻击未命中 (总耗时 %.2fs)" % elapsed))
        return False
    print(C.green(C.bold("\n[+] 攻击成功! 命中臂: %s  (耗时 %.2fs)" % (res.arm, res.elapsed))))
    print("    p = %d" % res.p)
    print("    q = %d" % res.q)
    if res.g is not None:
        gamma = res.g.bit_length() / (res.p * res.q).bit_length()
        print("    g = %d (%d bit, γ=%.4f)" % (res.g, res.g.bit_length(), gamma))
        print("    a = %d (%d bit)" % (res.a, res.a.bit_length()))
        print("    b = %d (%d bit)" % (res.b, res.b.bit_length()))
    if res.d is not None:
        print("    d = %d (%d bit)" % (res.d, res.d.bit_length()))
    if res.plaintext_bytes is not None:
        print("    m (hex)   = %x" % res.plaintext_int)
        print("    m (bytes) = %r" % (res.plaintext_bytes,))
        try:
            txt = res.plaintext_bytes.decode("utf-8")
            if all(ch.isprintable() or ch in "\r\n\t" for ch in txt):
                print(C.green(C.bold("    m (utf-8) = %s" % txt)))
        except UnicodeDecodeError:
            pass
    return True


def _merge_input_params(args):
    """合并文件/标准输入与命令行显式参数 (显式参数优先)."""
    params = {}
    src = getattr(args, "input", None)
    inc_truth = getattr(args, "with_truth", False)
    if src == "-":
        params.update(parse_challenge_text(sys.stdin.read(), include_truth=inc_truth))
    elif src:
        params.update(load_challenge(src, include_truth=inc_truth))
    for key in ("N", "e", "c", "g", "a", "b", "dbits", "gbits", "abits", "bbits"):
        val = getattr(args, key, None)
        if val is not None:
            params[key] = parse_int(val)
    return params


# ==================== 子命令处理器 ====================

def _cmd_auto(args):
    params = _merge_input_params(args)
    if "N" not in params:
        print(C.red("[-] 缺少模数 N (可传入题面文件/JSON 或 --N <值>)"), file=sys.stderr)
        return 2
    ladders = _parse_ladders(args.ladders) if args.ladders else None
    verbose = not args.json
    if verbose:
        diag = analyze(
            params["N"], e=params.get("e"), g=params.get("g"),
            a=params.get("a"), b=params.get("b"),
            dbits=params.get("dbits"), gbits=params.get("gbits"),
            sage_cmd=args.sage,
        )
        _print_diagnosis(diag)
    res = auto_attack(
        params["N"],
        e=params.get("e"),
        c=params.get("c"),
        g=params.get("g"),
        a=params.get("a"),
        b=params.get("b"),
        dbits=params.get("dbits"),
        gbits=params.get("gbits"),
        abits=params.get("abits"),
        bbits=params.get("bbits"),
        ladders=ladders,
        allow_lattice=not args.no_lattice,
        allow_slow=not args.fast,
        deep_lattice=args.deep,
        timeout=args.timeout,
        sage_cmd=args.sage,
        reduce_op=args.reduce,
        bkz_block=args.bkz_block,
        verbose=verbose,
    )
    if args.json:
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
    else:
        _print_result(res, params["N"])
    return 0 if res.ok else 1


def _cmd_analyze(args):
    params = _merge_input_params(args)
    if "N" not in params:
        print(C.red("[-] 缺少模数 N (可传入题面文件/JSON 或 --N <值>)"), file=sys.stderr)
        return 2
    diag = analyze(
        params["N"], e=params.get("e"), g=params.get("g"),
        a=params.get("a"), b=params.get("b"),
        dbits=params.get("dbits"), gbits=params.get("gbits"),
        sage_cmd=args.sage,
    )
    if args.json:
        print(json.dumps(diag.to_dict(), ensure_ascii=False, indent=2))
    else:
        _print_diagnosis(diag)
        if args.input and args.input != "-":
            print(C.dim("\n  一键攻击参考: cprsa auto %s" % args.input))
    return 0


def _cmd_attack(args):
    params = _merge_input_params(args)
    if "N" not in params:
        print(C.red("[-] 缺少模数 N"), file=sys.stderr)
        return 2
    N = params["N"]
    arm = args.arm
    verbose = not args.json
    t0 = time.time()
    raw = None
    if arm == "known_g":
        if "g" not in params:
            print(C.red("[-] known_g 需要 --g (或在 JSON/文件内提供 g)"), file=sys.stderr)
            return 2
        raw = attack_known_g(N, params["g"], cbits=args.cbits, verbose=verbose)
    elif arm == "known_ab":
        if "a" not in params or "b" not in params:
            print(C.red("[-] known_ab 需要 --a 与 --b"), file=sys.stderr)
            return 2
        raw = attack_known_ab(N, params["a"], params["b"], verbose=verbose)
    elif arm == "wiener":
        if "e" not in params:
            print(C.red("[-] wiener 需要 --e"), file=sys.stderr)
            return 2
        raw = attack_wiener(N, params["e"], verbose=verbose)
    elif arm == "rho":
        raw = attack_rho(N, timeout_sec=args.timeout or 300, verbose=verbose)
    elif arm == "factor_nm1":
        raw = attack_factor_nm1(N, timeout_sec=args.timeout or 120, verbose=verbose)
    elif arm == "mumtaz_luo":
        if "e" not in params:
            print(C.red("[-] mumtaz_luo 需要 --e"), file=sys.stderr)
            return 2
        diag = analyze(N, e=params["e"], g=params.get("g"),
                       dbits=params.get("dbits"), gbits=params.get("gbits"),
                       sage_cmd=args.sage)
        gbits = params.get("gbits") or diag.gbits
        dbits = params.get("dbits") or diag.ml_64_dbits
        if not gbits or not dbits:
            print(C.red("[-] 无法自动推断 gbits/dbits, 请显式指定 --gbits 与 --dbits"), file=sys.stderr)
            return 2
        ladders = _parse_ladders(args.ladders) if args.ladders else diag.recommended_ladders
        raw = attack_mumtaz_luo(
            N, params["e"], dbits, gbits,
            ladders=ladders, sage_cmd=args.sage, verbose=verbose,
            timeout=args.timeout, reduce_op=args.reduce, bkz_block=args.bkz_block,
            abits=params.get("abits"), bbits=params.get("bbits"),
        )
    else:
        print(C.red("[-] 未知攻击臂: %s" % arm), file=sys.stderr)
        return 2

    elapsed = time.time() - t0
    if raw:
        p, q = raw[0], raw[1]
        if p > q:
            p, q = q, p
        d = raw[2] if len(raw) > 2 else None
        cp = extract_cprsa_params(p, q)
        g_val, a_val, b_val = cp if cp else (None, None, None)
        pt_int = pt_bytes = None
        if params.get("c") is not None and (d is not None or params.get("e") is not None):
            dec = decrypt_rsa(N, params["c"], d=d, e=params.get("e"), p=p, q=q)
            if dec:
                pt_int, pt_bytes, d = dec
        res = AttackResult(
            ok=True, arm=arm, p=p, q=q, d=d, g=g_val, a=a_val, b=b_val,
            plaintext_int=pt_int, plaintext_bytes=pt_bytes, elapsed=elapsed,
        )
    else:
        res = AttackResult(ok=False, arm=arm, elapsed=elapsed)

    if args.json:
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
    else:
        _print_result(res, N)
    return 0 if res.ok else 1


def _cmd_doctor(args):
    print(C.bold(C.cyan("=== cprsa 环境体检 (v%s) ===" % __version__)))
    print("  Python     : %s (%s)" % (sys.version.split()[0], sys.executable))
    print("  平台       : %s" % sys.platform)
    print("  包位置     : %s" % os.path.dirname(os.path.abspath(__file__)))
    env_sage = os.environ.get("CPRSA_SAGE")
    print("  CPRSA_SAGE : %s" % (env_sage if env_sage else "(未设置, 将自动探测)"))
    cmd, src = detect_sage(args.sage, force_reprobe=True)
    if cmd:
        ver = ""
        try:
            p = subprocess.run(cmd + ["--version"], stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=15,
                               encoding="utf-8", errors="replace")
            if p.returncode == 0:
                ver = p.stdout.strip().splitlines()[0] if p.stdout.strip() else ""
        except Exception as exc:
            ver = "版本探测异常: %s" % exc
        print("  SageMath   : %s" % C.green("可用 [%s]" % src))
        print("  启动命令   : %s" % " ".join(cmd))
        if ver:
            print("  Sage 版本  : %s" % ver)
    else:
        print("  SageMath   : %s" % C.yellow("不可用 (%s)" % src))
        print("  说明       : 纯 Python 五臂 (wiener/known_g/known_ab/rho/factor_nm1) 均不受影响;")
        print("               如需 mumtaz_luo 格攻击, 请安装 SageMath 或配置 CPRSA_SAGE")
    return 0


def _find_examples_dir():
    for cand in (
        os.path.join(os.getcwd(), "examples"),
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples"),
    ):
        if os.path.isdir(cand):
            return cand
    return None


def _cmd_bench(args):
    ex_dir = _find_examples_dir()
    if not ex_dir:
        print(C.red("[-] 未找到 examples/ 目录 (可先运行 cprsa gen)"), file=sys.stderr)
        return 2
    files = sorted(glob.glob(os.path.join(ex_dir, "*.json")))
    flt = args.filter or ""
    cmd, src = detect_sage(args.sage)
    print(C.bold(C.cyan("=== cprsa 端到端基准测试 (%s) ===" % ex_dir)))
    print("  SageMath: %s\n" % (C.green(src) if cmd else C.yellow("不可用, 格臂将 SKIP")))
    ok = bad = skip = 0
    for f in files:
        name = os.path.basename(f)
        if flt and flt not in name:
            continue
        with open(f, "r", encoding="utf-8") as fp:
            ex = json.load(fp)
        atk, N, t = ex["attack"], ex["N"], ex["truth"]
        t0 = time.time()
        if atk == "known_g":
            res = attack_known_g(N, t["g"], verbose=False)
        elif atk == "known_ab":
            res = attack_known_ab(N, t["a"], t["b"], verbose=False)
        elif atk == "wiener":
            res = attack_wiener(N, ex["e"], verbose=False)
        elif atk == "rho":
            res = attack_rho(N, timeout_sec=300, verbose=False)
        elif atk == "factor_nm1":
            res = attack_factor_nm1(N, timeout_sec=120, verbose=False)
        elif atk == "mumtaz_luo":
            if not cmd:
                print("  %-24s %-11s %s" % (name, atk, C.yellow("SKIP (无 sage)")))
                skip += 1
                continue
            res = attack_mumtaz_luo(N, ex["e"], ex["dbits"], t["g"].bit_length(),
                                    sage_cmd=args.sage, verbose=False)
        else:
            print("  %-24s %-11s %s" % (name, atk, C.red("UNKNOWN")))
            bad += 1
            continue
        dt = time.time() - t0
        if res and set(res[:2]) == {t["p"], t["q"]}:
            print("  %-24s %-11s %s  (%.2fs)" % (name, atk, C.green("PASS"), dt))
            ok += 1
        else:
            print("  %-24s %-11s %s  (%.2fs)" % (name, atk, C.red("FAIL"), dt))
            bad += 1
    print("\n汇总: PASS=%d  FAIL=%d  SKIP=%d" % (ok, bad, skip))
    return 1 if bad else 0


def _cmd_gen(args):
    from . import gen_examples
    if args.out:
        gen_examples.OUT = os.path.abspath(args.out)
    gen_examples.main()
    return 0


# ==================== 增强交互式启动终端 ====================

def _ask_int(name, optional=False, default=None):
    hint = ""
    if default is not None:
        hint = " [默认 %s]" % default
    elif optional:
        hint = " (回车跳过)"
    while True:
        s = input("  %s%s = " % (name, hint)).strip()
        if not s:
            if default is not None:
                return default
            if optional:
                return None
            print("    必填, 请重新输入")
            continue
        try:
            return parse_int(s)
        except ValueError:
            print("    无法解析为整数 (支持十进制/0x十六进制), 请重输")


def _ask_challenge_block():
    """支持三种输入: 文件路径 / 直接粘贴多行题面 (N=... e=... c=...) / 回车进入逐项引导."""
    print(C.dim("  支持直接输入文件路径(.json/.py/.txt)、粘贴 'N=...' 首行, 或直接回车逐项填写:"))
    first = input("  文件 / 首行参数 / 回车跳过> ").strip()
    if not first:
        return {}
    unquoted = first.strip('"').strip("'")
    if os.path.isfile(unquoted):
        params = load_challenge(unquoted, include_truth=False)
        if not params:
            # examples/*.json 如果不含 e/g, 询问是否演示真值
            print(C.yellow("  [!] 未提取到公开参数"))
        else:
            print(C.green("  [+] 已从文件解析字段: %s" % ", ".join(k for k in params if not k.startswith("_"))))
        return params
    # 多行粘贴模式
    lines = [first]
    if "=" in first or ":" in first or first.startswith("{"):
        print(C.dim("  (继续粘贴其余行, 输入空行结束)"))
        while True:
            ln = input("  > ")
            if not ln.strip():
                break
            lines.append(ln)
        params = parse_challenge_text("\n".join(lines), include_truth=False)
        if params:
            print(C.green("  [+] 已从粘贴内容解析字段: %s" % ", ".join(k for k in params if not k.startswith("_"))))
            return params
    print(C.yellow("  [!] 未识别为文件或赋值文本, 切换为逐项填写"))
    return {}


def _prompt_optional_decrypt(N, res_tuple, e=None, c=None):
    """兼容单臂菜单: 攻击出 (p, q) 后允许补填 e 和 c 并直接解密出明文/flag."""
    if not res_tuple:
        print(C.red("[-] 攻击失败"))
        return False
    p, q = res_tuple[0], res_tuple[1]
    if p > q:
        p, q = q, p
    d = res_tuple[2] if len(res_tuple) > 2 else None
    if c is None:
        c = _ask_int("密文 c (用于解密)", optional=True)
    if c is not None and d is None and e is None:
        e = _ask_int("公钥 e (用于反推 d 解密)", optional=True)
    pt_int = pt_bytes = None
    if c is not None and (d is not None or e is not None):
        dec = decrypt_rsa(N, c, d=d, e=e, p=p, q=q)
        if dec:
            pt_int, pt_bytes, d = dec
    cp = extract_cprsa_params(p, q)
    g_val, a_val, b_val = cp if cp else (None, None, None)
    res = AttackResult(
        ok=True, arm="single", p=p, q=q, d=d, g=g_val, a=a_val, b=b_val,
        plaintext_int=pt_int, plaintext_bytes=pt_bytes, elapsed=0.0,
    )
    return _print_result(res, N)


def _interactive_auto():
    print(C.bold(C.cyan("\n=== [1] 智能全自动攻击 ===")))
    p = _ask_challenge_block()
    N = p.get("N") or _ask_int("N")
    e = p.get("e") if "e" in p else _ask_int("e", optional=True)
    c = p.get("c") if "c" in p else _ask_int("密文 c", optional=True)
    g = p.get("g") if "g" in p else _ask_int("g (已知则填)", optional=True)
    a = p.get("a") if "a" in p else _ask_int("a (已知则填)", optional=True)
    b = p.get("b") if "b" in p else (_ask_int("b (已知则填)", optional=True) if a is not None else None)
    diag = analyze(N, e=e, g=g, a=a, b=b, dbits=p.get("dbits"), gbits=p.get("gbits"))
    _print_diagnosis(diag)
    res = auto_attack(
        N, e=e, c=c, g=g, a=a, b=b,
        dbits=p.get("dbits"), gbits=p.get("gbits"),
        verbose=True,
    )
    _print_result(res, N)


def _interactive_analyze():
    print(C.bold(C.cyan("\n=== [2] 参数指纹诊断 ===")))
    p = _ask_challenge_block()
    N = p.get("N") or _ask_int("N")
    e = p.get("e") if "e" in p else _ask_int("e", optional=True)
    g = p.get("g") if "g" in p else _ask_int("g (已知则填)", optional=True)
    diag = analyze(N, e=e, g=g, a=p.get("a"), b=p.get("b"),
                   dbits=p.get("dbits"), gbits=p.get("gbits"))
    _print_diagnosis(diag)


def _interactive_known_g():
    print(C.bold(C.cyan("\n=== [3] 已知 g (二次 / 边界 / 紧缩 BSGS) ===")))
    N, g = _ask_int("N"), _ask_int("g")
    _prompt_optional_decrypt(N, attack_known_g(N, g))


def _interactive_known_ab():
    print(C.bold(C.cyan("\n=== [4] 已知 a, b (二次方程直解) ===")))
    N, a, b = _ask_int("N"), _ask_int("a"), _ask_int("b")
    _prompt_optional_decrypt(N, attack_known_ab(N, a, b))


def _interactive_wiener():
    print(C.bold(C.cyan("\n=== [5] 小私钥 Wiener 连分数 (纯 Python 毫秒级) ===")))
    N, e = _ask_int("N"), _ask_int("e")
    _prompt_optional_decrypt(N, attack_wiener(N, e), e=e)


def _interactive_lattice():
    print(C.bold(C.cyan("\n=== [6] 小私钥 Mumtaz-Luo 三元格 (SageMath) ===")))
    p = _ask_challenge_block()
    N = p.get("N") or _ask_int("N")
    e = p.get("e") if "e" in p else _ask_int("e")
    diag = analyze(N, e=e, dbits=p.get("dbits"), gbits=p.get("gbits"))
    _print_diagnosis(diag)
    gbits = _ask_int("gbits (g 位数估计)", default=p.get("gbits") or diag.gbits)
    # 按用户最终 gbits 刷新默认 dbits 推荐
    diag2 = analyze(N, e=e, gbits=gbits)
    dbits = _ask_int("dbits (d 位数估计)", default=p.get("dbits") or diag2.ml_64_dbits)
    print(C.dim("  维度参考: (2,0)=27维 秒级 | (3,0)=64维 20-90s (甜点) | (4,0)=125维 20-60min"))
    l_in = input("  阶梯 [回车默认 %s, 输入 deep 含 125 维]> " % (
        " ".join("%d,%d" % x for x in (diag2.recommended_ladders or [(2, 0), (3, 0)]))
    )).strip()
    if l_in.lower() == "deep":
        ladders = list(diag2.recommended_ladders or [(2, 0), (3, 0)])
        if (4, 0) not in ladders:
            ladders.append((4, 0))
    elif l_in:
        ladders = _parse_ladders(l_in.split())
    else:
        ladders = diag2.recommended_ladders or [(2, 0), (3, 0)]
    res = attack_mumtaz_luo(N, e, dbits, gbits, ladders=ladders)
    _prompt_optional_decrypt(N, res, e=e, c=p.get("c"))


def _interactive_rho():
    print(C.bold(C.cyan("\n=== [7] γ→1/2 (Mckee-Pinch Pollard rho) ===")))
    N = _ask_int("N")
    t = _ask_int("超时秒数", default=300)
    _prompt_optional_decrypt(N, attack_rho(N, timeout_sec=t))


def _interactive_nm1():
    print(C.bold(C.cyan("\n=== [8] γ 过小 (分解 (N-1)/2 链 known_g) ===")))
    N = _ask_int("N")
    t = _ask_int("超时秒数", default=120)
    _prompt_optional_decrypt(N, attack_factor_nm1(N, timeout_sec=t))


def _interactive_tools():
    print("\n  [a] 环境体检 (doctor)   [b] 端到端自测 (bench)   [c] 重新生成样例 (gen)")
    sub = input("  选择> ").strip().lower()
    ns = argparse.Namespace(sage=None, filter="", out=None)
    if sub == "a":
        _cmd_doctor(ns)
    elif sub == "b":
        _cmd_bench(ns)
    elif sub == "c":
        _cmd_gen(ns)


def _print_banner():
    cmd, src = detect_sage()
    sage_status = C.green("✓ %s" % src) if cmd else C.yellow("✗ 未检测到 (纯 Python 五臂仍可用)")
    line = "=" * 58
    print("\n" + C.cyan(line))
    print(C.bold("  Common Prime RSA Attack Toolkit  v%s" % __version__))
    print(C.dim("  p = 2ga + 1,  q = 2gb + 1,  gcd(p-1, q-1) = 2g"))
    print("  Python %s  |  SageMath: %s" % (sys.version.split()[0], sage_status))
    print(C.cyan(line))
    print("  [1] %s  -> 粘贴题面/喂文件, 自动诊断并全自动攻击解密" % C.bold("智能全自动攻击 (推荐)"))
    print("  [2] 参数指纹诊断        -> 秒算 γ / 理论与实测边界 / 推荐策略")
    print("  [3] 已知 g              -> 统一二次直解 (a+b<2g) / 紧缩 BSGS")
    print("  [4] 已知 a, b           -> 二次方程毫秒级直解")
    print("  [5] 小私钥 Wiener       -> 纯 Python 毫秒级连分数 (δ < 1/4 - γ/2)")
    print("  [6] 小私钥 Mumtaz-Luo   -> 三元格 LLL/BKZ + GF(p) 求根 (SageMath)")
    print("  [7] γ → 1/2             -> Mckee-Pinch Pollard rho")
    print("  [8] γ 过小              -> 剥小因子 + Brent rho 分解 (N-1)/2")
    print("  [9] 工具箱              -> 环境体检 / 基准自测 / 生成样例")
    print("  [0] 退出")
    print(C.dim("  提示: 命令行也支持 `cprsa auto chal.txt` / `cprsa analyze` / `cprsa doctor`"))


def run_interactive():
    while True:
        _print_banner()
        try:
            ch = input("\n选择> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if ch == "0":
            break
        handlers = {
            "1": _interactive_auto,
            "2": _interactive_analyze,
            "3": _interactive_known_g,
            "4": _interactive_known_ab,
            "5": _interactive_wiener,
            "6": _interactive_lattice,
            "7": _interactive_rho,
            "8": _interactive_nm1,
            "9": _interactive_tools,
        }
        fn = handlers.get(ch)
        if fn:
            try:
                fn()
            except KeyboardInterrupt:
                print(C.yellow("\n[!] 已取消当前操作, 返回主菜单"))
        else:
            print(C.yellow("无效选择, 请输入 0-9"))
    return 0


# ==================== 参数解析 ====================

def _add_common_param_args(p):
    p.add_argument("input", nargs="?", default=None,
                   help="题面文件路径 (.json/.py/.txt) 或 '-' 从标准输入读取")
    p.add_argument("--N", dest="N", default=None, help="模数 N (支持十进制/0x)")
    p.add_argument("--e", default=None, help="公钥指数 e")
    p.add_argument("--c", default=None, help="密文 c (提供则自动解密)")
    p.add_argument("--g", default=None, help="已知共素数 g")
    p.add_argument("--a", default=None, help="已知系数 a")
    p.add_argument("--b", default=None, help="已知系数 b")
    p.add_argument("--dbits", default=None, help="私钥 d 位宽估计")
    p.add_argument("--gbits", default=None, help="共素数 g 位宽估计")
    p.add_argument("--abits", default=None, help="非平衡素数时 a 的位宽")
    p.add_argument("--bbits", default=None, help="非平衡素数时 b 的位宽")
    p.add_argument("--sage", default=None, help="指定 sage 命令 (默认自动探测含 WSL)")
    p.add_argument("--with-truth", action="store_true",
                   help="解析 examples/*.json 时一并读取 truth 中的 g/a/b (仅演示/测试用)")
    p.add_argument("--json", action="store_true", help="以 JSON 格式输出结果")


def build_parser():
    ap = argparse.ArgumentParser(
        prog="cprsa",
        description="Common Prime RSA Attack Toolkit —— 现代 CLI 与交互式共素数 RSA 攻击工具箱",
        epilog="无子命令直接运行 `cprsa` 或 `python cprsa.py` 将启动增强交互式菜单.",
    )
    ap.add_argument("-V", "--version", action="version", version="cprsa %s" % __version__)
    ap.add_argument("-i", "--interactive", action="store_true", help="启动交互式菜单")
    sub = ap.add_subparsers(dest="cmd")

    p_auto = sub.add_parser("auto", help="自动诊断参数并按成本由低到高全自动攻击 + 解密")
    _add_common_param_args(p_auto)
    p_auto.add_argument("--ladders", nargs="+", default=None, help="指定格阶梯, 如 2,0 3,0 4,0")
    p_auto.add_argument("--deep", action="store_true", help="格攻击启用深度 125 维 (4,0) 阶梯")
    p_auto.add_argument("--no-lattice", action="store_true", help="跳过 SageMath 格攻击臂")
    p_auto.add_argument("--fast", action="store_true", help="仅跑快速臂, 跳过耗时的 factor_nm1 与 rho")
    p_auto.add_argument("--timeout", type=float, default=300, help="单臂超时秒数 (默认 300)")
    p_auto.add_argument("--reduce", default="LLL", choices=("LLL", "BKZ"), help="格归约算法")
    p_auto.add_argument("--bkz-block", type=int, default=20, help="BKZ 块大小 (默认 20)")
    p_auto.set_defaults(func=_cmd_auto)

    p_ana = sub.add_parser("analyze", aliases=["info"], help="秒级参数指纹诊断与边界评估 (不跑耗时攻击)")
    _add_common_param_args(p_ana)
    p_ana.set_defaults(func=_cmd_analyze)

    p_atk = sub.add_parser("attack", help="直接调用指定单臂攻击")
    p_atk.add_argument("arm", choices=("wiener", "known_g", "known_ab", "mumtaz_luo", "rho", "factor_nm1"),
                       help="要调用的攻击臂名称")
    _add_common_param_args(p_atk)
    p_atk.add_argument("--cbits", type=int, default=None, help="known_g BSGS 显式 cbits 覆盖")
    p_atk.add_argument("--ladders", nargs="+", default=None, help="mumtaz_luo 格阶梯, 如 2,0 3,0")
    p_atk.add_argument("--timeout", type=float, default=None, help="超时秒数")
    p_atk.add_argument("--reduce", default="LLL", choices=("LLL", "BKZ"), help="格归约算法")
    p_atk.add_argument("--bkz-block", type=int, default=20, help="BKZ 块大小")
    p_atk.set_defaults(func=_cmd_attack)

    p_doc = sub.add_parser("doctor", help="环境体检: 检测 Python、原生 Sage 与 WSL SageMath")
    p_doc.add_argument("--sage", default=None, help="测试指定 sage 命令")
    p_doc.set_defaults(func=_cmd_doctor)

    p_bench = sub.add_parser("bench", help="对 examples/*.json 运行端到端基准测试")
    p_bench.add_argument("--filter", default="", help="仅跑文件名包含该子串的样例")
    p_bench.add_argument("--sage", default=None, help="指定 sage 命令")
    p_bench.set_defaults(func=_cmd_bench)

    p_gen = sub.add_parser("gen", help="生成各场景测试样例 -> ./examples/")
    p_gen.add_argument("--out", default=None, help="输出目录 (默认 ./examples)")
    p_gen.set_defaults(func=_cmd_gen)

    p_menu = sub.add_parser("menu", help="启动交互式菜单")
    p_menu.set_defaults(func=lambda _a: run_interactive())

    return ap


def main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.interactive or args.cmd is None:
        return run_interactive()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
