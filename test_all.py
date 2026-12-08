# -*- coding: utf-8 -*-
"""端到端自测 + 关键边界回归测试.
用法:
  python test_all.py             # 跑全部 examples/*.json + 单元测试
  python test_all.py ex_lattice  # 按子串过滤 examples 用例 (跳过单元测试)
"""
import glob
import json
import math
import os
import random
import sys
import time

from cprsa import (
    analyze,
    attack_factor_nm1,
    attack_known_ab,
    attack_known_g,
    attack_mumtaz_luo,
    attack_rho,
    attack_wiener,
    auto_attack,
    bytes_to_int,
    decrypt_rsa,
    is_probable_prime,
    n_random_bits,
    parse_challenge_text,
    sage_available,
    zheng_delta_bound,
)
from cprsa.mumtaz_luo import _to_wsl_path


def run_one(ex):
    atk, N, t = ex["attack"], ex["N"], ex["truth"]
    if atk == "known_g":
        return attack_known_g(N, t["g"], verbose=False)
    if atk == "known_ab":
        return attack_known_ab(N, t["a"], t["b"], verbose=False)
    if atk == "wiener":
        res = attack_wiener(N, ex["e"], verbose=False)
        return res[:2] if res else None
    if atk == "rho":
        return attack_rho(N, timeout_sec=300, verbose=False)
    if atk == "factor_nm1":
        return attack_factor_nm1(N, timeout_sec=120, verbose=False)
    if atk == "mumtaz_luo":
        if not sage_available():
            return "SKIP"
        res = attack_mumtaz_luo(N, ex["e"], ex["dbits"],
                                t["g"].bit_length(), verbose=False)
        return res[:2] if res else None
    raise ValueError("unknown attack " + atk)


def _gen_balanced_pair(gbits, abits, odd_ab=False, g_lt_apb_lt_2g=False):
    """快速确定性生成测试用 (g, a, b, p, q, N)."""
    while True:
        g = n_random_bits(gbits) | 1
        if not is_probable_prime(g):
            continue
        for _ in range(400):
            if g_lt_apb_lt_2g:
                # 强制 g < a + b < 2g (即旧版 known_g 必败的 c=0 区间!)
                a = random.randrange(int(g * 0.55), int(g * 0.90))
                b = random.randrange(int(g * 0.55), int(g * 0.90))
            else:
                a = n_random_bits(abits)
                b = n_random_bits(abits)
            if odd_ab:
                a |= 1
                b |= 1
            if a == b or math.gcd(a, b) != 1:
                continue
            if g_lt_apb_lt_2g and not (g < a + b < 2 * g):
                continue
            p, q = 2 * g * a + 1, 2 * g * b + 1
            if is_probable_prime(p) and is_probable_prime(q):
                return g, a, b, p, q, p * q


def run_unit_regressions():
    """针对本轮修复的核心 Bug 与新增功能做回归断言."""
    checks = []

    def check(name, fn):
        t0 = time.time()
        try:
            fn()
            print("  [UNIT PASS] %-36s (%.3fs)" % (name, time.time() - t0))
            checks.append(True)
        except Exception as exc:
            print("  [UNIT FAIL] %-36s %r" % (name, exc))
            checks.append(False)

    # 1. known_g: g < a+b < 2g (c=0 区间, 旧版必败)
    def t_known_g_c0():
        random.seed(20261208)
        g, a, b, p, q, N = _gen_balanced_pair(128, 128, g_lt_apb_lt_2g=True)
        assert g < a + b < 2 * g
        res = attack_known_g(N, g, verbose=False)
        assert res and set(res) == {p, q}, "expected (%d, %d), got %r" % (p, q, res)

    # 2. wiener: γ=0.10, δ=0.18 (远超 Mumtaz-Luo 理论界, 纯 Python 毫秒解)
    def t_wiener_small_gamma():
        random.seed(20261209)
        g, a, b, p, q, N = _gen_balanced_pair(100, 412)
        lam = 2 * g * a * b
        while True:
            d = n_random_bits(180) | 1
            if math.gcd(d, lam) == 1:
                break
        e = pow(d, -1, lam)
        m = bytes_to_int(b"flag{wiener_cprsa_fast}")
        c = pow(m, e, N)
        res = auto_attack(N, e=e, c=c, allow_lattice=False, allow_slow=False, verbose=False)
        assert res.ok and res.arm == "wiener"
        assert {res.p, res.q} == {p, q} and res.d == d
        assert res.plaintext_bytes == b"flag{wiener_cprsa_fast}"

    # 3. factor_nm1: a, b 双奇 (h 为偶数) 不再因 2*h' 素数残片空跑 80 秒
    def t_factor_nm1_oddodd():
        random.seed(20261210)
        g, a, b, p, q, N = _gen_balanced_pair(20, 46, odd_ab=True)
        assert ((N - 1) // 2) % 2 == 0
        t0 = time.time()
        res = attack_factor_nm1(N, timeout_sec=15, verbose=False)
        dt = time.time() - t0
        assert res and set(res) == {p, q}, "oddodd factor_nm1 failed"
        assert dt < 10.0, "oddodd took too long: %.2fs" % dt

    # 4. analyze & zheng_delta_bound 连续性 + 避免把 e=65537 误判为 γ=0.98
    def t_analyze_and_bounds():
        assert abs(zheng_delta_bound(0.3) - 0.2) < 1e-9
        assert abs(zheng_delta_bound(0.300001) - 0.2) < 1e-5
        assert zheng_delta_bound(0.0) > 0.09
        fake_N = (1 << 1023) + 1234567
        d_small_e = analyze(fake_N, e=65537)
        assert d_small_e.e_fingerprint == "small_public_e"
        assert d_small_e.gamma is None
        d_cprsa = analyze(fake_N, e=(1 << 612) + 17)
        assert d_cprsa.e_fingerprint == "common_prime_small_d"
        assert 0.39 <= d_cprsa.gamma <= 0.41
        assert 235 <= d_cprsa.ml_theory_dbits <= 245

    # 5. parse_challenge_text + decrypt_rsa + _to_wsl_path
    def t_parsers_and_paths():
        txt = """
        # CTF challenge
        N = 0x1234_5678
        e = 65537L
        ct = 42,
        """
        p = parse_challenge_text(txt)
        assert p == {"N": 0x12345678, "e": 65537, "c": 42}
        assert _to_wsl_path(r"F:\project\cprsa_attack\cprsa\mumtaz_luo.sage") == \
               "/mnt/f/project/cprsa_attack/cprsa/mumtaz_luo.sage"
        assert _to_wsl_path(r"\\wsl.localhost\Arch\home\arch_baymax\test.json") == \
               "/home/arch_baymax/test.json"
        # 纯 stdlib decrypt_rsa
        m_int, m_bytes, d_used = decrypt_rsa(3233, pow(65, 17, 3233), e=17, p=61, q=53)
        assert m_int == 65 and m_bytes == b"A" and d_used > 0

    check("known_g_c0 (g < a+b < 2g)", t_known_g_c0)
    check("wiener_small_gamma + auto_attack", t_wiener_small_gamma)
    check("factor_nm1_oddodd (no prime stall)", t_factor_nm1_oddodd)
    check("analyze & zheng_delta_bound", t_analyze_and_bounds)
    check("parse_challenge & wsl_path & decrypt", t_parsers_and_paths)
    return all(checks), sum(checks), len(checks) - sum(checks)


def main():
    flt = sys.argv[1] if len(sys.argv) > 1 else ""
    files = sorted(glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                          "examples", "*.json")))
    ok = bad = skip = 0
    for f in files:
        name = os.path.basename(f)
        if flt and flt not in name:
            continue
        with open(f, "r", encoding="utf-8") as fp:
            ex = json.load(fp)
        t = ex["truth"]
        t0 = time.time()
        print("==> %s (%s)" % (name, ex["attack"]))
        res = run_one(ex)
        dt = time.time() - t0
        if res == "SKIP":
            print("    SKIP (无 sage)")
            skip += 1
            continue
        if res and set(res[:2]) == {t["p"], t["q"]}:
            print("    PASS (%.2fs)" % dt)
            ok += 1
        else:
            print("    FAIL (%.2fs)  got=%r" % (dt, res))
            bad += 1

    if not flt:
        print("\n==> 单元测试与回归检查")
        _, u_ok, u_bad = run_unit_regressions()
        ok += u_ok
        bad += u_bad

    print("\n汇总: PASS=%d FAIL=%d SKIP=%d" % (ok, bad, skip))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
