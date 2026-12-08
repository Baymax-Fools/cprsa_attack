# -*- coding: utf-8 -*-
"""生成各攻击场景的测试实例 -> examples/*.json (含真值, 供 test_all.py 与手工验证)"""
import json
import math
import os
import random
from math import gcd

from .common import is_probable_prime, n_random_bits, bytes_to_int

OUT = os.path.join(os.getcwd(), "examples")  # 输出到当前目录下 (库化后不再锚定仓库根)


def gen_cp_rsa(nbits, gamma):
    """按博客生成算法产生 (g,a,b,p,q,N), 保证 h=2gab+a+b 素且 gcd(a,b)=1.
    策略: b 抽样设上限(小空间则全枚举), 耗尽换 a; a 累试 200 个换 g.
    验收 N 位数 >= nbits-1 (差 1 bit 对攻击等价)."""
    gbits = int(nbits * gamma)
    abits = int((0.5 - gamma) * nbits)
    b_cap = 5000                       # 每个 (g,a) 下 b 的抽样上限
    b_enum = (1 << abits) <= 64        # b 取值空间过小 -> 直接全枚举
    a_tried = 0
    while True:  # g
        while True:
            g = n_random_bits(gbits)
            # 存在性: a,b 都取最大时 p*q 才能达 nbits-1 位, 否则换 g
            if (2 * g * ((1 << abits) - 1) + 1) ** 2 < 1 << (nbits - 2):
                continue
            if is_probable_prime(g):
                break
        a_tried = 0
        while a_tried < 200:  # a: 耗尽即换; 满 200 个换 g
            a_tried += 1
            a = n_random_bits(abits)
            p = 2 * g * a + 1
            if not is_probable_prime(p):
                continue
            # 可行性: b 取最大时 p*q 也须达 nbits-1 位, 否则换 a
            if p * (2 * g * ((1 << abits) - 1) + 1) < 1 << (nbits - 2):
                continue
            it = range((1 << (abits - 1)), 1 << abits) if b_enum else (
                n_random_bits(abits) for _ in range(b_cap))
            for b in it:
                q = 2 * g * b + 1
                h = 2 * g * a * b + a + b
                if not (is_probable_prime(q) and is_probable_prime(h) and gcd(a, b) == 1):
                    continue
                N = p * q
                if N.bit_length() >= nbits - 1:
                    return {"g": g, "a": a, "b": b, "p": p, "q": q, "N": N, "h": h}


def make_example(name, nbits, gamma, dbits=None, note=""):
    t = gen_cp_rsa(nbits, gamma)
    ex = {"scenario": name, "nbits": t["N"].bit_length(), "gamma": gamma,
          "N": t["N"], "truth": {k: t[k] for k in ("g", "a", "b", "p", "q", "h")},
          "note": note}
    if dbits:
        lam = 2 * t["g"] * t["a"] * t["b"]
        while True:
            d = n_random_bits(dbits) | 1
            if gcd(d, lam) == 1:
                break
        e = pow(d, -1, lam)
        m = bytes_to_int(b"flag{common_prime_rsa}")
        ex.update({"e": e, "dbits": dbits,
                   "c": pow(m, e, t["N"]), "truth_d": d})
    return ex


SPECS = [
    # (文件名, 攻击臂, nbits, gamma, dbits, 说明)
    ("ex_known_g_big",   "known_g",     512, 0.35, None, "g=179bit > a+b (~158bit) -> 二次分支"),
    ("ex_known_g_bsgs",  "known_g",     512, 0.23, None, "γ<1/4, c≈21bit -> 紧缩 BSGS 分支"),
    ("ex_known_ab",      "known_ab",    512, 0.30, None, "已知 a,b 解二次方程"),
    ("ex_wiener",        "wiener",     1024, 0.10,  180, "γ=0.10, d=180bit < 1/4-γ/2 -> 纯 Python Wiener 秒解"),
    ("ex_rho",           "rho",         256, 0.48, None, "γ→1/2, rho 预期 ~2^3 步"),
    ("ex_small_gamma",   "factor_nm1",  130, 0.15, None, "g=19bit 小因子, 分解 N-1 后链 BSGS"),
    ("ex_lattice",       "mumtaz_luo", 1024, 0.40,  150, "d=150bit, 27 维格可解 (需 Sage)"),
]


def main():
    os.makedirs(OUT, exist_ok=True)
    for fname, arm, nbits, gamma, dbits, note in SPECS:
        print("[*] 生成 %s (%s, nbits=%d γ=%.2f) ..." % (fname, arm, nbits, gamma))
        ex = make_example(fname, nbits, gamma, dbits, note)
        ex["attack"] = arm
        with open(os.path.join(OUT, fname + ".json"), "w") as fp:
            json.dump(ex, fp, indent=1)
        print("    N = %d" % ex["N"])
    print("[+] 全部写入 %s" % OUT)


if __name__ == "__main__":
    main()
