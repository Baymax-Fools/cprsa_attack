# -*- coding: utf-8 -*-
"""
场景: 已知 g (博客 §3.3) —— 按分支自动选择
  分支1  g > a+b (⟺ γ>1/4):   M=(N-1)/(2g), c=a+b=M mod g,
          解 2g·a^2 - 2gc·a + (M-c) = 0, 秒级
  边界   g = a+b:             解 2a^2 - 2g·a + (N-1)/(2g^2) - 1 = 0
  分支2  g < a+b (γ<1/4):     (N-1)/(2g) = 2gu + v, a+b = v+2gc, ab = u-c,
          y = x^(2g) 满足 y^u ≡ y^c (mod N), BSGS 求 c, O(N^(1/4-γ));
          c ≈ N^(1/2-2γ) (估计值随 a,b,g 的区间内位置浮动) ⇒ 搜索 cbits±2 位
"""
import math
import random
from common import solve_quadratic, finish


def bsgs_range(y, Y, lo, hi, N):
    """纯 Python BSGS: 求 c ∈ [lo,hi] 使 y^c ≡ Y (mod N).
    哈希键截断到低 128 位省内存, 命中后二次验证."""
    n = hi - lo + 1
    m = int(math.isqrt(n)) + 1
    yinv = pow(y, -1, N)
    table = {}
    cur = Y
    for j in range(m):
        key = cur & ((1 << 128) - 1)
        if key not in table:
            table[key] = j
        cur = cur * yinv % N
    step = pow(y, m, N)
    acc = pow(y, lo, N)
    for i in range(m + 1):
        key = acc & ((1 << 128) - 1)
        if key in table:
            c = lo + i * m + table[key]
            if c <= hi and pow(y, c, N) == Y:
                return c
        acc = acc * step % N
    return None


def _bsgs_branch(N, g, M, cbits=None, attempts=3, verbose=True):
    nbits = N.bit_length()
    gamma = g.bit_length() / nbits
    if cbits is None:
        cbits = max(1, math.ceil(nbits * (0.5 - 2 * gamma)))
    if cbits > 44:
        if verbose:
            print("[-] known_g: c≈N^%.2f 约 %d bit, BSGS 需 ~2^%d 步/内存, 纯 Python 放弃"
                  % (0.5 - 2 * gamma, cbits, cbits // 2 + 2))
            print("    (γ<1/4 且偏离 1/4 时已知 g 仍难以完成分解; 可改用小私钥格攻击臂)")
        return None
    lo, hi = 1 << max(0, cbits - 2), 1 << (cbits + 2)  # 博客: c 估计 ±2 位
    u, v = M // (2 * g), M % (2 * g)
    if verbose:
        print("[*] known_g: BSGS 分支, cbits=%d (搜索 [%d, %d]), u=%d v=%d" % (cbits, lo, hi, u, v))
    for _ in range(attempts):
        x = random.randrange(2, N)
        if math.gcd(x, N) not in (1,):
            gg = math.gcd(x, N)
            return gg, N // gg
        y = pow(x, 2 * g, N)
        Y = pow(y, u, N)
        c = bsgs_range(y, Y, lo, hi, N)
        if c is not None:
            if verbose:
                print("[+] known_g: c =", c)
            ab, apb = u - c, v + 2 * g * c
            for a in solve_quadratic(1, -apb, ab):
                r = finish(N, g, a, apb - a)
                if r:
                    return r
    return None


def attack_known_g(N, g, cbits=None, verbose=True):
    """入口: 自动试 分支1(二次) -> 边界(g=a+b) -> 分支2(BSGS). 成功返回 (p,q)."""
    N, g = int(N), int(g)
    if (N - 1) % (2 * g):
        if verbose:
            print("[-] known_g: (N-1) %% (2g) != 0, g 不是共因子")
        return None
    M = (N - 1) // (2 * g)
    # 分支1: g > a+b
    c = M % g
    for a in solve_quadratic(2 * g, -2 * g * c, M - c):
        r = finish(N, g, a, c - a)
        if r:
            if verbose:
                print("[+] known_g: 二次分支 (g>a+b), a+b = %d" % c)
            return r
    # 边界: g == a+b
    if (N - 1) % (2 * g * g) == 0:
        for a in solve_quadratic(2, -2 * g, (N - 1) // (2 * g * g) - 1):
            r = finish(N, g, a, g - a)
            if r:
                if verbose:
                    print("[+] known_g: 边界分支 (g=a+b)")
                return r
    # 分支2: g < a+b, BSGS
    return _bsgs_branch(N, g, M, cbits=cbits, verbose=verbose)


if __name__ == "__main__":
    import json, sys
    ex = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "examples/ex_known_g_big.json"))
    print(attack_known_g(ex["N"], ex["truth"]["g"]))
