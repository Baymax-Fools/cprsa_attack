# -*- coding: utf-8 -*-
"""
场景: γ 过小 (博客 §3.4), N - 1 = 2g·h, g 是 (N-1)/2 的小因子
策略:
  1. 预先一次性剥净 M = (N-1)/2 的所有 <=1000 小素因子 (避免把含小因子的合数
     残片反复丢进 Pollard rho, 也彻底杜绝剥掉小因子后对大素数空跑 rho 的卡死!).
  2. 对剩余合数用 Brent 变体 + 批量 gcd + 随机常数 c 的 Pollard rho 迭代分解,
     尽力收集素因子候选 g (速度较旧版无批量 Floyd 提升 5~10x).
  3. 过滤掉不可能的候选 (g <= 2 或 4g^2 >= N), 逐个链入 known_g 验证.
"""
import math
import random
import time
from .common import _TRIAL, is_probable_prime
from .known_g import attack_known_g


def _rho_brent(M, deadline):
    """Brent 变体 Pollard rho (批量 gcd + 随机偏移 c), 找 M 的非平凡因子."""
    if M < 4 or is_probable_prime(M):
        return None
    if (M & 1) == 0:
        return 2
    batch = 128
    while time.time() < deadline:
        c = random.randrange(1, M)
        y = random.randrange(1, M)
        r = 1
        q = 1
        g = 1
        x = ys = y
        while g == 1:
            if time.time() > deadline:
                return None
            x = y
            for i in range(r):
                y = (y * y + c) % M
                if (i & 0x3FF) == 0x3FF and time.time() > deadline:
                    return None
            k = 0
            while k < r and g == 1:
                if time.time() > deadline:
                    return None
                ys = y
                steps = min(batch, r - k)
                for _ in range(steps):
                    y = (y * y + c) % M
                    diff = x - y
                    q = q * (-diff if diff < 0 else diff) % M
                g = math.gcd(q, M)
                k += steps
            r <<= 1
        if g == M:
            g = 1
            while g == 1:
                ys = (ys * ys + c) % M
                diff = x - ys
                g = math.gcd(-diff if diff < 0 else diff, M)
        if 1 < g < M:
            return g
    return None


def _prime_factors(M, deadline, max_cands=12):
    """预先剥净小素因子后, 用 Brent rho 尽力收集 M 的素因子 (不保证完全分解)."""
    facs = set()
    # 一次性剥掉所有 <= 1000 的小素数幂, 彻底避免后续栈中残留 2*big_prime 触发空跑!
    for p in _TRIAL:
        if p * p > M:
            break
        if M % p == 0:
            if p > 2:
                facs.add(p)
            while M % p == 0:
                M //= p
    if M == 1:
        return sorted(facs)

    stack = [M]
    while stack and len(facs) < max_cands and time.time() < deadline:
        m = stack.pop()
        if m <= 1:
            continue
        if is_probable_prime(m):
            facs.add(m)
            continue
        d = None
        for _ in range(2):
            rem = deadline - time.time()
            if rem <= 0:
                break
            d = _rho_brent(m, time.time() + min(rem, 30.0))
            if d is not None and 1 < d < m:
                break
        if d is None or d <= 1 or d >= m:
            facs.add(m)  # 期限内拆不动, 留作参考
            continue
        stack.append(d)
        stack.append(m // d)
    return sorted(facs)


def attack_factor_nm1(N, timeout_sec=120, verbose=True):
    """入口: 分解 (N-1)/2 收集候选 g -> 逐个链到 known_g. 成功返回 (p, q)."""
    N = int(N)
    if N < 5 or (N & 1) == 0:
        return None
    M = (N - 1) // 2
    if verbose:
        print("[*] factor_nm1: 对 (N-1)/2 (%d bit) 剥小素数+Brent rho, 上限 %ds"
              % (M.bit_length(), timeout_sec))
    facs = _prime_factors(M, time.time() + timeout_sec)
    # 合理候选: g 为奇素数且 4*g^2 < N (因 N = (2ga+1)(2gb+1) > 4g^2)
    valid = [g for g in facs if g > 2 and 4 * g * g < N and is_probable_prime(g)]
    if verbose:
        print("[*] factor_nm1: 收集到 %d 个因子, 有效素候选 g (%d 个): %s"
              % (len(facs), len(valid),
                 ", ".join("%d(%db)" % (g, g.bit_length()) for g in valid) or "无"))
    # 从较大候选优先尝试: 若命中 γ>1/4 候选可毫秒直解, 极小伪因子也会被 known_g 瞬间跳过
    for g in reversed(valid):
        if verbose:
            print("[*] factor_nm1: 尝试 g = %d (%d bit), 转入 known_g ..."
                  % (g, g.bit_length()))
        res = attack_known_g(N, g, verbose=verbose)
        if res:
            return res
        if verbose:
            print("[-] factor_nm1: g = %d 未成功, 换下一个候选" % g)
    if verbose:
        print("[-] factor_nm1: 纯 Python 收集的候选都未成功; 可用外部工具分解 M=(N-1)/2:")
        print('    yafu:  yafu "factor(%d)"' % M)
        print("    ecm:   echo %d | ecm -c 999 1000000" % M)
        print("    拿到任一因子 g 后运行: cprsa attack known_g --N <N> --g <g>")
    return None


if __name__ == "__main__":
    import json, sys
    with open(sys.argv[1] if len(sys.argv) > 1 else "examples/ex_small_gamma.json", "r", encoding="utf-8") as fp:
        ex = json.load(fp)
    print(attack_factor_nm1(ex["N"]))
