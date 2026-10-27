# -*- coding: utf-8 -*-
"""
场景: γ 过小 (博客 §3.4), N - 1 = 2gh, g 是 (N-1)/2 的小因子
先试除 + 标准 Pollard rho 找出 g (γ≈0.10 时 30~100bit, 外部工具
yafu/ECM 更快), 得到 g 后自动转入 known_g 攻击完成分解.
注意: γ<1/4 时 known_g 的 BSGS 分支要求 γ≈1/4 才可行,
若卡在此处说明该实例只能走小私钥格攻击等其他臂.
"""
import math
import random
import time
from known_g import attack_known_g


def _rho_factor(M, timeout_sec):
    """标准 rho (f=x^2+1) 找 M 的一个非平凡因子."""
    deadline = time.time() + timeout_sec
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251):
        if M % p == 0:
            return p
    while time.time() < deadline:
        x = random.randrange(2, M)
        y, d = x, 1
        while d == 1:
            x = (x * x + 1) % M
            y = (y * y + 1) % M
            y = (y * y + 1) % M
            d = math.gcd(abs(x - y), M)
        if d != M:
            return d
    return None


def attack_factor_nm1(N, timeout_sec=120, verbose=True):
    """入口: 分解 (N-1)/2 找 g -> 链到 known_g. 成功返回 (p,q)."""
    N = int(N)
    M = (N - 1) // 2
    if verbose:
        print("[*] factor_nm1: 对 (N-1)/2 (%d bit) 做试除+rho, 上限 %ds"
              % (M.bit_length(), timeout_sec))
    d = _rho_factor(M, timeout_sec)
    if d is None:
        if verbose:
            print("[-] factor_nm1: 纯 Python 找不到因子; 请用外部工具分解 M=(N-1)/2:")
            print('    yafu:  yafu "factor(%d)"' % M)
            print("    ecm:   echo %d | ecm -c 999 1000000" % M)
            print("    拿到任一因子 g 后运行: python cprsa.py -> 菜单[1] 已知 g")
        return None
    # M = g*h, 取小的那个作为候选 g
    from common import is_probable_prime
    cands = [d, M // d]
    for g in sorted(cands):
        if (N - 1) % (2 * g) == 0 and is_probable_prime(g):
            if verbose:
                print("[+] factor_nm1: g = %d (%d bit), 转入 known_g ..." % (g, g.bit_length()))
            return attack_known_g(N, g, verbose=verbose)
    if verbose:
        print("[-] factor_nm1: 找到的因子不是 g")
    return None


if __name__ == "__main__":
    import json, sys
    ex = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "examples/ex_small_gamma.json"))
    print(attack_factor_nm1(ex["N"]))
