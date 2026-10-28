# -*- coding: utf-8 -*-
"""
场景: γ 过小 (博客 §3.4), N - 1 = 2g·h, g 是 (N-1)/2 的小因子
策略: 对 M=(N-1)/2 剥小素数幂 + 迭代 Pollard rho, 尽力收集 M 的素因子,
把每个素因子依次作为候选 g 链入 known_g (错误候选会在 known_g 内部
快速失败, 例如 c 位数过大直接放弃), 首个成功者即完成分解.
注意: γ<1/4 时 known_g 的 BSGS 分支要求 γ≈1/4 才可行,
若所有候选都卡在此处, 说明该实例只能走小私钥格攻击等其他臂
(大 N 下可用外部工具 yafu/ECM 先分解 M 再手动喂 g).
"""
import math
import random
import time
from known_g import attack_known_g

_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
                 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113,
                 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181,
                 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251)


def _rho_one(M, deadline):
    """标准 rho (f=x^2+1) 找 M 的一个非平凡因子, 找不到返回 None.

    先把小素数的幂次从 M 中剥掉(而不是直接返回小素数本身):
    当 a,b 均为奇数时 h=2gab+a+b 为偶数, M=(N-1)/2=g*h 含因子 2,
    若在此直接 return 2, 上层会把 g=2 误当候选链入 known_g 导致必然失败.
    """
    for p in _SMALL_PRIMES:
        while M % p == 0:
            M //= p
        if M == 1:
            return None
    while time.time() < deadline:
        x = random.randrange(2, M)
        y, d = x, 1
        i = 0
        while d == 1:
            x = (x * x + 1) % M
            y = (y * y + 1) % M
            y = (y * y + 1) % M
            d = math.gcd(abs(x - y), M)
            i += 1
            # 内层循环也必须响应 deadline, 否则两个大素因子之积
            # 会让单次尝试远超预算 (sqrt(p) 步无法中途感知超时)
            if (i & 0x3FFFF) == 0 and time.time() > deadline:
                return None
        if d != M:
            return d
    return None


def _prime_factors(M, deadline, max_cands=8):
    """尽力收集 M 的素因子列表(不保证完全分解).

    拆不动的剩余部分整体作为一个候选(known_g 会验证真伪).
    """
    from common import is_probable_prime
    facs = []
    stack = [M]
    while stack and len(facs) < max_cands and time.time() < deadline:
        m = stack.pop()
        if m == 1:
            continue
        if is_probable_prime(m):
            facs.append(m)
            continue
        d = None
        # rho 找 d==M 或超时都与其内部随机状态有关, 对同一片段重试一次
        for attempt in range(2):
            d = _rho_one(m, min(deadline, time.time() + 40))
            if d is not None and d != m:
                break
        if d is None or d == m:
            facs.append(m)  # 期限内拆不动, 整体当候选
            continue
        stack.extend((d, m // d))
    return facs


def attack_factor_nm1(N, timeout_sec=120, verbose=True):
    """入口: 分解 (N-1)/2 收集候选 g -> 逐个链到 known_g. 成功返回 (p,q)."""
    N = int(N)
    M = (N - 1) // 2
    if verbose:
        print("[*] factor_nm1: 对 (N-1)/2 (%d bit) 剥小素数+迭代 rho, 上限 %ds"
              % (M.bit_length(), timeout_sec))
    facs = _prime_factors(M, time.time() + timeout_sec)
    if verbose:
        print("[*] factor_nm1: 得到 %d 个候选 g: %s"
              % (len(facs), ", ".join(str(f) for f in sorted(facs))))
    from common import is_probable_prime
    for g in sorted(facs):
        if g <= 2 or g * g > N or not is_probable_prime(g):
            continue
        if verbose:
            print("[*] factor_nm1: 尝试 g = %d (%d bit), 转入 known_g ..."
                  % (g, g.bit_length()))
        res = attack_known_g(N, g, verbose=verbose)
        if res:
            return res
        if verbose:
            print("[-] factor_nm1: g = %d 未成功, 换下一个候选" % g)
    if verbose:
        print("[-] factor_nm1: 纯 Python 收集的候选都未成功; 请用外部工具分解 M=(N-1)/2:")
        print('    yafu:  yafu "factor(%d)"' % M)
        print("    ecm:   echo %d | ecm -c 999 1000000" % M)
        print("    拿到任一因子 g 后运行: python cprsa.py -> 菜单[1] 已知 g")
    return None


if __name__ == "__main__":
    import json, sys
    ex = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "examples/ex_small_gamma.json"))
    print(attack_factor_nm1(ex["N"]))
