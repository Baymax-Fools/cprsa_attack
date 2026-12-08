# -*- coding: utf-8 -*-
"""
场景: 已知 g (博客 §3.3) —— 统一多项式分支 + 精确下界紧缩 BSGS
  M = (N-1)/(2g) = 2gab + a + b = 2gu + v   (0 <= v < 2g)
  => a + b = v + 2gc,  ab = u - c  (c >= 0)

  分支1  a + b < 2g (统一覆盖 g > a+b, g = a+b, 及旧版遗漏的 g < a+b < 2g!):
         此时 c = 0, 直接解 x^2 - v·x + u = 0, 多项式时间 O(log N) 秒级.
  分支2  a + b >= 2g (即 c >= 1, 对应 γ < 1/4):
         由 p + q >= 2*isqrt(N) + 2 导出精确下界 c_min = ceil((ceil(isqrt(N)/g) - v) / (2g)).
         对同位宽素数 (q/p <= 2), a+b <= (3/(2*sqrt(2))) * 2*sqrt(ab) < 1.061 * sqrt(N)/g,
         因此 c 必落在 [c_min, 1.065 * c_min] 极窄窗口内 (区间缩窄 ~100x, BSGS 提速/省内存 ~10x!).
         再以渐进扩壳兼容非平衡素数 (q/p <= 4), 避免无意义重复搜索.
"""
import math
import random
from .common import solve_quadratic, finish

_KEY_MASK = (1 << 64) - 1  # 64-bit 截断键: 省内存 ~30%, m=2^22 时碰撞概率 < 2^-20


def _try_c(N, g, u, v, c):
    """验证给定 c 是否还原出有效分解 (p, q)."""
    ab = u - c
    if ab <= 0:
        return None
    apb = v + 2 * g * c
    for a in solve_quadratic(1, -apb, ab):
        r = finish(N, g, a, apb - a)
        if r:
            return r
    return None


def bsgs_range(y, Y, lo, hi, N, check=None):
    """纯 Python BSGS: 求 c ∈ [lo, hi] 使 y^c ≡ Y (mod N).
    哈希键截断到低 64 位省内存, 命中后精确验证 pow(y, c, N) == Y 与可选 check(c)."""
    if hi < lo:
        return None
    n = hi - lo + 1
    m = math.isqrt(n) + 1
    try:
        yinv = pow(y, -1, N)
    except ValueError:
        return None
    table = {}
    cur = Y
    mask = _KEY_MASK
    for j in range(m):
        key = cur & mask
        if key not in table:
            table[key] = j
        cur = cur * yinv % N
    step = pow(y, m, N)
    acc = pow(y, lo, N)
    for i in range(m + 1):
        key = acc & mask
        if key in table:
            c = lo + i * m + table[key]
            if c <= hi and pow(y, c, N) == Y:
                if check is None or check(c):
                    return c
        acc = acc * step % N
    return None


def _exact_c_min(N, g, v):
    """由 p + q >= 2*isqrt(N) + 2 推出的严格整数下界 c_min."""
    s_min = math.isqrt(N)
    apb_min = (s_min + g - 1) // g
    diff = apb_min - v
    if diff <= 0:
        return 1
    return max(1, (diff + 2 * g - 1) // (2 * g))


def _bsgs_branch(N, g, u, v, cbits=None, attempts=2, verbose=True):
    c_min = _exact_c_min(N, g, v)

    # 先极速扫 c_min 附近 64 个偏移 (若 p, q 非常接近如 Fermat 型, 毫秒级直解)
    quick_end = min(u, c_min + 64)
    for c in range(c_min, quick_end):
        r = _try_c(N, g, u, v, c)
        if r:
            if verbose:
                print("[+] known_g: 近平衡直扫命中 c = %d (c_min+%d)" % (c, c - c_min))
            return r

    # 构造搜索壳层
    shells = []
    if cbits is not None:
        if cbits > 44:
            if verbose:
                print("[-] known_g: 指定 cbits=%d > 44, 纯 Python BSGS 预算超限放弃" % cbits)
            return None
        lo = quick_end
        hi = min(u, max(quick_end + 64, 1 << (cbits + 2)))
        shells.append(("用户指定窗口", lo, hi))
    else:
        # 壳1: 同位宽平衡素数 (q/p <= 2 => (a+b)/(2*sqrt(ab)) <= 3/(2*sqrt(2)) ≈ 1.0607)
        hi1 = min(u, c_min + max(128, (c_min * 65) // 1000 + 32))
        if hi1 >= quick_end:
            shells.append(("平衡壳 q/p<=2", quick_end, hi1))
        # 壳2: 轻微非平衡 (q/p <= 4 => 偏差 <= 25%)
        lo2 = max(quick_end, hi1 + 1)
        hi2 = min(u, c_min + max(512, (c_min * 26) // 100 + 64))
        if hi2 >= lo2:
            shells.append(("扩展壳 q/p<=4", lo2, hi2))

    if not shells:
        return None

    # 预算上限: 区间宽度 <= 2^44 (即 sqrt(width) <= 2^22 ≈ 4.2M 步)
    max_width_bits = 44
    first_w = shells[0][2] - shells[0][1] + 1
    if first_w.bit_length() > max_width_bits:
        if verbose:
            nbits = N.bit_length()
            gamma = g.bit_length() / nbits
            print("[-] known_g: c_min≈2^%d (γ≈%.4f), 紧缩后区间仍约 2^%d 需 ~2^%d 步, 纯 Python 放弃"
                  % (c_min.bit_length(), gamma, first_w.bit_length(), first_w.bit_length() // 2 + 1))
            print("    (γ<1/4 且偏离 1/4 较多时已知 g 难以 BSGS 收官; 请改用 Wiener 或小私钥格攻击臂)")
        return None

    for label, lo, hi in shells:
        width = hi - lo + 1
        if width <= 0:
            continue
        if width.bit_length() > max_width_bits:
            if verbose:
                print("[*] known_g: 跳过 %s (区间 2^%d 超出纯 Python 预算)" % (label, width.bit_length()))
            continue
        if verbose:
            print("[*] known_g: BSGS [%s], c∈[%d, %d] (宽度 2^%d, 约 2^%d 步)"
                  % (label, lo, hi, width.bit_length(), max(1, width.bit_length() // 2)))
        for _ in range(attempts):
            x = random.randrange(2, N)
            gg = math.gcd(x, N)
            if 1 < gg < N:
                return gg, N // gg
            if gg == N:
                continue
            y = pow(x, 2 * g, N)
            Y = pow(y, u, N)
            holder = {}

            def _validator(cand_c):
                res = _try_c(N, g, u, v, cand_c)
                if res:
                    holder["res"] = res
                    return True
                return False

            c = bsgs_range(y, Y, lo, hi, N, check=_validator)
            if c is not None and "res" in holder:
                if verbose:
                    print("[+] known_g: BSGS 命中 c = %d" % c)
                return holder["res"]
            # 若 bsgs_range 根本没找到任何解, 说明真 c 不在该区间内, 不必用新 x 重复白跑!
            if c is None:
                break
    return None


def attack_known_g(N, g, cbits=None, verbose=True):
    """入口: 统一多项式分支 (a+b < 2g, c=0) -> 紧缩下界 BSGS 分支 (c >= 1). 成功返回 (p, q)."""
    N, g = int(N), int(g)
    if g <= 0 or (N - 1) % (2 * g):
        if verbose:
            print("[-] known_g: (N-1) %% (2g) != 0, g 不是共因子")
        return None
    M = (N - 1) // (2 * g)
    u, v = divmod(M, 2 * g)

    # 分支1 (统一): a + b < 2g ⟺ c = 0 (覆盖 g > a+b, g == a+b, 以及 g < a+b < 2g)
    r = _try_c(N, g, u, v, 0)
    if r:
        if verbose:
            if v < g:
                tag = "二次分支 (a+b < g)"
            elif v == g:
                tag = "边界分支 (a+b = g)"
            else:
                tag = "近界直解 (g < a+b < 2g, c=0)"
            print("[+] known_g: %s, a+b = %d" % (tag, v))
        return r

    # 分支2: c >= 1 (γ < 1/4), 精确下界紧缩 BSGS
    return _bsgs_branch(N, g, u, v, cbits=cbits, verbose=verbose)


if __name__ == "__main__":
    import json, sys
    with open(sys.argv[1] if len(sys.argv) > 1 else "examples/ex_known_g_big.json", "r", encoding="utf-8") as fp:
        ex = json.load(fp)
    print(attack_known_g(ex["N"], ex["truth"]["g"]))
