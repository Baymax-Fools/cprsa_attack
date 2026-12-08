# -*- coding: utf-8 -*-
"""
场景: 小私钥 d —— Common Prime RSA 变体 Wiener 连分数攻击 (纯 Python, 毫秒级)
原理:
  p = 2ga+1, q = 2gb+1, λ(N) = 2gab, N = 2g·λ(N) + 2g(a+b) + 1
  ed = 1 + k·λ(N)  =>  e·(2gd) - k·N = 2g - k(2g(a+b)+1)
  |e/N - k/(2gd)| < 1/(2(2gd)^2)  当 δ < 1/4 - γ/2 时成立.
  因此 k' / D' = k / (2gd) (最简分数) 是 e/N 的渐进分数.
  由 D' 与 (N-1)/2 = g·h 取 gcd 即可直接剥出 g 与 d, 再用 ed-1 毫秒级分解 N.
  注: 当 γ ≲ 0.18 时, 本攻击理论界 1/4 - γ/2 严格强于 Mumtaz-Luo 格攻击, 且零 Sage 依赖!
"""
import math
from .common import factor_from_ed


def _cf_convergents(num, den):
    """精确整数连分数展开, 逐个产出 e/N 的渐进分数 (k, D)."""
    p_prev, p_curr = 0, 1
    q_prev, q_curr = 1, 0
    while den:
        a, rem = divmod(num, den)
        p_next = a * p_curr + p_prev
        q_next = a * q_curr + q_prev
        yield p_next, q_next
        p_prev, p_curr = p_curr, p_next
        q_prev, q_curr = q_curr, q_next
        num, den = den, rem


def _candidate_ds(D, M):
    """由渐进分数分母 D (= 2gd / gcd(k, 2g)) 提取可能的私钥 d 候选 (d 必为奇数)."""
    seen = set()
    g1 = math.gcd(D, M)
    raw = []
    if g1 > 1:
        q = D // g1
        raw.append(q)
        if (q & 1) == 0:
            raw.append(q >> 1)
    # 兼容 g|k 约分场景及标准 RSA Wiener 场景 (D = d 或 2d)
    raw.append(D)
    if (D & 1) == 0:
        raw.append(D >> 1)
    for cand in raw:
        if cand > 0 and (cand & 1) and cand not in seen:
            seen.add(cand)
            yield cand


def attack_wiener(N, e, verbose=True):
    """Common Prime RSA 变体 Wiener 攻击 (兼兼容标准 RSA Wiener).
    理论界: δ < 1/4 - γ/2. 成功返回 (p, q, d), 失败返回 None.
    """
    N, e = int(N), int(e)
    if N < 4 or e < 2:
        return None
    M = (N - 1) // 2
    tested = set()
    for k, D in _cf_convergents(e, N):
        if k == 0 or D == 0:
            continue
        for d in _candidate_ds(D, M):
            if d in tested:
                continue
            tested.add(d)
            ed1 = e * d - 1
            if ed1 <= 0:
                continue
            # 极快预检: ed - 1 必为 λ(N) 倍数 => 2^(ed-1) ≡ 1 (mod N)
            if pow(2, ed1, N) != 1:
                continue
            if pow(3, ed1, N) != 1:
                continue
            fac = factor_from_ed(N, e, d)
            if fac:
                p, q = fac
                lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
                d_min = d % lam
                if (e * d_min) % lam == 1:
                    d = d_min
                if verbose:
                    g = math.gcd(p - 1, q - 1) // 2
                    print("[+] wiener: 命中! d = %d (%d bit), g = %d (%d bit)"
                          % (d, d.bit_length(), g, g.bit_length()))
                return p, q, d
    if verbose:
        print("[-] wiener: 连分数未命中 (需 δ < 1/4 - γ/2)")
    return None


if __name__ == "__main__":
    import json, sys
    if len(sys.argv) > 1 and sys.argv[1].endswith(".json"):
        with open(sys.argv[1], "r", encoding="utf-8") as fp:
            ex = json.load(fp)
        print(attack_wiener(ex["N"], ex["e"]))
    elif len(sys.argv) >= 3:
        print(attack_wiener(int(sys.argv[1], 0), int(sys.argv[2], 0)))
    else:
        print("用法: python -m cprsa.wiener <N> <e>  或  <example.json>")
