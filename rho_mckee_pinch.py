# -*- coding: utf-8 -*-
"""
场景: γ → 1/2 (博客 §3.1), Mckee & Pinch 变体 Pollard rho
f(x) = x^(N-1) + 3 (mod N) 在 Z_p 中周期 ~p^(1/2) 量级被大幅缩短,
复杂度 O(N^(1/4-γ/2)) —— γ=0.48@1024bit 约 2^15 步, 秒级;
γ=0.45 约 2^26 步, 分钟级; γ≤0.43 起基本不可行.
引用: Mckee & Pinch, "Further Attacks on Server-Aided RSA Cryptosystems"
"""
import math
import random
import time


def attack_rho(N, timeout_sec=300, max_steps=1 << 30, verbose=True):
    """Brent 版 rho, 批量 gcd. 成功返回 (p, q) 或 None(超时)."""
    N = int(N)
    deadline = time.time() + timeout_sec
    total = 0
    while time.time() < deadline and total < max_steps:
        y = random.randrange(2, N)
        f_step = 128
        x = ys = y
        r, g, q = 1, 1, 1
        while g == 1:
            if time.time() > deadline:
                break
            x = y
            for _ in range(r):
                y = pow(y, N - 1, N)
                y = (y + 3) % N
            k = 0
            while k < r and g == 1:
                ys = y
                for _ in range(min(f_step, r - k)):
                    y = pow(y, N - 1, N)
                    y = (y + 3) % N
                    q = q * abs(x - y) % N
                g = math.gcd(q, N)
                k += f_step
                total += f_step
            r *= 2
            if verbose and r & (r - 1) == 0:
                print("[*] rho: ~%d 步 (复杂度预期 N^(1/4-γ/2))" % total)
                # 直接突破: f(x) 的不动结构可能给出平凡因子, 重启
        if g == N:
            g = 1
            while g == 1:
                ys = (pow(ys, N - 1, N) + 3) % N
                g = math.gcd(abs(x - ys), N)
        if 1 < g < N:
            return g, N // g
        if verbose and g == N:
            print("[*] rho: 平凡碰撞, 重启")
    if verbose:
        print("[-] rho: 超时/步数上限 (γ 可能不够接近 1/2)")
    return None


if __name__ == "__main__":
    import json, sys
    ex = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "examples/ex_rho.json"))
    print(attack_rho(ex["N"]))
