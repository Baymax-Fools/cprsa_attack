# -*- coding: utf-8 -*-
"""
场景: γ → 1/2 (博客 §3.1), Mckee & Pinch 变体 Pollard rho
f(x) = x^(N-1) + c (mod N) (首次取经典 c=3, 平凡碰撞重启时换新奇常数 c),
在 Z_p 中周期被大幅缩短, 复杂度 O(N^(1/4-γ/2)):
  γ=0.495@2048bit 秒级; γ=0.48@1024bit 秒级; γ≤0.43 起基本不可行.
引用: Mckee & Pinch, "Further Attacks on Server-Aided RSA Cryptosystems"
"""
import math
import random
import time


def attack_rho(N, timeout_sec=300, max_steps=1 << 30, verbose=True):
    """Brent 版 Mckee-Pinch rho (批量 gcd, 严格响应超时). 成功返回 (p, q) 或 None."""
    N = int(N)
    if N < 4:
        return None
    if (N & 1) == 0:
        return 2, N // 2
    deadline = time.time() + timeout_sec
    total = 0
    attempt = 0
    batch = 128
    while time.time() < deadline and total < max_steps:
        attempt += 1
        c = 3 if attempt == 1 else (random.randrange(5, min(N, 1 << 30)) | 1)
        y = random.randrange(2, N)
        x = ys = y
        r, g, q = 1, 1, 1
        timed_out = False
        while g == 1 and total < max_steps:
            if time.time() > deadline:
                timed_out = True
                break
            x = y
            for i in range(r):
                y = (pow(y, N - 1, N) + c) % N
                total += 1
                if (i & 0x7F) == 0x7F and time.time() > deadline:
                    timed_out = True
                    break
            if timed_out:
                break
            k = 0
            while k < r and g == 1 and total < max_steps:
                if time.time() > deadline:
                    timed_out = True
                    break
                ys = y
                steps = min(batch, r - k)
                for _ in range(steps):
                    y = (pow(y, N - 1, N) + c) % N
                    diff = x - y
                    q = q * (-diff if diff < 0 else diff) % N
                g = math.gcd(q, N)
                k += steps
                total += steps
            r <<= 1
            if verbose and not timed_out and g == 1 and r >= 256:
                print("[*] rho: ~%d 步 (复杂度预期 N^(1/4-γ/2))" % total)
        if timed_out:
            break
        if g == N:
            g = 1
            while g == 1 and time.time() <= deadline:
                ys = (pow(ys, N - 1, N) + c) % N
                total += 1
                diff = x - ys
                g = math.gcd(-diff if diff < 0 else diff, N)
        if 1 < g < N:
            if verbose:
                print("[+] rho: 共 %d 步命中非平凡因子" % total)
            return g, N // g
        if verbose and g == N:
            print("[*] rho: 平凡碰撞, 换新偏移重启")
    if verbose:
        print("[-] rho: 超时/步数上限 (共 %d 步; γ 可能不够接近 1/2)" % total)
    return None


if __name__ == "__main__":
    import json, sys
    with open(sys.argv[1] if len(sys.argv) > 1 else "examples/ex_rho.json", "r", encoding="utf-8") as fp:
        ex = json.load(fp)
    print(attack_rho(ex["N"]))
