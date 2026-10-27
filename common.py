# -*- coding: utf-8 -*-
"""公共小工具: 素性检测 / 整系数二次方程整数根 / 收尾验证"""
import math
import random

_SMALL = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53)


def _sieve(limit):
    flags = bytearray([1]) * (limit + 1)
    flags[0:2] = b"\x00\x00"
    for i in range(2, int(limit ** 0.5) + 1):
        if flags[i]:
            flags[i * i:: i] = bytearray(len(flags[i * i:: i]))
    return [i for i in range(limit + 1) if flags[i]]


_TRIAL = _sieve(1000)  # 预筛: 随机候选 ~85% 有 <1000 的小因子, 试除远快于 MR


def is_probable_prime(n, rounds=16):
    """试除预筛 + Miller-Rabin. 对 < 3.3e24 用固定基底即为确定性判定."""
    if n < 2:
        return False
    for p in _TRIAL:
        if n % p == 0:
            return n == p
        if p * p > n:
            return True
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def solve_quadratic(a, b, c):
    """解 ax^2 + bx + c = 0 的整数根(判别式须为完全平方), 返回根列表(可空/单根/双根)."""
    if a == 0:
        if b and (-c) % b == 0:
            return [(-c) // b]
        return []
    disc = b * b - 4 * a * c
    if disc < 0:
        return []
    r = math.isqrt(disc)
    if r * r != disc:
        return []
    roots = []
    for num in (-b + r, -b - r):
        den = 2 * a
        if num % den == 0 and (num // den) not in roots:
            roots.append(num // den)
    return roots


def finish(N, g, a, b):
    """收尾: p=2ga+1, q=2gb+1, 验证 p*q==N. 成功返回 (p,q), 否则 None."""
    p, q = 2 * g * a + 1, 2 * g * b + 1
    if p > 1 and q > 1 and p * q == N:
        return p, q
    return None


def n_random_bits(k):
    """等价 pycryptodome 的 getRandomNBitInteger: [2^(k-1), 2^k) 内随机整数."""
    return random.randrange(1 << (k - 1), 1 << k)


def bytes_to_int(b):
    return int.from_bytes(b, "big")
