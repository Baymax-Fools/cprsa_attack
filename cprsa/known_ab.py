# -*- coding: utf-8 -*-
"""
场景: 已知 a, b (博客 §3.2)
N = 2g(2gab+a+b)+1  =>  4ab·g^2 + 2(a+b)·g - (N-1) = 0
直接解二次方程得 g, 多项式时间 O(log N).
"""
from .common import solve_quadratic, finish


def attack_known_ab(N, a, b, verbose=True):
    N, a, b = int(N), int(a), int(b)
    for g in solve_quadratic(4 * a * b, 2 * (a + b), -(N - 1)):
        if g <= 0:
            continue
        r = finish(N, g, a, b)
        if r:
            if verbose:
                print("[+] known_ab: g =", g)
            return r
    if verbose:
        print("[-] known_ab: 无整数解 (检查 a,b 是否正确)")
    return None


if __name__ == "__main__":
    import json, sys
    with open(sys.argv[1] if len(sys.argv) > 1 else "examples/ex_known_ab.json", "r", encoding="utf-8") as fp:
        ex = json.load(fp)
    t = ex["truth"]
    print(attack_known_ab(ex["N"], t["a"], t["b"]))
