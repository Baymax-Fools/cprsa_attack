# -*- coding: utf-8 -*-
r"""
场景: 小私钥指数 d —— Mumtaz-Luo / Jochemsz-May 三元格攻击 (博客 §3.5)
f(x1,x2,x3) = e^2·x1^2 + e·x1(x2+x3-2) - (x2+x3-1) - (N-1)·x2x3
整根 (d, ak, bk), 界 X1 = N^δ, X2 = X3 = N^(δ-γ+1/2).
构造/移位/GF(p) 求根逻辑与已端到端验证的 solve.sage 一致.

用法(由 mumtaz_luo.py 调用):  sage mumtaz_luo.sage params.json
params.json: {"N":..,"e":..,"dbits":..,"gbits":..,"ladders":[[2,0],[3,0],..]}
输出: 一行 "CPRSA_RESULT {\"d\":\"..\",\"p\":\"..\",\"q\":\"..\"}" (大数用字符串)
"""
import json
import sys


def _build_lattice(f, gens, s, t, X1, X2, X3, Xinf):
    x1, x2, x3 = gens
    R = Xinf * X1 ^ (2 * (s - 1) + t) * (X2 * X3) ^ (s - 1)
    S = [(i1, i2, i3) for i2 in range(s) for i3 in range(s)
         for i1 in range(2 * (s - 1) - i2 - i3 + t + 1)]
    M = [(i1, i2, i3) for i2 in range(s + 1) for i3 in range(s + 1)
         for i1 in range(2 * s - i2 - i3 + t + 1)]
    Sset = set(S)
    rows = []
    for (i1, i2, i3) in S:
        rows.append((x1 ^ i1 * x2 ^ i2 * x3 ^ i3 * f
                     * X1 ^ (2 * (s - 1) + t - i1) * X2 ^ (s - 1 - i2) * X3 ^ (s - 1 - i3),
                     (i1, i2, i3)))
    for m in M:
        if m not in Sset:
            i1, i2, i3 = m
            rows.append((R * x1 ^ i1 * x2 ^ i2 * x3 ^ i3, m))
    monos = sorted(mm for _, mm in rows)
    idx = {mm: j for j, mm in enumerate(monos)}
    B = Matrix(ZZ, len(rows), len(monos))
    for r, (g, _) in enumerate(rows):
        for mono, coef in zip(g.monomials(), g.coefficients()):
            d1, d2, d3 = mono.degree(x1), mono.degree(x2), mono.degree(x3)
            B[r, idx[(d1, d2, d3)]] = coef * X1 ^ d1 * X2 ^ d2 * X3 ^ d3
    return B, idx


def _polys_from_short_vectors(B, idx, X1, X2, X3, count=6):
    Q = PolynomialRing(QQ, 'y1,y2,y3')
    y1, y2, y3 = Q.gens()
    polys = []
    for i in range(min(count, B.nrows())):
        v = B[i]
        if v.is_zero():
            continue
        h = Q(0)
        for mono, j in idx.items():
            c = QQ(v[j]) / (X1 ^ mono[0] * X2 ^ mono[1] * X3 ^ mono[2])
            if c:
                h += c * y1 ^ mono[0] * y2 ^ mono[1] * y3 ^ mono[2]
        if h:
            polys.append(h)
    return polys


def _finish(N, e, d, ak, bk):
    k = gcd(ak, bk)
    if k == 0:
        return None
    a, b = ak // k, bk // k
    if a * b == 0 or (e * d - 1) % (2 * a * b * k):
        return None
    g = (e * d - 1) // (2 * a * b * k)
    p = 2 * g * a + 1
    return (d, p, N // p) if p > 1 and N % p == 0 else None


def cprsa_attack(N, e, dbits, gbits, ladders=((2, 0), (3, 0), (2, 1), (4, 0)),
                 verbose=True, reduce_op="LLL", bkz_block=20):
    N, e = Integer(N), Integer(e)
    n2 = N.nbits()
    X1 = 2 ^ dbits
    X2 = 2 ^ (dbits - gbits + n2 // 2 + 2)
    X3 = X2
    Xinf = max(1, X2, X3, e ^ 2 * X1 ^ 2, e * X1 * X2, e * X1 * X3, N * X2 * X3)
    P = PolynomialRing(ZZ, 'x1,x2,x3')
    x1, x2, x3 = P.gens()
    f = 1 - x2 - x3 + e ^ 2 * x1 ^ 2 + e * x1 * x2 + e * x1 * x3 - 2 * e * x1 + (1 - N) * x2 * x3
    modp = next_prime(2 ^ int(X2).bit_length())
    Fp = PolynomialRing(GF(modp), 'y1,y2,y3')
    gz = Fp.gens()
    for (s, t) in ladders:
        dim = (s + 1) ^ 2 * (s + t + 1)
        if verbose:
            print("[*] s=%d t=%d dim=%d %s..." % (s, t, dim, reduce_op))
            sys.stdout.flush()
        B, idx = _build_lattice(f, P.gens(), s, t, X1, X2, X3, Xinf)
        if reduce_op == "BKZ":
            # fpylll 默认双精度在巨条目(>3kb)上 RuntimeError: Aborted,
            # NTL 后端(精确算术)稳健但更慢.
            B = B.BKZ(block_size=bkz_block, algorithm="NTL")
        else:
            B = B.LLL()
        polys = _polys_from_short_vectors(B, idx, X1, X2, X3)
        if len(polys) < 3:
            continue
        try:
            V = Fp.ideal([Fp(h) for h in polys[:4]]).variety()
        except Exception:
            continue
        for pt in V:
            try:
                res = _finish(N, e, ZZ(pt[gz[0]]), ZZ(pt[gz[1]]), ZZ(pt[gz[2]]))
            except Exception:
                res = None
            if res:
                if verbose:
                    print("[+] d = %d" % res[0])
                    sys.stdout.flush()
                return res
    return None


# 注意: `sage foo.sage` 直接运行时脚本被加载进 sage.all 模块,
# __name__ 是 'sage.all' 而非 '__main__', 两个名字都要放行.
if __name__ in ('__main__', 'sage.all', '__mp_main__'):
    if len(sys.argv) > 1:
        prm = json.load(open(sys.argv[1]))
        res = cprsa_attack(prm["N"], prm["e"], prm["dbits"], prm["gbits"],
                           ladders=[tuple(x) for x in prm.get("ladders", ((2, 0), (3, 0), (2, 1), (4, 0)))],
                           reduce_op=prm.get("reduce", "LLL"),
                           bkz_block=prm.get("bkz_block", 20))
        if res:
            print("CPRSA_RESULT " + json.dumps({"d": str(res[0]), "p": str(res[1]), "q": str(res[2])}))
        else:
            print("CPRSA_RESULT null")
    else:
        print(__doc__)
