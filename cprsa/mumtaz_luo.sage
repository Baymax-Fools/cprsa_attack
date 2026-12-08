# -*- coding: utf-8 -*-
r"""
场景: 小私钥指数 d —— Mumtaz-Luo / Jochemsz-May 三元格攻击 (博客 §3.5)
f(x1,x2,x3) = e^2·x1^2 + e·x1(x2+x3-2) - (x2+x3-1) - (N-1)·x2x3
整根 (d, ak, bk), 界 X1 = N^δ, X2 = N^(δ + α_a), X3 = N^(δ + α_b) (等长时均为 N^(δ-γ+1/2)).

优化要点:
  1. 缩放还原使用精确整数除法 (ZZ) 并除掉多项式内容 gcd (primitive part), 消除 QQ 有理开销;
  2. 原多项式 f(x1, x2, x3) 在整数上精确化零 f(d, ak, bk) = 0, 将 f 纳入 GF(p) 求簇后
     只需 2 个独立短向量即可构成零维理想 (大幅降低临界区因 h2/h3 范数超界导致的假阴性);
  3. 检查 I.dimension() == 0 再求 variety(), 依次尝试 [f, hi, hj] 与前 k 个短向量组合;
  4. modp = next_prime(2 ^ max(X1, X2, X3).bit_length()), 并支持非对称 abits/bbits.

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


def _polys_from_short_vectors(B, idx, X1, X2, X3, count=8):
    """由 LLL/BKZ 短向量精确整除缩放因子, 还原为本原整系数多项式列表 (ZZ)."""
    R_z = PolynomialRing(ZZ, 'y1,y2,y3')
    y1, y2, y3 = R_z.gens()
    # 预计算每列对应的缩放因子与单项式
    cols = []
    for mono, j in idx.items():
        scale = X1 ^ mono[0] * X2 ^ mono[1] * X3 ^ mono[2]
        term = y1 ^ mono[0] * y2 ^ mono[1] * y3 ^ mono[2]
        cols.append((j, scale, term))
    polys = []
    seen = set()
    for i in range(min(count, B.nrows())):
        v = B[i]
        if v.is_zero():
            continue
        coeffs = []
        terms = []
        g_content = ZZ(0)
        for j, scale, term in cols:
            vj = v[j]
            if vj:
                c = vj // scale
                if c:
                    coeffs.append(c)
                    terms.append(term)
                    g_content = gcd(g_content, c)
        if not coeffs:
            continue
        if g_content > 1:
            coeffs = [c // g_content for c in coeffs]
        # 规范首项符号去重
        if coeffs[0] < 0:
            coeffs = [-c for c in coeffs]
        h = sum(c * tm for c, tm in zip(coeffs, terms))
        if h and h not in seen:
            seen.add(h)
            polys.append(h)
    return polys


def _finish(N, e, d, ak, bk):
    if d <= 0 or ak <= 0 or bk <= 0:
        return None
    k = gcd(ak, bk)
    if k == 0:
        return None
    a, b = ak // k, bk // k
    if a * b == 0 or (e * d - 1) % (2 * a * b * k):
        return None
    g = (e * d - 1) // (2 * a * b * k)
    if g <= 0:
        return None
    p = 2 * g * a + 1
    return (d, p, N // p) if 1 < p < N and N % p == 0 else None


def _try_ideal(Fp, gz, gens_list, N, e, max_vdim=32):
    """仅当有限域理想为零维且解空间维数可控时求簇并逐点验证, 成功即返回 (d, p, q)."""
    try:
        I = Fp.ideal(gens_list)
        if I.dimension() != 0:
            return None
        if I.vector_space_dimension() > max_vdim:
            return None
        V = I.variety()
    except Exception:
        return None
    for pt in V:
        try:
            res = _finish(N, e, ZZ(pt[gz[0]]), ZZ(pt[gz[1]]), ZZ(pt[gz[2]]))
        except Exception:
            res = None
        if res:
            return res
    return None


def _extract_root(Fp, gz, f_y, polys, N, e):
    """组合精确方程 f 与前几个短向量多项式:
      1. 先试超定 [f, h0, h1, h2] 与 [h0..h3] (正常情况最快; 若 h2 超界毫秒级崩到 <1>);
      2. 再试极简 [f, hi, hj] (只需 2 个短向量满足 Howgrave-Graham, 抢救临界区!);
      3. 最后试更长前缀 [f]+polys[:k] / polys[:k] 处理代数相关向量.
    """
    fp_polys = []
    for h in polys:
        fh = Fp(h)
        if fh and fh.total_degree() >= 1 and fh != f_y:
            fp_polys.append(fh)

    # 策略1: 超定快路径 (f + 前 3 个短向量, 以及纯前 4 个短向量)
    if len(fp_polys) >= 3:
        res = _try_ideal(Fp, gz, [f_y, fp_polys[0], fp_polys[1], fp_polys[2]], N, e)
        if res:
            return res
    if len(fp_polys) >= 4:
        res = _try_ideal(Fp, gz, fp_polys[:4], N, e)
        if res:
            return res

    # 策略2: 极简抢救路径 f + 任意 2 个前排短向量 (只需 2 个短向量有效!)
    top = min(5, len(fp_polys))
    for i in range(top):
        for j in range(i + 1, top):
            res = _try_ideal(Fp, gz, [f_y, fp_polys[i], fp_polys[j]], N, e)
            if res:
                return res

    # 策略3: 扩充前缀应对代数相关向量
    for k in range(4, min(7, len(fp_polys) + 1)):
        res = _try_ideal(Fp, gz, [f_y] + fp_polys[:k], N, e)
        if res:
            return res
    for k in range(5, min(7, len(fp_polys) + 1)):
        res = _try_ideal(Fp, gz, fp_polys[:k], N, e)
        if res:
            return res
    return None


def cprsa_attack(N, e, dbits, gbits, ladders=((2, 0), (3, 0), (2, 1), (4, 0)),
                 verbose=True, reduce_op="LLL", bkz_block=20, abits=None, bbits=None):
    N, e = Integer(N), Integer(e)
    n2 = N.nbits()
    X1 = Integer(2) ^ max(1, int(dbits))
    if abits is not None:
        X2 = Integer(2) ^ max(1, int(dbits) + int(abits) + 2)
    else:
        X2 = Integer(2) ^ max(1, int(dbits) - int(gbits) + n2 // 2 + 2)
    if bbits is not None:
        X3 = Integer(2) ^ max(1, int(dbits) + int(bbits) + 2)
    else:
        X3 = X2 if abits is None else Integer(2) ^ max(1, int(dbits) - int(gbits) + n2 // 2 + 2)

    Xinf = max(1, X2, X3, e ^ 2 * X1 ^ 2, e * X1 * X2, e * X1 * X3, N * X2 * X3)
    P = PolynomialRing(ZZ, 'x1,x2,x3')
    x1, x2, x3 = P.gens()
    f = 1 - x2 - x3 + e ^ 2 * x1 ^ 2 + e * x1 * x2 + e * x1 * x3 - 2 * e * x1 + (1 - N) * x2 * x3

    max_bound = max(int(X1), int(X2), int(X3))
    modp = next_prime(Integer(2) ^ (max_bound.bit_length() + 1))
    Fp = PolynomialRing(GF(modp), 'y1,y2,y3')
    gz = Fp.gens()
    y1, y2, y3 = gz
    f_y = 1 - y2 - y3 + Fp(e) ^ 2 * y1 ^ 2 + Fp(e) * y1 * y2 + Fp(e) * y1 * y3 - 2 * Fp(e) * y1 + Fp(1 - N) * y2 * y3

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
        polys = _polys_from_short_vectors(B, idx, X1, X2, X3, count=8)
        if len(polys) < 2:
            continue
        res = _extract_root(Fp, gz, f_y, polys, N, e)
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
        with open(sys.argv[1], "r", encoding="utf-8") as fp:
            prm = json.load(fp)
        res = cprsa_attack(prm["N"], prm["e"], prm["dbits"], prm["gbits"],
                           ladders=[tuple(x) for x in prm.get("ladders", ((2, 0), (3, 0), (2, 1), (4, 0)))],
                           reduce_op=prm.get("reduce", "LLL"),
                           bkz_block=prm.get("bkz_block", 20),
                           abits=prm.get("abits"),
                           bbits=prm.get("bbits"))
        if res:
            print("CPRSA_RESULT " + json.dumps({"d": str(res[0]), "p": str(res[1]), "q": str(res[2])}))
        else:
            print("CPRSA_RESULT null")
    else:
        print(__doc__)
