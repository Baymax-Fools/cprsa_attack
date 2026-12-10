# -*- coding: utf-8 -*-
r"""
场景: 小私钥指数 d —— Mumtaz-Luo / Jochemsz-May 三元格攻击 (博客 §3.5)
f(x1,x2,x3) = e^2·x1^2 + e·x1(x2+x3-2) - (x2+x3-1) - (N-1)·x2x3
整根 (d, ak, bk), 界 X1 = N^δ, X2 = N^(δ + α_a), X3 = N^(δ + α_b) (等长时均为 N^(δ-γ+1/2)).

优化要点:
  1. 缩放还原使用精确整数除法 (ZZ) 并除掉多项式内容 gcd (primitive part), 消除 QQ 有理开销;
  2. 原多项式 f(x1, x2, x3) 在整数上精确化零 f(d, ak, bk) = 0, 将 f 纳入 GF(p) 求簇后
     只需 2 个独立短向量即可构成零维理想 (大幅降低临界区因 h2/h3 范数超界导致的假阴性);
  3. 检查 I.dimension() == 0 与 I.vector_space_dimension() <= 32 再求 variety(), 防止高次伪交点卡死;
  4. 自动兼容 SageMath 10.x (大素数 libSingular) 与 SageMath 9.x (旧版 libSingular 仅支持 <2^29 素数:
     自动切换 28-bit 多素数 GF(p_j) 求簇 + CRT 还原对称不变的 y1=d + ed-1 分解 N).

用法(由 mumtaz_luo.py 调用):  sage mumtaz_luo.sage params.json
params.json: {"N":..,"e":..,"dbits":..,"gbits":..,"ladders":[[2,0],[3,0],..]}
输出: 一行 "CPRSA_RESULT {\"d\":\"..\",\"p\":\"..\",\"q\":\"..\"}" (大数用字符串)
"""
import json
import random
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


def _finish_from_d(N, e, d):
    """已知 d 满足 ed ≡ 1 (mod λ(N)), 随机平方根分解 N -> (d, p, q) | None."""
    d = Integer(d)
    if d <= 0:
        return None
    k = e * d - 1
    if k <= 0 or (k % 2) != 0:
        return None
    if power_mod(2, k, N) != 1 or power_mod(3, k, N) != 1:
        return None
    s = 0
    t = k
    while (t % 2) == 0:
        t //= 2
        s += 1
    bases = [2, 3, 5, 7, 11, 13] + [random.randrange(17, int(N) - 1) for _ in range(48)]
    for a in bases:
        a_int = Integer(a)
        g = gcd(a_int, N)
        if 1 < g < N:
            return (d, g, N // g)
        x = power_mod(a_int, t, N)
        if x == 1 or x == N - 1:
            continue
        for _ in range(s - 1):
            y = power_mod(x, 2, N)
            if y == 1:
                g = gcd(x - 1, N)
                if 1 < g < N:
                    return (d, g, N // g)
                break
            x = y
            if x == N - 1:
                break
    return None


def _candidate_subsets(n_polys):
    """返回待尝试的多项式组合列表 (use_f, tuple_of_indices):
      1. 超定快路径: [f, 0, 1, 2] 与 [0, 1, 2, 3];
      2. 极简抢救路径: [f, i, j] (只需 2 个短向量满足 Howgrave-Graham);
      3. 扩充前缀: 应对代数相关向量.
    """
    subsets = []
    if n_polys >= 3:
        subsets.append((True, (0, 1, 2)))
    if n_polys >= 4:
        subsets.append((False, (0, 1, 2, 3)))
    top = min(5, n_polys)
    for i in range(top):
        for j in range(i + 1, top):
            subsets.append((True, (i, j)))
    for k in range(4, min(7, n_polys + 1)):
        subsets.append((True, tuple(range(k))))
    for k in range(5, min(7, n_polys + 1)):
        subsets.append((False, tuple(range(k))))
    return subsets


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


def _extract_root_bigprime(Fp, gz, f_y, polys, N, e):
    """Sage 10.x 大素数 libSingular 路径: 单次 GF(modp) 直接读出整数根."""
    fp_polys = []
    for h in polys:
        fh = Fp(h)
        if fh and fh.total_degree() >= 1 and fh != f_y:
            fp_polys.append(fh)
    for use_f, idxs in _candidate_subsets(len(fp_polys)):
        gens = ([f_y] if use_f else []) + [fp_polys[i] for i in idxs]
        res = _try_ideal(Fp, gz, gens, N, e)
        if res:
            return res
    return None


def _solve_d_mod_small_p(p_small, f_z, polys_z, use_f, idxs, max_vdim=32):
    """在 28-bit 小素数域 GF(p_small) 上用 C++ libSingular 求簇, 返回非零 y1=d 候选集合."""
    Fp = PolynomialRing(GF(p_small), 'y1,y2,y3')
    gz = Fp.gens()
    gens = []
    if use_f:
        gens.append(Fp(f_z))
    for i in idxs:
        fh = Fp(polys_z[i])
        if fh and fh.total_degree() >= 1:
            gens.append(fh)
    if len(gens) < 3:
        return None
    try:
        I = Fp.ideal(gens)
        if I.dimension() != 0:
            return None
        if I.vector_space_dimension() > max_vdim:
            return None
        V = I.variety()
    except Exception:
        return None
    d_cands = sorted({ZZ(pt[gz[0]]) for pt in V if ZZ(pt[gz[0]]) != 0})
    return d_cands


def _extract_root_crt(f_z, polys, N, e, X1):
    """Sage 9.x 兼容路径: 在多个 28-bit 小素数域 GF(p_j) 上走 C++ libSingular 求簇,
    利用 y1 = d 在 (ak <-> bk) 对称下唯一不变的性质, CRT 拼出精确私钥 d 后分解 N.
    """
    polys_z = [h for h in polys if h.total_degree() >= 1]
    if len(polys_z) < 2:
        return None
    need_bound = 2 * X1
    max_primes = max(12, int(need_bound.nbits() // 27) * 3 + 6)
    probe_p = next_prime(Integer(2) ^ 28)

    for use_f, idxs in _candidate_subsets(len(polys_z)):
        first = _solve_d_mod_small_p(probe_p, f_z, polys_z, use_f, idxs)
        if not first or len(first) > 2:
            continue
        primes = []
        residues = []
        prod_p = Integer(1)
        if len(first) == 1:
            primes.append(probe_p)
            residues.append(first[0])
            prod_p *= probe_p
        p_cur = probe_p
        tries = 0
        while prod_p <= need_bound and tries < max_primes:
            tries += 1
            p_cur = next_prime(p_cur)
            cands = _solve_d_mod_small_p(p_cur, f_z, polys_z, use_f, idxs)
            if cands and len(cands) == 1:
                primes.append(p_cur)
                residues.append(cands[0])
                prod_p *= p_cur
        if prod_p > need_bound and primes:
            d_cand = crt(residues, primes)
            res = _finish_from_d(N, e, d_cand)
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

    R_z = PolynomialRing(ZZ, 'y1,y2,y3')
    zy1, zy2, zy3 = R_z.gens()
    f_z = 1 - zy2 - zy3 + e ^ 2 * zy1 ^ 2 + e * zy1 * zy2 + e * zy1 * zy3 - 2 * e * zy1 + (1 - N) * zy2 * zy3

    max_bound = max(int(X1), int(X2), int(X3))
    modp = next_prime(Integer(2) ^ (max_bound.bit_length() + 1))
    Fp = PolynomialRing(GF(modp), 'y1,y2,y3')
    use_bigprime = ("libsingular" in type(Fp).__name__.lower())
    if use_bigprime:
        gz = Fp.gens()
        f_y = Fp(f_z)

    for (s, t) in ladders:
        dim = (s + 1) ^ 2 * (s + t + 1)
        if verbose:
            mode = "GF(p)" if use_bigprime else "multi-prime CRT"
            print("[*] s=%d t=%d dim=%d %s (%s)..." % (s, t, dim, reduce_op, mode))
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
        if use_bigprime:
            res = _extract_root_bigprime(Fp, gz, f_y, polys, N, e)
        else:
            res = _extract_root_crt(f_z, polys, N, e, X1)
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
