# -*- coding: utf-8 -*-
"""
高层智能诊断与全自动攻击引擎:
  - analyze(...)     : 根据 (N, e, g, a, b, dbits, gbits) 诊断 γ 指纹、各攻击理论/实测边界与最优策略
  - auto_attack(...) : 按成本从低到高自动编排六条攻击臂, 成功即反推 (g,a,b) 并解密明文
"""
from dataclasses import dataclass, field
import math
import time

from .common import (
    decrypt_rsa,
    extract_cprsa_params,
    wiener_delta_bound,
    zheng_delta_bound,
)
from .factor_nm1 import attack_factor_nm1
from .known_ab import attack_known_ab
from .known_g import attack_known_g
from .mumtaz_luo import attack_mumtaz_luo, detect_sage
from .rho_mckee_pinch import attack_rho
from .wiener import attack_wiener


@dataclass
class Diagnosis:
    nbits: int
    ebits: int = None
    gbits: int = None
    gamma: float = None
    gamma_source: str = "unknown"
    e_fingerprint: str = "none"
    wiener_dbits: int = None
    ml_theory_dbits: int = None
    ml_64_dbits: int = None
    ml_125_dbits: int = None
    recommended_ladders: list = field(default_factory=list)
    recommended_arms: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    sage_cmd: list = None
    sage_source: str = ""

    def to_dict(self):
        return {
            "nbits": self.nbits,
            "ebits": self.ebits,
            "gbits": self.gbits,
            "gamma": round(self.gamma, 5) if self.gamma is not None else None,
            "gamma_source": self.gamma_source,
            "e_fingerprint": self.e_fingerprint,
            "wiener_dbits": self.wiener_dbits,
            "ml_theory_dbits": self.ml_theory_dbits,
            "ml_64_dbits": self.ml_64_dbits,
            "ml_125_dbits": self.ml_125_dbits,
            "recommended_ladders": [list(x) for x in self.recommended_ladders],
            "recommended_arms": [{"arm": a, "reason": r} for a, r in self.recommended_arms],
            "warnings": list(self.warnings),
            "sage_available": self.sage_cmd is not None,
            "sage_source": self.sage_source,
        }


@dataclass
class AttackResult:
    ok: bool
    arm: str = None
    p: int = None
    q: int = None
    d: int = None
    g: int = None
    a: int = None
    b: int = None
    plaintext_int: int = None
    plaintext_bytes: bytes = None
    elapsed: float = 0.0
    tried: list = field(default_factory=list)
    diagnosis: Diagnosis = None

    def to_dict(self):
        pt_utf8 = None
        if self.plaintext_bytes is not None:
            try:
                pt_utf8 = self.plaintext_bytes.decode("utf-8")
            except UnicodeDecodeError:
                pt_utf8 = None
        return {
            "ok": self.ok,
            "arm": self.arm,
            "p": str(self.p) if self.p is not None else None,
            "q": str(self.q) if self.q is not None else None,
            "d": str(self.d) if self.d is not None else None,
            "g": str(self.g) if self.g is not None else None,
            "a": str(self.a) if self.a is not None else None,
            "b": str(self.b) if self.b is not None else None,
            "plaintext_hex": ("%x" % self.plaintext_int) if self.plaintext_int is not None else None,
            "plaintext_utf8": pt_utf8,
            "elapsed": round(self.elapsed, 3),
            "tried": self.tried,
            "diagnosis": self.diagnosis.to_dict() if self.diagnosis else None,
        }


def analyze(N, e=None, g=None, a=None, b=None, dbits=None, gbits=None, sage_cmd=None):
    """静态诊断输入参数: 估 γ 指纹、算各攻击理论与实测边界、给出推荐攻击臂顺序."""
    N = int(N)
    nbits = N.bit_length()
    ebits = int(e).bit_length() if e is not None else None
    cmd, sage_src = detect_sage(sage_cmd)

    diag = Diagnosis(
        nbits=nbits,
        ebits=ebits,
        sage_cmd=cmd,
        sage_source=sage_src,
    )

    if N < 4 or (N & 1) == 0:
        diag.warnings.append("N 为偶数或过小, 可直接分解")

    # 1. 判定 e 的指纹
    if e is not None:
        e_int = int(e)
        if ebits <= max(64, nbits // 2 - 4):
            diag.e_fingerprint = "small_public_e"
            diag.warnings.append(
                "e 仅 %d bit (标准小公钥指数如 65537), 不构成小私钥共素数指纹; "
                "Wiener/Mumtaz-Luo 通常不适用" % ebits
            )
        elif nbits - ebits >= max(12, int(nbits * 0.025)):
            diag.e_fingerprint = "common_prime_small_d"
        else:
            diag.e_fingerprint = "near_full_e"

    # 2. 确定 gbits / gamma 来源
    if g is not None:
        g_int = int(g)
        diag.gbits = g_int.bit_length()
        diag.gamma = diag.gbits / nbits
        diag.gamma_source = "known_g"
        if g_int <= 0 or (N - 1) % (2 * g_int) != 0:
            diag.warnings.append("(N - 1) 不能被 2g 整除, 请检查 g 是否正确")
    elif gbits is not None:
        diag.gbits = int(gbits)
        diag.gamma = diag.gbits / nbits
        diag.gamma_source = "explicit_gbits"
    elif diag.e_fingerprint == "common_prime_small_d":
        diag.gbits = nbits - ebits
        diag.gamma = diag.gbits / nbits
        diag.gamma_source = "estimated_from_e"
        if diag.gamma >= 0.5:
            diag.warnings.append("估算 γ=%.3f >= 0.5 (超出共素数合理范围), e 可能并非 λ(N) 模逆" % diag.gamma)

    # 3. 计算小私钥界限与格阶梯建议
    if diag.gamma is not None and 0.0 < diag.gamma < 0.5:
        gamma = diag.gamma
        w_delta = wiener_delta_bound(gamma)
        ml_delta = zheng_delta_bound(gamma)
        diag.wiener_dbits = int(w_delta * nbits)
        diag.ml_theory_dbits = int(ml_delta * nbits)
        diag.ml_64_dbits = max(1, int(diag.ml_theory_dbits * 0.79))
        diag.ml_125_dbits = max(1, int(diag.ml_theory_dbits * 0.83))
        if gamma <= 0.30:
            diag.recommended_ladders = [(2, 0), (2, 1), (3, 0)]
        else:
            diag.recommended_ladders = [(2, 0), (3, 0)]
        if dbits is not None and diag.ml_theory_dbits and int(dbits) > diag.ml_theory_dbits:
            diag.warnings.append(
                "指定 dbits=%d 超出 Zheng 2024 理论界 %d bit (γ=%.3f), 格攻击大概率无解"
                % (int(dbits), diag.ml_theory_dbits, gamma)
            )
    elif e is not None and diag.e_fingerprint == "near_full_e":
        # γ 未知且 e ≈ N: Wiener 仍可能命中标准/小 γ 情形
        diag.wiener_dbits = nbits // 4
        diag.recommended_ladders = [(2, 0), (3, 0)]

    # 4. 生成推荐攻击臂顺序
    arms = []
    if a is not None and b is not None:
        arms.append(("known_ab", "已知 a,b -> 二次方程毫秒级直解"))
    if g is not None:
        if diag.gamma is not None and diag.gamma >= 0.25:
            arms.append(("known_g", "已知 g 且 γ=%.3f >= 0.25 -> 统一二次方程毫秒直解" % diag.gamma))
        elif diag.gamma is not None:
            est_c = max(0, math.ceil(nbits * (0.5 - 2 * diag.gamma)))
            arms.append(("known_g", "已知 g 且 γ=%.3f < 0.25 -> 紧缩下界 BSGS (c≈2^%d)" % (diag.gamma, est_c)))
        else:
            arms.append(("known_g", "已知 g -> 自动选择二次/BSGS"))
    if e is not None and diag.e_fingerprint != "small_public_e":
        if diag.wiener_dbits and diag.wiener_dbits > 0:
            arms.append(("wiener", "纯 Python 毫秒级预检 (理论界 d <= %d bit)" % diag.wiener_dbits))
        else:
            arms.append(("wiener", "纯 Python 毫秒级连分数预检"))
    if e is not None and (
        (dbits is not None and (gbits is not None or diag.gbits is not None))
        or diag.e_fingerprint == "common_prime_small_d"
    ):
        if diag.sage_cmd is not None:
            ladders_str = ",".join("(%d,%d)" % x for x in (diag.recommended_ladders or [(2, 0), (3, 0)]))
            arms.append((
                "mumtaz_luo",
                "e 指纹 γ≈%.3f -> 64维甜点 d<=%db / 理论 %db, 阶梯 %s"
                % (diag.gamma or 0.0, diag.ml_64_dbits or 0, diag.ml_theory_dbits or 0, ladders_str),
            ))
        else:
            diag.warnings.append("检测到小私钥格攻击场景, 但当前未找到 SageMath (%s)" % diag.sage_source)
    if diag.gamma is None or diag.gamma <= 0.26:
        arms.append(("factor_nm1", "尝试分解 (N-1)/2 找小因子 g 再链 known_g"))
    if diag.gamma is None or diag.gamma >= 0.44:
        arms.append(("rho", "若 γ→1/2 (>=0.47), Mckee-Pinch Pollard rho 可秒~分钟级分解"))
    if not arms:
        arms.append(("factor_nm1", "兜底: 分解 (N-1)/2"))
        arms.append(("rho", "兜底: Mckee-Pinch Pollard rho"))
    diag.recommended_arms = arms
    return diag


def _finalize(N, e, c, p, q, d, arm, t0, tried, diag):
    """统一打包成功结果: 反推 (g, a, b), 自动解密 c."""
    if p > q:
        p, q = q, p
    g = a = b = None
    cp = extract_cprsa_params(p, q)
    if cp:
        g, a, b = cp
    pt_int = pt_bytes = None
    if c is not None and (d is not None or e is not None):
        dec = decrypt_rsa(N, c, d=d, e=e, p=p, q=q)
        if dec:
            pt_int, pt_bytes, d = dec
    elif d is None and e is not None:
        lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
        try:
            d = pow(int(e), -1, lam)
        except ValueError:
            pass
    return AttackResult(
        ok=True,
        arm=arm,
        p=p,
        q=q,
        d=d,
        g=g,
        a=a,
        b=b,
        plaintext_int=pt_int,
        plaintext_bytes=pt_bytes,
        elapsed=time.time() - t0,
        tried=tried,
        diagnosis=diag,
    )


def auto_attack(N, e=None, c=None, g=None, a=None, b=None,
                dbits=None, gbits=None, abits=None, bbits=None,
                ladders=None, allow_lattice=True, allow_slow=True,
                deep_lattice=False, timeout=300, sage_cmd=None,
                reduce_op="LLL", bkz_block=20, verbose=True):
    """一键全自动攻击: 诊断参数 -> 按成本从低到高依次调用各臂 -> 自动反推参数并解密明文."""
    t0 = time.time()
    N = int(N)
    diag = analyze(N, e=e, g=g, a=a, b=b, dbits=dbits, gbits=gbits, sage_cmd=sage_cmd)
    tried = []

    # 极简防御: 偶数 N
    if N > 2 and (N & 1) == 0:
        tried.append({"arm": "trivial_even", "ok": True, "elapsed": 0.0})
        return _finalize(N, e, c, 2, N // 2, None, "trivial_even", t0, tried, diag)

    plan = []
    if a is not None and b is not None:
        plan.append(("known_ab", lambda: attack_known_ab(N, a, b, verbose=verbose)))
    if g is not None:
        plan.append(("known_g", lambda: attack_known_g(N, g, verbose=verbose)))
    if e is not None and diag.e_fingerprint != "small_public_e":
        plan.append(("wiener", lambda: attack_wiener(N, e, verbose=verbose)))

    # 格攻击臂: 显式给定 dbits/gbits 或自动识别 e 指纹
    use_gbits = int(gbits) if gbits is not None else diag.gbits
    can_auto_lattice = (
        allow_lattice
        and e is not None
        and diag.sage_cmd is not None
        and use_gbits is not None
        and (
            dbits is not None
            or (diag.e_fingerprint == "common_prime_small_d" and diag.ml_64_dbits)
        )
    )
    if can_auto_lattice:
        if dbits is not None:
            use_dbits = int(dbits)
        elif deep_lattice and diag.ml_125_dbits:
            use_dbits = diag.ml_125_dbits
        else:
            use_dbits = diag.ml_64_dbits or max(16, int((diag.ml_theory_dbits or 64) * 0.79))
        if ladders:
            use_ladders = [tuple(x) for x in ladders]
        else:
            use_ladders = list(diag.recommended_ladders or [(2, 0), (3, 0)])
            if deep_lattice and (4, 0) not in use_ladders:
                use_ladders.append((4, 0))
        plan.append((
            "mumtaz_luo",
            lambda _d=use_dbits, _g=use_gbits, _l=use_ladders: attack_mumtaz_luo(
                N, e, _d, _g,
                ladders=_l,
                sage_cmd=sage_cmd,
                verbose=verbose,
                timeout=timeout,
                reduce_op=reduce_op,
                bkz_block=bkz_block,
                abits=abits,
                bbits=bbits,
            ),
        ))

    if allow_slow:
        # 若已有明确大 γ 信号 (>=0.44), 先跑 rho 再兜底 factor_nm1; 否则先 factor_nm1 再 rho
        nm1_t = min(float(timeout), 60.0) if timeout else 60.0
        rho_t = min(float(timeout), 90.0) if timeout else 90.0
        if diag.gamma is not None and diag.gamma >= 0.44:
            plan.append(("rho", lambda _t=rho_t: attack_rho(N, timeout_sec=_t, verbose=verbose)))
            plan.append(("factor_nm1", lambda _t=nm1_t: attack_factor_nm1(N, timeout_sec=_t, verbose=verbose)))
        else:
            plan.append(("factor_nm1", lambda _t=nm1_t: attack_factor_nm1(N, timeout_sec=_t, verbose=verbose)))
            plan.append(("rho", lambda _t=rho_t: attack_rho(N, timeout_sec=_t, verbose=verbose)))

    for name, fn in plan:
        if verbose:
            print("\n>>> [%s] 启动 ..." % name)
        st = time.time()
        try:
            res = fn()
        except KeyboardInterrupt:
            dt = time.time() - st
            tried.append({"arm": name, "ok": False, "elapsed": round(dt, 3), "note": "interrupted"})
            if verbose:
                print("    [!] 手动跳过 %s (%.1fs)" % (name, dt))
            continue
        dt = time.time() - st
        if res:
            p, q = res[0], res[1]
            d = res[2] if len(res) > 2 else None
            tried.append({"arm": name, "ok": True, "elapsed": round(dt, 3)})
            return _finalize(N, e, c, p, q, d, name, t0, tried, diag)
        tried.append({"arm": name, "ok": False, "elapsed": round(dt, 3)})

    return AttackResult(
        ok=False,
        elapsed=time.time() - t0,
        tried=tried,
        diagnosis=diag,
    )
