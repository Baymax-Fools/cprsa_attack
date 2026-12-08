# -*- coding: utf-8 -*-
"""
cprsa —— Common Prime RSA 攻击工具箱 (库入口)
参数模型: p = 2ga+1, q = 2gb+1, gcd(p-1, q-1) = 2g

六条攻击臂 + 高层智能入口 (全部可从本包直接导入):
    auto_attack(N, e=..., c=..., ...)      一键诊断并自动编排各臂 + 解密明文
    analyze(N, e=..., g=..., ...)          秒级参数指纹诊断与理论/实测边界评估
    attack_wiener(N, e)                    小私钥 d: 纯 Python 毫秒级共素数 Wiener (δ < 1/4 - γ/2)
    attack_known_g(N, g, ...)              已知 g: 统一二次直解 (a+b<2g) / 紧缩下界 BSGS
    attack_known_ab(N, a, b)               已知 a,b: 二次方程, 毫秒级
    attack_rho(N, timeout_sec=300)         γ→1/2: Mckee-Pinch Pollard rho
    attack_factor_nm1(N, timeout_sec=120)  γ 过小: 预剥小素数 + Brent rho 分解 (N-1)/2 链 known_g
    attack_mumtaz_luo(N, e, dbits, gbits)  小私钥 d·大 e: Mumtaz-Luo 三元格 (需 SageMath, Windows 自动探测 WSL)

启动入口: cprsa / python cprsa.py / python -m cprsa
"""
__version__ = "0.2.0"

from .common import (
    bytes_to_int,
    decrypt_rsa,
    extract_cprsa_params,
    factor_from_ed,
    finish,
    int_to_bytes,
    is_probable_prime,
    load_challenge,
    n_random_bits,
    parse_challenge_text,
    solve_quadratic,
    wiener_delta_bound,
    zheng_delta_bound,
)
from .factor_nm1 import attack_factor_nm1
from .known_ab import attack_known_ab
from .known_g import attack_known_g
from .mumtaz_luo import attack_mumtaz_luo, detect_sage, sage_available
from .rho_mckee_pinch import attack_rho
from .solver import AttackResult, Diagnosis, analyze, auto_attack
from .wiener import attack_wiener

__all__ = [
    "auto_attack", "analyze", "AttackResult", "Diagnosis",
    "attack_wiener", "attack_known_g", "attack_known_ab",
    "attack_rho", "attack_factor_nm1", "attack_mumtaz_luo",
    "detect_sage", "sage_available",
    "is_probable_prime", "solve_quadratic", "finish",
    "extract_cprsa_params", "factor_from_ed", "decrypt_rsa",
    "n_random_bits", "bytes_to_int", "int_to_bytes",
    "parse_challenge_text", "load_challenge",
    "zheng_delta_bound", "wiener_delta_bound",
    "__version__",
]
