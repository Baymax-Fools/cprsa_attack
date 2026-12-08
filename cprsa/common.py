# -*- coding: utf-8 -*-
"""公共基础工具: 素性检测 / 二次方程 / 密钥恢复与解密 / 题面解析 / 理论界计算"""
import json
import math
import os
import random
import re


def _sieve(limit):
    flags = bytearray([1]) * (limit + 1)
    flags[0:2] = b"\x00\x00"
    for i in range(2, int(limit ** 0.5) + 1):
        if flags[i]:
            flags[i * i:: i] = bytearray(len(flags[i * i:: i]))
    return tuple(i for i in range(limit + 1) if flags[i])


_TRIAL = _sieve(1000)  # 预筛: 随机候选 ~85% 有 <1000 的小因子, 试除远快于 MR
# 前 12 个素数作基底对所有 n < 3,317,044,064,679,887,385,961,981 确定性判定 (Sorenson & Webster 2015)
_DET_LIMIT = 3317044064679887385961981
_DET_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def is_probable_prime(n, rounds=16):
    """试除预筛 + Miller-Rabin. 对 < 3.317e24 使用前 12 素数固定基底作确定性判定."""
    if n < 2:
        return False
    for p in _TRIAL:
        if n % p == 0:
            return n == p
        if p * p > n:
            return True
    d, s = n - 1, 0
    while (d & 1) == 0:
        d >>= 1
        s += 1
    bases = _DET_BASES if n < _DET_LIMIT else (random.randrange(2, n - 1) for _ in range(rounds))
    for a in bases:
        if a >= n:
            continue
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
    den = 2 * a
    for num in (-b + r, -b - r):
        if num % den == 0:
            q = num // den
            if q not in roots:
                roots.append(q)
    return roots


def finish(N, g, a, b):
    """收尾: p=2ga+1, q=2gb+1, 验证 p*q==N. 成功返回 (p,q), 否则 None."""
    if g <= 0 or a <= 0 or b <= 0:
        return None
    p, q = 2 * g * a + 1, 2 * g * b + 1
    if p > 1 and q > 1 and p * q == N:
        return p, q
    return None


def extract_cprsa_params(p, q):
    """由 (p, q) 反推共素数结构 (g, a, b): 2g = gcd(p-1, q-1), p=2ga+1, q=2gb+1."""
    g2 = math.gcd(p - 1, q - 1)
    if g2 < 2 or (g2 & 1):
        return None
    g = g2 // 2
    return g, (p - 1) // g2, (q - 1) // g2


def factor_from_ed(N, e, d, tries=64):
    """已知 (N, e, d) 满足 ed ≡ 1 (mod λ(N)), 毫秒级随机平方根分解 N -> (p, q) | None."""
    N, e, d = int(N), int(e), int(d)
    k = e * d - 1
    if k <= 0 or (k & 1):
        return None
    s = 0
    t = k
    while (t & 1) == 0:
        t >>= 1
        s += 1
    for a in (2, 3, 5, 7, 11, 13):
        if a >= N:
            break
        g = math.gcd(a, N)
        if 1 < g < N:
            return g, N // g
        x = pow(a, t, N)
        if x in (1, N - 1):
            continue
        for _ in range(s - 1):
            y = x * x % N
            if y == 1:
                g = math.gcd(x - 1, N)
                if 1 < g < N:
                    return g, N // g
                break
            x = y
            if x == N - 1:
                break
    for _ in range(tries):
        a = random.randrange(2, N - 1)
        g = math.gcd(a, N)
        if 1 < g < N:
            return g, N // g
        x = pow(a, t, N)
        if x in (1, N - 1):
            continue
        for _ in range(s - 1):
            y = x * x % N
            if y == 1:
                g = math.gcd(x - 1, N)
                if 1 < g < N:
                    return g, N // g
                break
            x = y
            if x == N - 1:
                break
    return None


def n_random_bits(k):
    """等价 pycryptodome 的 getRandomNBitInteger: [2^(k-1), 2^k) 内随机整数."""
    return random.randrange(1 << (k - 1), 1 << k)


def bytes_to_int(b):
    return int.from_bytes(b, "big")


def int_to_bytes(n):
    """纯标准库 long_to_bytes: 非负整数转大端字节串."""
    n = int(n)
    if n < 0:
        raise ValueError("int_to_bytes expects non-negative integer")
    if n == 0:
        return b"\x00"
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def decrypt_rsa(N, c, d=None, e=None, p=None, q=None):
    """解密 RSA 密文 c, 返回 (m_int, m_bytes, d_used). 若无 d 可由 (e, p, q) 自动反推."""
    N, c = int(N), int(c)
    if d is None:
        if e is None or p is None or q is None:
            return None
        e, p, q = int(e), int(p), int(q)
        lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
        try:
            d = pow(e, -1, lam)
        except ValueError:
            phi = (p - 1) * (q - 1)
            d = pow(e, -1, phi)
    else:
        d = int(d)
    m = pow(c, d, N)
    return m, int_to_bytes(m), d


def zheng_delta_bound(gamma):
    """Zheng 2024 (eprint 2023/1330) 修正 Mumtaz-Luo 理论 δ 上界.
    γ <= 0.3: (4 + 4γ - sqrt(4γ² + 20γ + 13)) / 4
    γ >  0.3: (4γ + 1) / 11
    """
    if gamma <= 0.0:
        return (4.0 - math.sqrt(13.0)) / 4.0
    if gamma <= 0.3:
        return (4.0 + 4.0 * gamma - math.sqrt(4.0 * gamma * gamma + 20.0 * gamma + 13.0)) / 4.0
    return (4.0 * gamma + 1.0) / 11.0


def wiener_delta_bound(gamma):
    """Common Prime RSA Wiener 连分数理论 δ 上界: max(0, 1/4 - γ/2)."""
    return max(0.0, 0.25 - 0.5 * gamma)


def parse_int(val):
    """解析十进制/十六进制/二进制/八进制整数, 容忍空格、下划线、末尾 L 与逗号."""
    if isinstance(val, bool):
        raise ValueError("boolean is not an integer parameter")
    if isinstance(val, int):
        return val
    s = str(val).strip().rstrip(",;").strip()
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        s = s[1:-1].strip()
    s = s.replace(" ", "").replace("_", "")
    if s.endswith(("L", "l")) and not s.lower().startswith("0x"):
        s = s[:-1]
    if not s:
        raise ValueError("empty integer string")
    return int(s, 0) if s.lower().startswith(("0x", "0o", "0b")) else int(s, 10)


_FIELD_ALIASES = {
    "n": "N",
    "modulus": "N",
    "e": "e",
    "pub": "e",
    "c": "c",
    "ct": "c",
    "cipher": "c",
    "ciphertext": "c",
    "g": "g",
    "a": "a",
    "b": "b",
    "d": "d",
    "dbits": "dbits",
    "gbits": "gbits",
    "abits": "abits",
    "bbits": "bbits",
}

_ASSIGN_RE = re.compile(
    r"(?:^|[\s,;])([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*"
    r"((?:0[xXoObB][0-9a-fA-F_]+|[0-9][0-9_]*)[lL]?)"
)


def parse_challenge_text(text, include_truth=False):
    """从 JSON 或常见 CTF 题面文本 (N = ...\ne = ...\nc = ...) 提取参数字典.

    默认不读取 examples/*.json 中的 truth 字段, 避免自动攻击作弊;
    若 include_truth=True (仅用于已知样例自测/演示) 才会合入 truth.
    """
    raw = text.strip()
    if not raw:
        return {}
    out = {}
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            for k, v in obj.items():
                canon = _FIELD_ALIASES.get(k.lower())
                if canon and v is not None:
                    try:
                        out[canon] = parse_int(v)
                    except ValueError:
                        pass
            if include_truth and isinstance(obj.get("truth"), dict):
                for k, v in obj["truth"].items():
                    canon = _FIELD_ALIASES.get(k.lower())
                    if canon and canon not in out and v is not None:
                        try:
                            out[canon] = parse_int(v)
                        except ValueError:
                            pass
            for meta in ("scenario", "attack", "note"):
                if meta in obj:
                    out["_" + meta] = obj[meta]
            return out
    # 逐行去掉 # 和 // 注释后正则提取 key = value / key: value
    cleaned_lines = []
    for line in raw.splitlines():
        line = re.sub(r"(?:#|//).*$", "", line)
        cleaned_lines.append(line)
    cleaned = "\n".join(cleaned_lines)
    for m in _ASSIGN_RE.finditer(cleaned):
        key, val = m.group(1).lower(), m.group(2)
        canon = _FIELD_ALIASES.get(key)
        if canon:
            try:
                out[canon] = parse_int(val)
            except ValueError:
                pass
    return out


def load_challenge(path_or_text, include_truth=False):
    """若参数是可读文件路径则读文件解析, 否则当作题面文本直接解析."""
    if isinstance(path_or_text, str) and len(path_or_text) < 512 and os.path.isfile(path_or_text):
        with open(path_or_text, "r", encoding="utf-8", errors="replace") as fp:
            return parse_challenge_text(fp.read(), include_truth=include_truth)
    return parse_challenge_text(str(path_or_text), include_truth=include_truth)
