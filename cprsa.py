# -*- coding: utf-8 -*-
"""
Common Prime RSA Attack Toolkit —— 主入口 (菜单 / 自动模式)
覆盖场景(与博客一一对应): 已知g(两分支+边界) / 已知a,b / 小私钥d·大e
(Mumtaz-Luo格, 需Sage) / γ→1/2(Mckee-Pinch rho) / γ过小(分解N-1).
纯 Python 标准库实现; 格攻击臂自动检测并调用 sage.
"""
import sys

from known_g import attack_known_g
from known_ab import attack_known_ab
from rho_mckee_pinch import attack_rho
from factor_nm1 import attack_factor_nm1
from mumtaz_luo import attack_mumtaz_luo, sage_available

BANNER = """
==============================================
   Common Prime RSA Attack Toolkit (共素数RSA攻击工具箱)
   p = 2ga+1, q = 2gb+1, gcd(p-1,q-1) = 2g
==============================================
[1] 已知 g          -> 二次方程 / BSGS (γ<1/4)
[2] 已知 a, b       -> 二次方程 (秒级)
[3] 小私钥 d (大 e) -> Mumtaz-Luo 三元格 (需 SageMath)
[4] γ→1/2           -> Mckee-Pinch Pollard rho
[5] γ 过小          -> 分解 (N-1)/2 得 g, 链到 [1]
[6] 自动模式        -> 按成本从低到高依次尝试
[7] 重新生成测试样例
[0] 退出
"""


def ask_int(name, optional=False):
    while True:
        s = input("%s%s = " % (name, " (回车跳过)" if optional else "")).strip().replace(" ", "").replace("L", "")
        if not s:
            if optional:
                return None
            print("    必填"); continue
        try:
            return int(s, 0) if s.lower().startswith(("0x", "0o", "0b")) else int(s)
        except ValueError:
            print("    无法解析为整数, 请重输")


def decrypt_and_print(N, c, d):
    m = pow(c, d, N)
    try:
        from Crypto.Util.number import long_to_bytes
        print("[+] 明文(bytes):", long_to_bytes(m))
    except ImportError:
        print("[+] 明文(hex): %x" % m)


def show_result(res, c=None, N=None):
    if not res:
        print("[-] 攻击失败")
        return False
    p, q = res[0], res[1]
    print("[+] p =", p)
    print("[+] q =", q)
    d = res[2] if len(res) > 2 else None
    if d:
        print("[+] d =", d)
    if c is not None and d:
        decrypt_and_print(N, c, d)
    return True


def opt_cipher():
    return ask_int("密文 c", optional=True)


def menu_known_g():
    N, g = ask_int("N"), ask_int("g")
    show_result(attack_known_g(N, g), opt_cipher(), N)


def menu_known_ab():
    N, a, b = ask_int("N"), ask_int("a"), ask_int("b")
    show_result(attack_known_ab(N, a, b), opt_cipher(), N)


def menu_rho():
    N = ask_int("N")
    print("    (γ=0.48@1024bit 秒级; γ≤0.43 基本不可行, 默认超时 300s)")
    show_result(attack_rho(N, timeout_sec=300), opt_cipher(), N)


def menu_nm1():
    N = ask_int("N")
    show_result(attack_factor_nm1(N, timeout_sec=120), opt_cipher(), N)


def menu_lattice():
    N, e = ask_int("N"), ask_int("e")
    dbits, gbits = ask_int("dbits(d的位数估计)"), ask_int("gbits(g的位数估计)")
    print("    维度参考: (2,0)=27维 ~2s  (3,0)=64维 ~20s  (4,0)=125维 ~20min")
    res = attack_mumtaz_luo(N, e, dbits, gbits)
    show_result(res, opt_cipher(), N)


def menu_auto():
    print("--- 自动模式: 信息给得越多, 试的臂越多 ---")
    N = ask_int("N")
    e = ask_int("e", optional=True)
    c = ask_int("密文 c", optional=True)
    g = ask_int("g (已知则填)", optional=True)
    a = ask_int("a (已知则填)", optional=True)
    b = ask_int("b (已知则填)", optional=True) if a is not None else None
    dbits = ask_int("dbits(d位数估计, 可选)", optional=True)
    gbits = ask_int("gbits(g位数估计, 可选)", optional=True)
    arms = []
    if a is not None and b is not None:
        arms.append(("known_ab", lambda: attack_known_ab(N, a, b)))
    if g is not None:
        arms.append(("known_g", lambda: attack_known_g(N, g)))
    if e is not None and dbits and gbits:
        arms.append(("mumtaz_luo", lambda: attack_mumtaz_luo(N, e, dbits, gbits)))
    elif e is not None and sage_available():
        print("[!] 格攻击臂需要 dbits/gbits 估计 (本次未提供, 自动模式跳过)")
    arms.append(("factor_nm1", lambda: attack_factor_nm1(N, timeout_sec=60)))
    arms.append(("rho(gamma->1/2)", lambda: attack_rho(N, timeout_sec=120)))
    for name, fn in arms:
        print("\n>>> 尝试 %s ..." % name)
        try:
            res = fn()
        except KeyboardInterrupt:
            print("    跳过"); continue
        if show_result(res, c, N) if res else False:
            print("\n[✓] 由 %s 臂解决" % name)
            return
    print("\n[-] 所有臂均失败. 建议: 检查参数 / 提供更多信息(g,a,b,dbits,gbits) / 用 SageMath 跑格攻击")


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("-h", "--help"):
        print(__doc__); return
    while True:
        print(BANNER)
        try:
            ch = input("选择> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if ch == "0":
            break
        elif ch == "1":
            menu_known_g()
        elif ch == "2":
            menu_known_ab()
        elif ch == "3":
            menu_lattice()
        elif ch == "4":
            menu_rho()
        elif ch == "5":
            menu_nm1()
        elif ch == "6":
            menu_auto()
        elif ch == "7":
            import gen_examples
            gen_examples.main()
        else:
            print("无效选择")


if __name__ == "__main__":
    main()
