# -*- coding: utf-8 -*-
"""端到端自测: 对 examples/*.json 逐个跑对应攻击臂, 校验恢复的 p,q 与真值一致.
用法: python test_all.py [子串过滤]   (格攻击臂在无 sage 环境自动跳过)"""
import glob
import json
import os
import sys

from known_g import attack_known_g
from known_ab import attack_known_ab
from rho_mckee_pinch import attack_rho
from factor_nm1 import attack_factor_nm1
from mumtaz_luo import attack_mumtaz_luo, sage_available


def run_one(ex):
    atk, N, t = ex["attack"], ex["N"], ex["truth"]
    if atk == "known_g":
        return attack_known_g(N, t["g"], verbose=False)
    if atk == "known_ab":
        return attack_known_ab(N, t["a"], t["b"], verbose=False)
    if atk == "rho":
        return attack_rho(N, timeout_sec=300, verbose=False)
    if atk == "factor_nm1":
        return attack_factor_nm1(N, timeout_sec=120, verbose=False)
    if atk == "mumtaz_luo":
        if not sage_available():
            return "SKIP"
        res = attack_mumtaz_luo(N, ex["e"], ex["dbits"],
                                t["g"].bit_length(), verbose=False)
        return res[:2] if res else None
    raise ValueError("unknown attack " + atk)


def main():
    flt = sys.argv[1] if len(sys.argv) > 1 else ""
    files = sorted(glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                          "examples", "*.json")))
    ok = bad = skip = 0
    for f in files:
        name = os.path.basename(f)
        if flt and flt not in name:
            continue
        ex = json.load(open(f))
        t = ex["truth"]
        print("==> %s (%s)" % (name, ex["attack"]))
        res = run_one(ex)
        if res == "SKIP":
            print("    SKIP (无 sage)")
            skip += 1
            continue
        if res and set(res[:2]) == {t["p"], t["q"]}:
            print("    PASS")
            ok += 1
        else:
            print("    FAIL  got=%r" % (res,))
            bad += 1
    print("\n汇总: PASS=%d FAIL=%d SKIP=%d" % (ok, bad, skip))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
