# Common Prime RSA Attack Toolkit

针对 **共素数 RSA (Common Prime RSA)** 的攻击工具箱：`p = 2ga+1, q = 2gb+1`（`gcd(p−1, q−1) = 2g`），覆盖 [qsdz 博客《Common Prime RSA》](https://hasegawaazusa.github.io/common-prime-rsa.html)中描述的全部攻击场景。纯 Python 标准库实现（Python ≥ 3.8，无 gmpy2/pycryptodome 依赖），格攻击臂自动调用 SageMath。

An attack toolkit for Common Prime RSA (`p = 2ga+1, q = 2gb+1`). Pure-Python (stdlib only) implementations of every attack described in [qsdz's blog post](https://hasegawaazusa.github.io/common-prime-rsa.html), plus a menu / auto-mode dispatcher. The lattice arm shells out to SageMath when available.

## 攻击场景速查表 / Which attack should I use?

已知量 / 先看 γ = log_N g（g 未知时可由 g 的位数 / N 的位数估计）:

| 场景 | 条件 | 方法 | 复杂度 | 本项目模块 |
|---|---|---|---|---|
| 已知 `a, b` | — | 解二次方程 `4abg²+2(a+b)g−(N−1)=0` | 多项式 | `known_ab.py` |
| 已知 `g`, γ > 1/4 | `g > a+b` | `M=(N−1)/2g`, `c=a+b=M mod g`, 解二次方程 | 多项式 | `known_g.py` |
| 已知 `g`, γ < 1/4 | `g < a+b` | `y = x^(2g)`, BSGS 求 `c` (`a+b = v+2gc`) | O(N^(1/4−γ)) | `known_g.py` |
| 已知 `g`, γ ≈ 1/4 | 边界 | 解 `2a²−2ga+(N−1)/(2g²)−1=0` | 多项式 | `known_g.py` |
| γ → 1/2 | 大 g | Mckee–Pinch Pollard rho, `f(x)=x^(N−1)+3` | O(N^(1/4−γ/2)) | `rho_mckee_pinch.py` |
| γ 很小 (≲0.15) | 小 g | 分解 `(N−1)/2 = g·h` 得 `g`，链到"已知 g" | 取决于 g 大小 | `factor_nm1.py` |
| 小私钥 `d` (大 `e`) | δ < (4γ+1)/11 | Mumtaz–Luo / Jochemsz–May 三元格 (LLL) | 见下 | `mumtaz_luo.py` + `.sage` |

> 注：经典 Wiener 连分数**不能**直接搬到共素数 RSA（λ(N) = N/(2g)，`e/N` 的渐进分数还原出的是 `d·2g` 而非 `d`），因此小 `d` 场景统一走格攻击臂（博客 §3.5）。界限参考：Wiener δ < 1/4−γ/2，Hinek δ < γ²，修正 Mumtaz–Luo 界 δ < (4γ+1)/11（Zheng 2024）。

## 使用 / Usage

```bash
# 交互菜单 (按场景选择或自动模式)
python cprsa.py

# 端到端自测 (生成样例 -> 逐臂攻击 -> 校验 p,q)
python gen_examples.py
python test_all.py            # 无 sage 时格攻击臂自动 SKIP
python test_all.py ex_lattice # 只跑格攻击样例

# 单臂直接调用
python known_g.py examples/ex_known_g_big.json
python rho_mckee_pinch.py examples/ex_rho.json
```

### 格攻击臂（小私钥 d, 需 SageMath）

```bash
# Linux / 原生 sage
export CPRSA_SAGE=sage
python test_all.py ex_lattice

# Windows + WSL
set CPRSA_SAGE=wsl -d arch sage
python test_all.py ex_lattice
```

维度阶梯（自动从低到高尝试）: `(s,t)=(2,0)` 27 维（秒级，d 上限约 N^0.145 实测）→ `(3,0)` 64 维（~20s，上限约 N^0.185）→ `(4,0)` 125 维（~20min，上限约 N^0.205）。

## 目录结构 / Layout

```
common.py            # 素性检测(MR+试除预筛) / 整系数二次方程 / 收尾验证
known_g.py           # 已知 g: 二次分支 + 边界分支 + 纯 Python BSGS 分支
known_ab.py          # 已知 a,b: 二次方程
rho_mckee_pinch.py   # γ→1/2: Mckee-Pinch rho (Brent 变体, 批量 gcd)
factor_nm1.py        # γ 小: 试除+rho 分解 (N-1)/2, 链到 known_g
mumtaz_luo.py        # 小 d: 检测 sage -> params.json -> 子进程 -> 解析结果
mumtaz_luo.sage      # 小 d: 三元格构造 / LLL / GF(p) 求根 / 不完全分解收尾
cprsa.py             # 交互菜单 + 自动模式
gen_examples.py      # 按博客生成算法产各场景测试实例(含真值)
test_all.py          # 端到端自测
examples/*.json      # 测试实例 (N, e?, c?, truth{g,a,b,p,q,h})
```

## 原理与实现要点

- **生成器**: `p=2ga+1, q=2gb+1` 均素、`h=2gab+a+b` 素、`gcd(a,b)=1`；`N−1 = 2gh`、`λ(N)=2gab`、`φ(N)=2gλ`。
- **已知 g, γ<1/4**: `M=(N−1)/(2g)=2gu+v`，则 `a+b=v+2gc`、`ab=u−c`；`y=x^(2g)` 满足 `y^u ≡ y^c (mod N)`（因 `2gab | 2g(u−c)`），BSGS 在 `c ≈ N^(1/2−2γ)` ±2 位窗口内搜 `c`（截断哈希键省内存），再解 `x²−(a+b)x+ab=0`。γ 过小（偏离 1/4）时 `c` 太大，诚实报告不可行并建议格攻击。
- **Mumtaz–Luo 格**: `f(x₁,x₂,x₃)=e²x₁²+e·x₁(x₂+x₃−2)−(x₂+x₃−1)−(N−1)x₂x₃`，根 `(d, ak, bk)`，界 `X₁=N^δ, X₂=X₃=N^(δ−γ+1/2)`；Jochemsz–May 模板选移位集 S/M，LLL 后取短向量还原多项式，在 `GF(p)`（`p > X₂` 的素数）上求簇避免 ℚ 系数膨胀，`k=gcd(ak,bk)` 收尾。可解条件 `det < R^ω` 名义超标 1–4% 时启发式仍常成功。
- **工程细节**: Miller–Robin 加 `<1000` 试除预筛（生成器提速 ~10×）；实例位宽验收放宽 ±1 bit（γ→1/2 时位预算极紧，精确位宽会在角落组合上死循环）。

## 已验证 / Verification

- 纯 Python 五臂（known_ab / known_g 两个分支 / rho / factor_nm1 链）: `test_all.py` 全 PASS（Windows Python 3.13）。
- 格攻击臂: 格构造与求根逻辑与经 WSL SageMath 10.9 端到端验证过的参考实现同源（64 维 LLL ~20s 解出 d），但本仓库的 `mumtaz_luo.sage` 子进程封装未在 CI 环境冒烟——请用上方命令自测。

## 参考 / References

1. qsdz, 《Common Prime RSA 笔记》 — https://hasegawaazusa.github.io/common-prime-rsa.html
2. M. J. Wiener, *Cryptanalysis of short RSA secret exponents*, IEEE TIT 36(3), 1990.
3. M. Mumtaz, F. Luo, *An improvement over the Jochemsz-May attack on common prime RSA*, Inf. Sci. 538, 2020.
4. M. Zheng, *Revisiting Small Private Key Attacks on Common Prime RSA*, IEEE Access, 2024 (eprint 2023/1330) — 修正 Mumtaz–Luo 界并给出本文采用的格构造.
5. É. Jochemsz, A. May, *A Strategy for Finding Roots of Multivariate Polynomials with New Applications in Attacking RSA Variants*, ASIACRYPT 2006 (eprint 2006/216).

## License

MIT — 仅供学习与 CTF 合法用途。
