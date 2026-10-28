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

维度阶梯（自动从低到高尝试）: `(s,t)=(2,0)` 27 维（秒级）→ `(3,0)` 64 维（20–90s）→ `(4,0)` 125 维（~20–25min）。实测截止线（LLL，2026-10，WSL SageMath 10.9，见「实测边界」节）: 27 维止步 δ≈0.16；64 维止步 δ≈0.185–0.19（理论界的 ~79%，且随 N 等比例缩放）；125 维可再推至 ~81% 但耗时 ×50、87% 两尺度均失败。

## 目录结构 / Layout

```
common.py            # 素性检测(MR+试除预筛) / 整系数二次方程 / 收尾验证
known_g.py           # 已知 g: 二次分支 + 边界分支 + 纯 Python BSGS 分支
known_ab.py          # 已知 a,b: 二次方程
rho_mckee_pinch.py   # γ→1/2: Mckee-Pinch rho (Brent 变体, 批量 gcd)
factor_nm1.py        # γ 小: 剥小素数幂 + 迭代 rho 从 (N-1)/2 收集素数候选 g, 逐个链到 known_g
mumtaz_luo.py        # 小 d: 检测 sage -> params.json -> 子进程 -> 解析结果
mumtaz_luo.sage      # 小 d: 三元格构造 / LLL / GF(p) 求根 / 不完全分解收尾
cprsa.py             # 交互菜单 + 自动模式
gen_examples.py      # 按博客生成算法产各场景测试实例(含真值)
test_all.py          # 端到端自测
examples/*.json      # 测试实例 (N, e?, c?, truth{g,a,b,p,q,h})
```

## 原理与实现要点

- **生成器**: `p=2ga+1, q=2gb+1` 均素、`h=2gab+a+b` 素、`gcd(a,b)=1`；`N−1 = 2gh`、`λ(N)=2gab`、`φ(N)=2gλ`。
- **已知 g, γ<1/4**: `M=(N−1)/(2g)=2gu+v`，则 `a+b=v+2gc`、`ab=u−c`；`y=x^(2g)` 满足 `y^u ≡ y^c (mod N)`（因 `2gab | 2g(u−c)`），BSGS 在 `c ≈ N^(1/2−2γ)` ±2 位窗口内搜 `c`（截断哈希键省内存），再解 `x²−(a+b)x+ab=0`。γ 过小时 `c` 太大（`cbits>44` 即放弃，对应 γ < 0.25−22/log₂N——N=2048 时约 γ<0.239；实测 γ=0.240 解出 51.5s，γ=0.239 触发放弃，边界与公式吻合），诚实报告不可行并建议格攻击。
- **Mumtaz–Luo 格**: `f(x₁,x₂,x₃)=e²x₁²+e·x₁(x₂+x₃−2)−(x₂+x₃−1)−(N−1)x₂x₃`，根 `(d, ak, bk)`，界 `X₁=N^δ, X₂=X₃=N^(δ−γ+1/2)`；Jochemsz–May 模板选移位集 S/M，LLL 后取短向量还原多项式，在 `GF(p)`（`p > X₂` 的素数）上求簇避免 ℚ 系数膨胀，`k=gcd(ak,bk)` 收尾。可解条件 `det < R^ω` 名义超标 1–4% 时启发式仍常成功。
- **工程细节**: Miller–Robin 加 `<1000` 试除预筛（生成器提速 ~10×）；实例位宽验收放宽 ±1 bit（γ→1/2 时位预算极紧，精确位宽会在角落组合上死循环）。

## 已验证 / Verification

- 2026-10-27（WSL Arch · SageMath 10.9 · Python 3.14 · 16 核 7GB）: `test_all.py` **6/6 PASS**（含格攻击臂端到端）。曾修复 `mumtaz_luo.sage` 的 `if __name__ == '__main__'` 在 `sage x.sage` 直跑下不触发的 bug（sage 加载方式下 `__name__=='sage.all'`）。
- p,q≈1024bit（N≈2048）全臂实测: known_g 秒解 γ=0.35、BSGS 支 γ=0.240 51.5s / γ=0.239 诚实放弃；rho γ=0.495 0.3s / γ=0.49 41s；factor_nm1 在 γ=0.02 用 rho 抠出 40-bit 真 `g` 后由 known_g 正确判定不可行并建议格攻击（优雅失败，不挂死）。
- 纯 Python 五臂亦在 Windows Python 3.13 上全 PASS。

## 实测边界 / Measured boundaries

边界战役（2026-10-27，每实例按名字播种可复现，δ=log_N d，理论界 δ<(4γ+1)/11 为 Zheng 2024 修正版）:

### Mumtaz–Luo 格（γ=0.40, e=d⁻¹ mod λ(N)）

| N | (s,t)/维 | 最深成功 | 首个失败 | δ 截止 / 理论占比 | 单次耗时 |
|---|---|---|---|---|---|
| 1024 | (2,0) 27 | d=175 | d=178 | 0.171 / 72% | 3–9s |
| 1024 | (3,0) 64 | d=192 | d=196 | 0.188 / 79% | 23–30s |
| 1024 | (4,0) 125 | d=200 (1322s) | d=205 | 0.196–0.200 / 83–85% | ~20–23min |
| 1024 | (3,1) 80 | — | d=196 (81s) | ≤0.19 / ≤80% | ~80s |
| 1024 | (3,2) 96 | — | d=196 (254s) | ≤0.19 / ≤80% | ~4min |
| 1024 | (4,1) 150 | — | d=210 (3781s, LLL 完整跑完无解) | <0.205 / <87% | ~63min |
| 1024 | (4,0) 125 @γ=0.45 | d=216 (1266s) | — | 0.211 / 82.8% | ~21min |
| 2048 | (2,0) 27 | d=320 | — | 0.156 / 66% | 11–13s |
| 2048 | (3,0) 64 | d=380 | — | 0.186 / 79% | 78–87s |
| 2048 | (4,0) 125 | d=400 (3058s, 超论文最深 d=397) | d=410 (2785s 干净失败), d=420 (5229s 超时强杀) | 0.195–0.200 / 82.6–84.7% | ~51–68min |

论文复刻与校验（Zheng 2024 表 1 低 γ 行, 本实现 @1024 与 @2048）:

| 论文行 | 论文标注 (s,t) | 实测 (2,1) 36维 | 实测 (3,0) 64维 | 判定 |
|---|---|---|---|---|
| @1024 γ=0.20, d=118 | (2,1), 1.2s | ❌ 4.5s (det 超限 +4397 bits) | ✅ 23.7s | d 可复现, 阶梯标注不可 |
| @1024 γ=0.25, d=134 | (2,1), 1.2s | ❌ 3.4s | ✅ 26.8s | 同上 |
| @1024 γ=0.30, d=145 | — | ✅ 8.8s (本文新数据点) | ✅ 27s | γ=0.30 起 36 维复活 |
| @2048 γ=0.20, d=236 | (2,1), 3.6s | ✅ 14.1s | ✅ 59.9s | **可复刻**（与 @1024 同 γ 相反!） |
| @2048 γ=0.25, d=268 | (2,1), 3.3s | ❌ 6.2s | ✅ 68.2s | d 可复现, 阶梯标注不可 |
| @2048 γ=0.30, d=295 | (2,1), 3.1s | ✅ 13.5s | ✅ 65.7s | 可复刻 |

参考 solve.sage（题解原版, 只读交叉验证）在同一实例上也是靠其阶梯链首位 (3,0) 解出——论文表格的 s,t 列与论文自带脚本的默认链 [(3,0),(2,1),(4,0),(2,0)] 不符。低 γ 行的实际工作档是 (3,0) 64 维（**6/6 全解, 跨 N 全 γ 兜底**）; (2,1) 36 维是边缘阶梯——成败随 (N, γ, δ) 的整比特落点波动（@1024 γ=0.20 ❌ 而 @2048 γ=0.20 ✅）, 其 det<R^ω 条件在阈值附近对实际位宽敏感（X₂ 的 +2 slack 在小 N 占比更大）。

要点:

1. **截止线随 N 等比例缩放**——64 维在 N=1024/2048 都停在理论界的 ~79%；Zheng 2024 论文自报的成功点（s=3, d=189@1024）在本实现同级复现（γ=0.40, 27–30s）。
2. **(4,0) 125 维有增益但性价比低**: @1024 把截止线从 δ≈0.188 推到 0.196–0.200（d=200/δ=83% 成功 1322s，d=205/δ=85% 失败 1165s，d=210/δ=87% 失败），代价是耗时 ×50（22min vs 30s）；@2048 上 d=390（81%）✅4080s、**d=400（82.6%）✅3058s 超越论文 @2048/γ=0.40 最深记录 d=397（82%, 4728s）**、d=410（84.7%）❌2785s 干净失败、d=420（87%）5229s 仍不可解——**两个 N 尺度的 125 维截止带一致（83–85%）**, 64 维的 ~79% 是现实性价比甜点（早期 d390a 3600s 预算"超时"为饿死假象, 论文校准后 5400s 预算下解出）。
3. **t≠0 移位阶梯（Zheng 2024 理论界对应的构造）实测不给力**: (3,1) 80 维与 (3,2) 96 维在 d=196（125 维可解点，δ=81%）上均失败（81s / 254s）——t 移位在 s=3 档买不到所需逼近质量，突破 64 维截止线真正需要 s=4 的结构；(4,1) 150 维在 d=210（87%）上 LLL 完整跑完（3781s）仍无解——87% 是 LLL 近似质量的硬墙，不是算力问题。维度公式 (s+1)²(s+t+1) → 27/36/64/80/96/125/150/216。
4. γ 偏离 0.40 时 64 维截止占比收缩（LLL 近似损失随格维度累积）: γ=0.45 最深 d=195（75% 理论, 64 维 30s）；**γ=0.45 的 125 维复刻论文表 1 行 6 成功: d=209（80.1% 理论, 1372s vs 论文 1169s）**；γ=0.30 d=190 失败（64 维 22s、125 维 825s 均败）；γ=0.25 d=182 失败（64 维 20s、125 维 980s 均败，98% 理论仍不可解）。
5. **有限 s 的 det<R^ω 条件只是相对信号**: 精确行列式（含 o(s³) 项）在 γ=0.20/(2,1) 超限 +4397 bits、在 γ=0.30 d=145/(2,1) 也超限 +3665 bits——但后者 LLL 实际解出。论文的 s_j 渐近公式在 s=2~4 时严重失真, 小维度下实践 LLL 远超最坏情形界; det 诊断可用于阶梯间相对比较, 不能做绝对判决。
6. **维度公式与阶梯族**: ω=(s+1)²(s+t+1) → 27/36/64/80/96/125/150/216; 实测甜点 (3,0) 64 维（γ≥0.30 全场能打, 79% 理论）, (2,1) 36 维仅在 γ≥0.30 起效, (4,0) 125 维把截止线推到 83–85% 但耗时 ×50。
7. **BKZ 不移动截止线**: NTL BKZ-20 在 d=205（85%, 3723s）与 d=210（87%, 3683s）两个 125 维点上均完整跑满无解, BKZ-25 在 d=200（83%, 64 维 LLL 失败点）上 148s 无解——83%+ 的墙是格构造渐近不可行, 与基规约质量无关; LLL 与 BKZ 的实测边界一致（冒烟: d=160 BKZ-20 ✅ 8.5s 正常）。
8. **γ=0.45 的 125 维比 γ=0.40 更深**: d=209（80.1%）复刻论文表 1 行 6 ✅1372s; **d=216（82.8%）✅1266s 超越论文 @1024 最深记录 7 bit**——γ 越大 X₂ 越小, 同维度格越容易; 论文 @2048/γ=0.45 的 d=445（85.4%）与我们的 γ=0.45 优势方向一致。

### 纯 Python 臂（N=2048, p,q≈1024bit）

| 臂 | 实测 | 备注 |
|---|---|---|
| known_ab | γ=0.30 (0.0s) ✅ | 二次方程直解 |
| known_g 二次/边界支 | γ=0.35 ×2 (0.0s) ✅ | 多项式分支无压力 |
| known_g BSGS 支 | γ=0.245 (0.1s) ✅, γ=0.242 (3.5s) ✅, γ=0.240 (51.5s) ✅, γ=0.239 ❌ | 放弃线=公式 `cbits>44` ⇔ γ<0.25−22/log₂N≈0.239，实测与公式完全吻合 |
| rho Mckee–Pinch | γ=0.495 (0.3s) ✅, γ=0.49 (41s) ✅ | γ→1/2 时统治性优势 |
| factor_nm1 | γ=0.02: 74.4s 有界退出——rho 抠出 40-bit 真 g, known_g 因 c≈944bit 放弃 → 建议格攻击 | g≲44bit 且 N≤2048 时整臂 ≤2min 有界退出 |

## 参考 / References

1. qsdz, 《Common Prime RSA 笔记》 — https://hasegawaazusa.github.io/common-prime-rsa.html
2. M. J. Wiener, *Cryptanalysis of short RSA secret exponents*, IEEE TIT 36(3), 1990.
3. M. Mumtaz, F. Luo, *An improvement over the Jochemsz-May attack on common prime RSA*, Inf. Sci. 538, 2020.
4. M. Zheng, *Revisiting Small Private Key Attacks on Common Prime RSA*, IEEE Access, 2024 (eprint 2023/1330) — 修正 Mumtaz–Luo 界并给出本文采用的格构造.
5. É. Jochemsz, A. May, *A Strategy for Finding Roots of Multivariate Polynomials with New Applications in Attacking RSA Variants*, ASIACRYPT 2006 (eprint 2006/216).

## License

MIT — 仅供学习与 CTF 合法用途。
