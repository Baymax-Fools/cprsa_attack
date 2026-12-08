# Common Prime RSA 攻击工具箱 (`cprsa`)

自己学习 Common Prime RSA 时整理的脚本库，把常见攻击场景都收在一起方便做题和复现。参数模型如下：

```
p = 2ga + 1,  q = 2gb + 1,  gcd(p - 1, q - 1) = 2g
N = 2g(2gab + a + b) + 1,   λ(N) = 2gab,   γ = log_N g,   δ = log_N d
```

覆盖 [qsdz 的 Common Prime RSA 笔记](https://hasegawaazusa.github.io/common-prime-rsa.html) 里的几种场景，以及 Zheng 2024 (eprint 2023/1330) 的小私钥三元格攻击。

## 软件环境

代码本身是纯 Python 标准库写的，尽量少折腾依赖：

| 组件 | 是否必需 | 说明 |
|---|---|---|
| **Python 3.8+** | 必需 | 零三方库依赖，不需要装 `pycryptodome` 或 `gmpy2`。除格攻击外的 5 个攻击臂在任何系统上都能直接跑。 |
| **SageMath** | 仅格攻击需要 | 跑 `mumtaz_luo` 三元格（LLL / BKZ / `GF(p)` 求簇）时由 Python 子进程调用，实测版本 **10.9**。没有 SageMath 时其余功能正常，`test_all.py` 会自动跳过格攻击。 |
| **WSL2 (Windows 用户)** | Windows 跑格攻击需要 | Windows 下装一个 WSL 发行版（比如 Arch 或 Ubuntu）并在里面装好 SageMath 即可。代码会自动探测 WSL 里的 `sage` 并转换路径，一般不用手动配环境变量。 |
| `yafu` / `gmp-ecm` | 可选（外部） | `factor_nm1` 纯 Python 分解 `(N-1)/2` 吃力时（比如 $g$ 超过 40 多 bit），可以自己拿外部工具分解出 $g$ 再喂给 `known_g`。 |

如果自动探测找不到 `sage`，手动指一下环境变量就行：

```bash
# Linux / WSL 内
export CPRSA_SAGE=sage

# Windows (CMD / PowerShell) 指定 WSL 里的 sage
set CPRSA_SAGE=wsl -d arch --exec sage
# PowerShell: $env:CPRSA_SAGE = "wsl -d arch --exec sage"
```

作者本机实测环境：Windows 11 + WSL2 Arch Linux / SageMath 10.9 / Python 3.13.0 (Win) & 3.14.6 (WSL) / 16 核 7GB RAM。下面“实测边界”里的耗时都是在这台机器上跑出来的。

## 安装与启动

装成包后任意目录都能敲 `cprsa` 命令（也能在解题脚本里 `import cprsa`）：

```bash
pip install -e .       # 开发模式安装；或者 pip install .
cprsa doctor           # 检查 Python 和 SageMath（含 WSL）通不通
```

不想安装的话，在仓库根目录把下面的 `cprsa` 换成 `python cprsa.py` 或 `python -m cprsa` 效果完全一样。

### 命令行用法

```bash
# 1. 不带参数直接进交互菜单（可输文件路径，或直接粘贴多行 N=... e=... c=...）
cprsa

# 2. 先看题面指纹和界限（不跑耗时攻击，秒出结果）
cprsa analyze chal.txt
cprsa analyze --N <N> --e <e>

# 3. 自动按成本从低到高跑一遍，顺便解出明文
cprsa auto chal.txt
cprsa auto --N <N> --e <e> --c <c>
cat chal.txt | cprsa auto -                 # 也支持管道输入
cprsa auto chal.txt --deep --timeout 1800   # 格攻击加上 125 维 (4,0)
cprsa auto chal.txt --json                  # 输出 JSON 方便其他脚本接

# 4. 明确知道类型时直接调单臂
cprsa attack wiener --N <N> --e <e> --c <c>
cprsa attack known_g --N <N> --g <g> --e <e> --c <c>
cprsa attack known_ab --N <N> --a <a> --b <b>
cprsa attack mumtaz_luo --N <N> --e <e> --dbits 192 --gbits 412 --ladders 2,0 3,0
cprsa attack rho --N <N> --timeout 300
cprsa attack factor_nm1 --N <N> --timeout 120

# 5. 自测与生成测试样例
cprsa bench            # 跑 examples/*.json 看耗时
python test_all.py     # 跑 examples + 边界单元测试
cprsa gen              # 重新生成 examples/*.json
```

### Python 里直接导入

做题写 exp 时可以直接调用：

```python
from cprsa import analyze, auto_attack

# 看下 γ 估计和各攻击理论/实测上界
diag = analyze(N, e=e)
print(diag.gamma, diag.wiener_dbits, diag.ml_64_dbits)

# 自动选臂 + 解密
res = auto_attack(N, e=e, c=c, timeout=300)
if res.ok:
    print(res.arm, res.p, res.q, res.d)
    print(res.plaintext_bytes)
```

也可以单独调某一条臂：

```python
from cprsa import (
    attack_wiener,       # (N, e) -> (p, q, d) | None
    attack_known_g,      # (N, g) -> (p, q) | None
    attack_known_ab,     # (N, a, b) -> (p, q) | None
    attack_rho,          # (N, timeout_sec=300) -> (p, q) | None
    attack_factor_nm1,   # (N, timeout_sec=120) -> (p, q) | None
    attack_mumtaz_luo,   # (N, e, dbits, gbits, ladders=...) -> (p, q, d) | None
)
```

以一道 XSWCTF 真题为例（$N$ 1024 bit，$e$ 612 bit）：$e$ 比 $N$ 短一大截，说明大概是小私钥共素数 RSA，`gbits ≈ 1024 - 612 = 412`（$\gamma \approx 0.40$），直接 `auto_attack(N, e=e, c=c)` 跑 64 维格大概 27 秒就能出 flag。

## 场景速查表

拿到题先看已知什么，未知 $g$ 但给了较大 $e$（介于 $N^{0.5}$ 和 $N$ 之间）时，一般按 `gbits ≈ N.bit_length() - e.bit_length()` 估一下 $\gamma$：

| 已知条件 | 适用范围 | 做法 | 耗时量级 | 对应模块 |
|---|---|---|---|---|
| 已知 `a, b` | 任意 | 解二次方程 $4abg^2 + 2(a+b)g - (N-1) = 0$ | 毫秒 | `cprsa/known_ab.py` |
| 已知 `g` | $a+b < 2g$（含 $\gamma \ge 1/4$ 及 $g < a+b < 2g$） | $M = (N-1)/2g = 2gu + v$，此时 $c=0$ 直接解 $x^2 - vx + u = 0$ | 毫秒 | `cprsa/known_g.py` |
| 已知 `g` | $a+b \ge 2g$（$\gamma < 1/4$） | 由 $p+q \ge 2\sqrt{N}$ 算精确下界 $c_{\min}$，在窄窗口里跑 BSGS | $O(N^{1/4-\gamma})$ | `cprsa/known_g.py` |
| 小私钥 `d`（小 $\gamma$） | $\delta < \frac{1}{4} - \frac{\gamma}{2}$ | 共素数变体 Wiener：对 $e/N$ 连分数分母 $D'$ 取 $\gcd(D', (N-1)/2)$ 剥出 $g, d$ | 毫秒（纯 Python） | `cprsa/wiener.py` |
| 小私钥 `d`（中大 $\gamma$） | $\delta < \text{Zheng 2024 界}$ | Mumtaz–Luo / Jochemsz–May 三元格（LLL/BKZ + `GF(p)` 求根） | 27 维秒级 / 64 维 ~30s / 125 维 ~20-60m | `cprsa/mumtaz_luo.py` + `.sage` |
| 无 `g`，$\gamma \to 1/2$ | $g$ 很大（$\gamma \gtrsim 0.47$） | Mckee–Pinch Pollard rho，$f(x) = x^{N-1} + c$ | $O(N^{1/4-\gamma/2})$ | `cprsa/rho_mckee_pinch.py` |
| 无 `g`，$\gamma$ 很小 | $g \lesssim 44$ bit | 剥小素数 + Brent Pollard rho 分解 $(N-1)/2$ 找候选 $g$，再链到 `known_g` | 取决于 $g$ | `cprsa/factor_nm1.py` |

小私钥两套方法刚好互补：$\gamma \lesssim 0.18$ 时纯 Python 的 Wiener 界 $\frac{1}{4} - \frac{\gamma}{2}$ 比 Zheng 2024 格界 $\frac{4 + 4\gamma - \sqrt{4\gamma^2 + 20\gamma + 13}}{4}$ 更高还不用开 Sage；$\gamma \gtrsim 0.18$ 之后格攻击界占优（$\gamma > 0.3$ 时为 $\frac{4\gamma+1}{11}$）。

## 几个实现细节与踩过的坑

- **`known_g` 的窗口压缩**：$M = (N-1)/(2g) = 2gu + v$，则 $a+b = v + 2gc, ab = u - c$。只要 $a+b < 2g$ 就有 $c = 0$，一步二次方程解完（旧写法分 $g > a+b$ 和 $g = a+b$，会漏掉 $g < a+b < 2g$ 这段）。当 $c \ge 1$ 时，由 $p+q \ge 2\sqrt{N}$ 可以推出严格整数下界 $c_{\min}$；常见等长素数满足 $q/p \le 2$，对应 $c \le 1.061\,c_{\min}$，搜索区间比拍脑袋搜 $[2^{\text{cbits}-2}, 2^{\text{cbits}+2}]$ 窄了约一百倍。
- **LLL 之后怎么求根**：直接拿短向量还原的多项式在 $\mathbb{Q}$ 上算 Gröbner 基会系数膨胀卡死。做法是取大于所有根界的大素数 `modp`，把多项式映到 $\mathrm{GF}(p)$ 上求零维理想簇，再逐点验证收尾。另外原多项式 $f(x_1, x_2, x_3)$ 在整数上本来就严格等于 0，把它一起放进理想里后，只需要 2 个满足 Howgrave-Graham 的独立短向量就能解，不容易在临界点误丢结果。
- **`sage foo.sage` 的入口坑**：Sage 直接跑 `.sage` 时脚本被加载在 `sage.all` 里，`__name__` 不是 `'__main__'`，所以入口判断写成 `if __name__ in ('__main__', 'sage.all', '__mp_main__'):`。
- **BKZ 后端**：矩阵条目超过 3kb 时 fpylll 默认双精度会直接 `RuntimeError: Aborted`，改用 NTL 后端（精确算术）才能稳定跑完，不过实测 BKZ 并不能推高 125 维的截止线。
- **`factor_nm1` 的小素数残片**：$a, b$ 都是奇数时 $h = 2gab + a + b$ 为偶数，必须先把 $(N-1)/2$ 里的小素因子彻底剥干净再进 rho，不然会把 `2 * 大素数` 反复拆成大素数白跑几十秒 rho。

## 实测边界

用可复现的固定种子实例跑了一轮压测，记录下实际能打到哪（理论界按 Zheng 2024 计算，维度公式 $\omega = (s+1)^2(s+t+1)$）：

### Mumtaz–Luo 三元格（$\gamma = 0.40$，LLL）

| $N$ 位宽 | `(s, t)` / 维度 | 最深成功 | 首个失败 | $\delta$ 截止 / 占理论界 | 单次耗时 |
|---|---|---|---|---|---|
| 1024 | `(2,0)` 27 维 | d=175 | d=178 | 0.171 / 72% | 3–9s |
| 1024 | `(3,0)` 64 维 | d=192 | d=196 | 0.188 / 79% | 23–30s |
| 1024 | `(4,0)` 125 维 | d=200 (1322s) | d=205 (1165s) | 0.196–0.200 / 83–85% | ~20–23min |
| 1024 | `(3,1)` 80 维 / `(3,2)` 96 维 | — | d=196 | ≤0.19 | 81s / 254s |
| 1024 | `(4,1)` 150 维 | — | d=210 (3781s 跑完无解) | <0.205 / <87% | ~63min |
| 1024 | `(4,0)` 125 维 `@γ=0.45` | d=216 (1266s) | — | 0.211 / 82.8% | ~21min |
| 2048 | `(2,0)` 27 维 | d=320 | — | 0.156 / 66% | 11–13s |
| 2048 | `(3,0)` 64 维 | d=380 | — | 0.186 / 79% | 78–87s |
| 2048 | `(4,0)` 125 维 | d=400 (3058s) | d=410 (2785s 跑完无解) | 0.195–0.200 / 82.6–84.7% | ~51–68min |

对照 Zheng 2024 表 1 的低 $\gamma$ 行复刻情况：

| 论文行 | 论文标注 `(s,t)` | 实测 `(2,1)` 36 维 | 实测 `(3,0)` 64 维 |
|---|---|---|---|
| `@1024 γ=0.20, d=118` | `(2,1)` | 失败 (4.5s) | 成功 (23.7s) |
| `@1024 γ=0.25, d=134` | `(2,1)` | 失败 (3.4s) | 成功 (26.8s) |
| `@1024 γ=0.30, d=145` | — | 成功 (8.8s) | 成功 (27.0s) |
| `@2048 γ=0.20, d=236` | `(2,1)` | 成功 (14.1s) | 成功 (59.9s) |
| `@2048 γ=0.25, d=268` | `(2,1)` | 失败 (6.2s) | 成功 (68.2s) |
| `@2048 γ=0.30, d=295` | `(2,1)` | 成功 (13.5s) | 成功 (65.7s) |

几点实测结论：
1. **64 维 `(3,0)` 最划算**：1024 和 2048 位下都稳在理论界 ~79%，低 $\gamma$ 也能兜底；125 维 `(4,0)` 只多换来 4–6% 的深度，耗时翻 50 倍。
2. **`t != 0` 在 $\gamma > 0.3$ 没用**：`(3,1)` / `(3,2)` / `(4,1)` 全败，和论文里 $\gamma > 0.3$ 时最优 $\tau = 0$ 一致；`(2,1)` 只在低 $\gamma$ 边缘偶发有效。
3. **BKZ 过不了 85% 的墙**：NTL BKZ-20/25 在 125 维失败点上完整跑完依然无解，限制来自格构造本身。
4. **纯 Python 臂（$N = 2048$）**：`known_g` 紧缩 BSGS 在 $\gamma = 0.240$ 耗时 **6.2s**（优化前 51.5s），$\gamma = 0.239$ 耗时 **16.1s** 解出；`rho` 在 $\gamma = 0.495$ 仅 0.3s、$\gamma = 0.49$ 约 41s；`wiener` 在 $\gamma = 0.10, d = 180\text{ bit}$ 约 0.2s。

## 目录结构

```
cprsa/
  __init__.py          # 包入口，导出所有攻击函数和诊断/自动求解接口
  __main__.py          # python -m cprsa
  cli.py               # 命令行子命令 (auto/analyze/attack/doctor/bench/gen) + 交互菜单
  solver.py            # 参数指纹分析 analyze() 与自动调度 auto_attack()
  common.py            # MR 素性检测 / 二次方程 / 密钥解密 / 题面解析 / 理论界公式
  wiener.py            # 小私钥 Wiener 连分数变体
  known_g.py           # 已知 g：统一 c=0 直解 + 紧缩下界 BSGS
  known_ab.py          # 已知 a, b：二次方程
  rho_mckee_pinch.py   # γ -> 1/2：Mckee-Pinch Pollard rho
  factor_nm1.py        # γ 过小：剥小素数 + Brent rho 分解 (N-1)/2
  mumtaz_luo.py        # 小私钥格攻击 Python 封装（自动探测原生/WSL Sage）
  mumtaz_luo.sage      # 三元格构造 / LLL或BKZ / GF(p) 求根（随包打包）
  gen_examples.py      # 生成测试样例 -> ./examples/
cprsa.py               # 仓库根兼容入口，等价于 cprsa 命令
pyproject.toml         # 打包配置
test_all.py            # 样例端到端回归 + 边界单元测试
examples/*.json        # 测试样例
```

## 参考资料

1. qsdz, 《Common Prime RSA 笔记》 — https://hasegawaazusa.github.io/common-prime-rsa.html
2. M. J. Wiener, *Cryptanalysis of short RSA secret exponents*, IEEE TIT 36(3), 1990.
3. M. Mumtaz, F. Luo, *An improvement over the Jochemsz-May attack on common prime RSA*, Inf. Sci. 538, 2020.
4. M. Zheng, *Revisiting Small Private Key Attacks on Common Prime RSA*, IEEE Access, 2024 (eprint 2023/1330).
5. É. Jochemsz, A. May, *A Strategy for Finding Roots of Multivariate Polynomials with New Applications in Attacking RSA Variants*, ASIACRYPT 2006 (eprint 2006/216).

## License

MIT — 仅用于密码学学习与 CTF。
