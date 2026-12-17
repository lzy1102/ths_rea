## 🚨 仅供学习用途（For Learning Purposes Only）🚨

> **本项目仅供个人学习、协议研究与离线测试使用，禁止用于实盘交易、自动化下单与商业用途。不构成投资建议，使用风险自担；与同花顺及任何券商无关，非官方客户端。阅读下方与文末「免责声明」后方可使用；如不同意，请勿使用本项目。**

---

# ths-trade-client

[![CI](https://github.com/lzy1102/ths_rea/actions/workflows/ci.yml/badge.svg)](https://github.com/lzy1102/ths_rea/actions/workflows/ci.yml) [![Release](https://github.com/lzy1102/ths_rea/actions/workflows/release.yml/badge.svg)](https://github.com/lzy1102/ths_rea/actions/workflows/release.yml) [![PyPI](https://img.shields.io/pypi/v/ths-trade-client.svg)](https://pypi.org/project/ths-trade-client/) ![仅供学习用途](https://img.shields.io/badge/%E4%BB%85%E4%BE%9B%E5%AD%A6%E4%B9%A0%E7%94%A8%E9%80%94-For_Learning_Purposes_Only-red)

> ## ⚠️ 仅供学习用途 — 使用前必读（For Learning Purposes Only）
>
> **本项目仅供个人学习、协议研究与离线测试使用。**
>
> - **禁止用于实盘交易、自动化下单、商业用途，或任何需要资质、授权与合规审批的场景。**
> - 本项目**不构成任何投资建议**，不保证协议可用性、正确性与持续可用性（可能随客户端/柜台版本更新失效）。
> - `buy_market()` / `sell_market()` / `limit_order()` 等接口发出的是**真实委托指令**，可能真实占用资金、成交并产生亏损；后果由使用者自行承担。
> - 使用者须自行评估并承担资金损失、账户限制/封禁、合规与法律风险（包括但不限于违反相关服务条款）；作者不对任何直接或间接损失负责。
> - 本项目与同花顺（xiadan）、任何证券公司**无关、非官方客户端**，不代表其立场。
>
> **下载、复制或使用即视为已阅读并同意上述声明；如不同意，请勿使用本项目。**

同花顺柜台交易协议的**纯 Python 客户端**：登录 → 启动序列 → 预检 → 查询 →
**沪/深 × 买/卖 × 市价/限价（8 种委托组合）**。登录/启动/查询已在实盘柜台验证；
8 种委托组合的报文已按真客户端抓包逐字节复现，并送达柜台业务检查层，
但**从未做过实盘买入/卖出的真实成交验证**（详见下方「尚未完成与未验证事项」）。

- 不依赖同花顺客户端运行（实测：全部 THS 进程退出后裸登录成功）
- 不需要扫码、不需要密码（柜台协议登录帧本身不含密码字段）
- 跨平台：Windows / Linux / WSL / Docker 均实测通过
- 附带**字段提取工具**：别人一条命令即可生成自己的配置（账号/股东号/设备指纹/站点列表）

> ⚠️ **风险提示**：`buy_market()` / `sell_market()` / `limit_order()` 是**真实委托指令**，会真实占用资金/成交。
> 本项目**仅供学习、研究与离线测试**，禁止用于实盘交易、自动化下单与商业用途（详见页首声明与文末「免责声明」）。
> **委托类接口从未有实盘买入/卖出的真实成交验证**，仅到达柜台业务检查层（见下方「尚未完成与未验证事项」）。
> 协议实现自同花顺 Windows 客户端（xiadan.exe）逆向，随客户端版本更新可能失效；使用风险与合规责任由使用者自行承担。

---

## 尚未完成与未验证事项

> ## 🚨 从未做过实盘买入/卖出，没有任何真实成交验证
>
> 已证明的仅限：登录/启动序列/查询在实盘柜台跑通；市价/限价沪深买卖 8 种委托组合的报文模板
> 已按真客户端抓包**逐字节复现**，并发往实盘柜台得到业务检查类应答
> （`资金不足` / `当前账户暂未持仓` / `不在引擎接受订单的时间范围` / `该交易时间段不允许市价` 等，
> 与真客户端在同情形下的应答一致）。这只能证明报文到达业务检查层，**不能证明**
> 在有资金/持仓时可以真实成交，也未验证成交价、成交数量回报与撤单的实盘闭环。
> 本节所列为**仍未完成或未经验证**的范围，与旧文档冲突时以本节与代码为准。

### 交易闭环（柜台客户端 `ths_client/`）

- [ ] **实盘真实成交验证**：市价+限价、沪/深、买+卖共 8 种委托组合，**从未有买入/卖出真实成交记录**（卖出另需实际持仓）
- [ ] **撤单 `cancel(order_id)` 未实现**：命令族（内部 cmd `0x0202`/`0x0302`）已锁定，但柜台在服务层统一拒绝、8 种报文体结果一致；须真实挂一笔远离市价的限价单后撤单抓包才能得报文结构
- [ ] **北交所未支持**：账户无北交所权限（柜台回证券代码/市场不存在）；须开通权限后抓包模板化
- [ ] 查询数值语义未确认：持仓/委托/成交/资金应答的结构已解析，但可用余额、可用数量、持仓量、盈亏等数值字段含义待有资金/持仓账户对比确认；委托/成交查询的日期/分页模板待重抓
- [ ] 创业板/科创板实时行情 `quote()` 取不到最新价（记录布局不同，返回 `last=None`，不猜值）
- [ ] 模拟盘不支持：模拟盘交易通道另用一把 DES 密钥（已确证），抓包无法按实盘密钥解密
- [ ] 错误处理规范化未完成（多数服务端错误仍以文本返回，未统一为异常类型）；站点 DNS 发现与健康探测待做（已有站点列表+故障切换）
- [ ] 连续查询帧风控的柜台真实口径未确证：某些券商连续查询 >7 次回 `非法软件`，本地“上限 7 次 + 间隔 10s 清零”为保守策略，须按券商实测校准

### 行情（`hevo_client/`、`xiadan_quote/`）

- [ ] `hevo_client` 真实账号端到端（登录/K线/实时行情）未验证，缺可用账号密码条件；字段 `48`（涨速）、`264648`、`592888`/`592890`（主力净量/净额）业务语义待与官方客户端逐字段对比
- [ ] `hevo_client` 推送订阅（请求号 `10001`–`10207`）与长连接推送处理未接入；GMS 的 V4 JSON 高层接口未实现（Python 目前走 V2 参数串）
- [ ] `xiadan_quote.XiadanWsClient` 实时连接未实连验证（其 host/port 待在客户端运行时抓取）
- [ ] 原生 8601 日K未实现（公开日K接口 `fetch_daily_bars` 已可用）；8601 记录中 `cell33`/`cell34` 与涨速/主力净量/净额的对应关系待开盘时段验证

### 发布

- [ ] 尚未发布到 PyPI（版本仍为 `0.13.1`）；发版需同步 bump `pyproject.toml` 与 `ths_client/__init__.py` 的版本号并打标签
- [ ] 发布安全审计（`tools/prepublish_audit.py`）仍有存量误报待白名单处理

---

## 目录

1. [尚未完成与未验证事项](#尚未完成与未验证事项)
2. [五分钟上手](#五分钟上手)
3. [Python 版本支持](#python-版本支持)
4. [安装](#安装)
5. [配置（local_profile.json）](#配置local_profilejson)
6. [抓包工具：自动生成配置](#抓包工具自动生成配置)
7. [券商兼容性（换券商怎么办）](#券商兼容性换券商怎么办)
8. [TradeClient API 详解](#tradeclient-api-详解)
9. [市价策略码](#市价策略码)
10. [站点列表与故障切换](#站点列表与故障切换)
11. [设备信息（机器指纹）](#设备信息机器指纹)
12. [推送回报 / 心跳 / 断线重连](#推送回报--心跳--断线重连)
13. [离线测试](#离线测试)
14. [CI 与自动发布](#ci-与自动发布)
15. [安全与开源](#安全与开源)
16. [框架接入示例](#框架接入示例)
17. [常见问题 FAQ](#常见问题-faq)
18. [服务端常见应答对照](#服务端常见应答对照)
19. [包结构与开发](#包结构与开发)
20. [免责声明（仅供学习用途）](#免责声明仅供学习用途)

---

## 五分钟上手
```bash
# 1) 安装（含抓包工具）
pip install "ths-trade-client[capture]"
# 2) 生成配置：开着 xiadan（同花顺下单程序），运行：
ths-capture-profile
#    → 自动抓取并写出 local_profile.json（账号/股东号/设备信息/站点列表）
```
```python
# 3) 使用
from ths_client import TradeClient
cli = TradeClient.from_profile()   # 读 local_profile.json
cli.start()                        # 连接 + 登录 + 启动序列（一行到位）
print(cli.precheck('601398', qty=100)['text'])      # 只读预检（行情/可买数量）
print(cli.buy_market('601398', 100)['text'])        # 真实市价买入 100 股 (沪)
print(cli.buy_market('000001', 100)['text'])        # 深市市价买入 (自动识别市场)
print(cli.sell_market('601398', 100)['text'])       # 真实市价卖出 100 股
cli.close()
```

---

## Python 版本支持

| Python | 状态 | 说明 |
|---|---|---|
| 3.15 | ✅ CI 覆盖 | 2026-10-09 发布；默认 UTF-8 编码，Windows 中文输出无问题 |
| 3.14 | ✅ CI 覆盖 | PEP 649 延迟注解，无影响 |
| 3.13 | ✅ CI 覆盖 | 已移除的 `cgi/telnetlib/distutils` 等本项目均未使用 |
| 3.12 | ✅ CI 覆盖（主力开发版本） | |
| 3.11 / 3.10 | ✅ 可用 | 未列 CI 矩阵 |
| 3.9 | ✅ CI 覆盖 | 依赖地板（pycryptodome 3.x 下限在此版本验证） |
| ≤3.8 | ❌ 不支持 | 3.8 已 EOL；pycryptodome 4.x 也要求 ≥3.9 |

CI 在 **ubuntu(3.9/3.13/3.14/3.15) + windows(3.12/3.15) + macos(3.12)** 上跑 16 项离线回归。
依赖 `pycryptodome>=3.23,<5`；已实测 **3.19 与 4.0.1 的 DES-CBC 密文逐字节一致**，跨版本协议兼容。

> Windows 控制台默认 cp1252 编不了中文 —— 测试脚本与 CI 已强制 UTF-8；
> Python 3.15 起默认编码即 UTF-8，无需额外处理。

---

## 安装

### 方式 1：Git 直装（推荐，尚未发布到 PyPI）

```bash
pip install "ths-trade-client @ git+https://github.com/lzy1102/ths_rea.git"
pip install "ths-trade-client[capture] @ git+https://github.com/lzy1102/ths_rea.git"
pip install "ths-trade-client[legacy] @ git+https://github.com/lzy1102/ths_rea.git"
```

`requirements.txt` 中可写：

```text
ths-trade-client @ git+https://github.com/lzy1102/ths_rea.git
```

要求：Python ≥ 3.9。

### 方式 2：PyPI（发布后可用）

```bash
pip install ths-trade-client              # 仅核心（依赖: pycryptodome）
pip install "ths-trade-client[capture]"   # 核心 + 抓包工具（额外依赖: frida）
pip install "ths-trade-client[legacy]"    # 核心 + 旧版网页登录模块（额外依赖: requests）
```

> 包名已确定为 `ths-trade-client`，但当前尚未上传 PyPI；在此之前请使用方式 1、3 或 4。

### 方式 3：wheel 分发

从 [Releases](https://github.com/lzy1102/ths_rea/releases) 下载 `ths_trade_client-*.whl`：

```bash
pip install ths_trade_client-0.13.1-py3-none-any.whl
```

> Release 资产可能落后于 `main`；需要最新功能时优先方式 1 或方式 4。

或本地构建：

```bash
python -m build            # 产物在 dist/
pip install dist/ths_trade_client-0.13.1-py3-none-any.whl
```

### 方式 4：源码开发

```bash
git clone https://github.com/lzy1102/ths_rea.git
cd ths_rea
pip install -e .
```

安装后校验：

```python
import ths_client
print(ths_client.__version__)          # 0.13.1
from ths_client import TradeClient, load_profile, parse_kv, machine
```

---

## 配置（local_profile.json）

账号信息**不写入代码**。通过参数或本地配置文件传入；配置文件**不入库、不外发**。

### 生成方式

- 推荐：用抓包工具自动生成（见下节）
- 或手工创建 `local_profile.json`（复制 `local_profile.example.json` 修改）：

```json
{
  "zjzh": "12345678",
  "gdzh_sh": "A123456789",
  "gdzh_sz": "0123456789",
  "name": "某某某",
  "deptid": "1302",
  "verinfo": "gtja"
}
```

### 字段说明

| 字段 | 必填 | 说明 |
|---|---|---|
| `zjzh` | ✅ | 资金账号（登录唯一凭证） |
| `gdzh_sh` | ✅ | 上海股东号，**A 开头**（如 A123456789） |
| `gdzh_sz` | ✅ | 深圳股东号，**数字**（如 0123456789） |
| `name` | 推荐 | 户名（GBK 1~6 字节，如 3 个汉字） |
| `deptid` | 可选 | 营业部ID（默认 1302） |
| `verinfo` | 可选 | 券商标记（默认 `gtja`=国泰君安/国泰海通） |
| `host` / `port` | 可选 | 主柜台地址（默认 114.141.180.27:8002） |
| `hosts` | 可选 | 站点列表 `[{"ip","port","name","area"}...]`，用于故障切换 |
| `machine` | 可选 | 设备指纹（抓包提取；没有则程序自动采集本机） |

### 配置文件查找顺序

`TradeClient.from_profile(path)` 按以下顺序找：

1. 显式传入的 `path`
2. 环境变量 `THS_PROFILE`
3. 当前目录 `./local_profile.json`
4. `~/.ths_trade_profile.json`

### 换账号 / 换券商

| 场景 | 需要改什么 |
|---|---|
| 同券商其他账号 | 改 `zjzh` / `gdzh_sh` / `gdzh_sz` / `name`（或重跑抓包工具） |
| 同券商其他营业部 | 加 `deptid` |
| 其他券商 | 重新抓包（工具自动提取 `verinfo`/柜台地址/站点表）；模板为同花顺框架，预期可用但未跨券商实测 |

---

## 抓包工具：自动生成配置

`ths-capture-profile` 挂载真实 xiadan 客户端的网络层（ws2_32），
在**你正常登录/打开交易界面**的过程中自动抓取并解密，一次性写出完整配置。

### 使用步骤

```bash
# 1. 安装抓包依赖
pip install "ths-trade-client[capture]"

# 2. 运行工具（xiadan 没开也没关系, 工具会等待其启动）
ths-capture-profile

# 3. 触发一次登录:
#    · 若交易窗口已开着  -> 关闭后重新打开 (或重启 xiadan)
#    · 若刚打开同花顺    -> 直接进入下单程序即可
#    工具自动抓取, 完成后自动退出并写出 local_profile.json
```

### 参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `--pid PID` | 自动查找 | 指定 xiadan.exe 进程ID（多开时用） |
| `--out PATH` | `local_profile.json` | 输出配置路径 |
| `--timeout N` | 180 | 最长等待秒数 |

### 输出内容

```
===== 提取结果 (已写入 local_profile.json) =====
  zjzh     = 12345678          ← 资金账号（登录帧）
  gdzh_sh  = A123456789        ← 上海股东号（启动帧解密+0526账户表）
  gdzh_sz  = 0123456789        ← 深圳股东号
  name     = 某某某            ← 户名（启动帧 gdxm=）
  deptid   = 1302              ← 营业部
  verinfo  = gtja              ← 券商标记
  host     = 114.141.180.27    ← 当前柜台
  port     = 8002
  hosts    = 15 个委托站点 (来源 31_WT_SERVER)   ← 站点列表(按抓到的IP匹配券商)
  machine  = (9项设备指纹)     ← hardwarecode/macinfo/cpuinfo/计算机名/...
```

### 原理（供参考）

- 只挂 `ws2_32` 的 `send/recv/connect`（与客户端版本无关）
- 识别柜台连接（`fdff` 帧）→ 登录帧是 zlib 明文直接解；后续帧用 S2C#1 的会话IV解密
- 站点列表从 xiadan 安装目录 `RES/Zyy/ServerAddress/*_WT_SERVER` 解析（按抓到的柜台IP
  匹配对应券商文件；匹配不到不写入，绝不混并其他券商站点）
- 设备信息从登录帧原样提取（比本机采集更真实，跨平台一致）

### 常见问题

- **"未找到 xiadan.exe"** → 先打开同花顺并进入下单程序，或用 `--pid` 指定
- **一直等待** → 需要在客户端完成一次登录（关掉交易窗口重开，或重启 xiadan）
- **提示未匹配站点文件** → 该券商站点文件尚未缓存到本机（客户端登录过一次后就有了）

---

### 委托报文抓包 (扩展协议用)

`ths-capture-orders (pip 命令) / ths_client/capture_orders.py` — 挂 xiadan.exe 的 ws2_32 全量落盘收发帧，抓完后自动
扫描客户端内存中的密钥描述符 (以代码中的 `DES_KEY` 为特征 + IV 槽) 恢复会话 IV，
**无需重连也能解密全部柜台帧**，产物为 `dec_*_<cmd>.bin` 明文：

```bash
ths-capture-orders --timeout 600    # 期间在客户端做对应操作(如深市卖出)
# 结束后自动输出: dec_*_0221.bin / dec_*_0321.bin ... (明文模板)
```


## 券商兼容性（换券商怎么办）

**结论：不需要为每家券商做协议适配，只需换一份配置。**

这套协议由同花顺客户端（`xiadan.exe`）实现，而非各家券商自研：

- DES 密钥（具体值只保留在代码 `DES_KEY` 中，不写在本页）**编译在客户端二进制里** → 全券商一致
- 帧格式 / zlib / MD5 签名槽 / 会话 IV 机制 / 命令号(0126/0221/0321…) / workid / menuid
  都是客户端层常量 → 全券商一致
- 每家券商不同的只有 6 项**配置**：资金账号、沪/深股东号、户名、营业部 ID(`deptid`)、
  券商标记(`verinfo`)、站点列表(`hosts`)

### 接入新券商（3 步，不改一行代码）

```bash
# 1) 安装该券商的同花顺下单客户端, 登录一次
# 2) 抓配置（券商无关; 按实际连接的IP自动匹配对应券商的站点文件）
ths-capture-profile            # → local_profile.json
# 3) 直接用
python -c "from ths_client import TradeClient; c=TradeClient.from_profile(); c.start(); print(c.query_positions()['columns'])"
```

`start()`（登录+启动序列+预检）跑通即代表该券商协议完全兼容。

### 券商支持状态

| 券商 | 站点文件 | 状态 |
|---|---|---|
| 国泰君安 / 国泰海通 | `31_WT_SERVER` | 登录/启动/查询实测；沪深买卖/限价报文达柜台业务检查，**无实盘真实成交验证** |
| 中泰证券 | `100_WT_SERVER` | 站点表已解析，未实测 |
| 平安证券 | `59_WT_SERVER` | 站点表已解析，未实测 |
| 模拟盘 | `356_WT_SERVER` | ⚠️ **不支持**。模拟盘登录可通, 但交易通道使用**另一把 DES KEY**（已用与 IV 无关的方法在 3 个会话 44 帧上确证）, 抓到的包解不开, 业务行为无法验证 |

### 什么时候才需要额外适配

1. **券商定制版客户端**：少数券商改过 `xiadan.exe`；若改动了加密 KEY，
   `ths-capture-profile` 会解不开（可立刻发现），需重新提取密钥
2. **独立交易客户端**：券商不用同花顺下单端而自研客户端 → 协议完全不同，需从头逆向
3. **柜台校验更严**：少数柜台会校验机器指纹/时间戳 → 用配置里的真实设备信息
   （`machine.py` 多平台自动采集）应对

---

## TradeClient API 详解

### 创建

```python
from ths_client import TradeClient

# 方式1: 配置文件（推荐）
cli = TradeClient.from_profile()                  # 自动查找
cli = TradeClient.from_profile('D:/my/ths.json')  # 指定路径

# 方式2: 显式传参
cli = TradeClient(
    zjzh='12345678',            # 必填: 资金账号
    gdzh_sh='A123456789',       # 上海股东号(A开头)
    gdzh_sz='0123456789',       # 深圳股东号(数字)
    name='某某某',               # 户名(GBK 1~6字节)
    deptid='1302',              # 可选: 营业部
    verinfo='gtja',             # 可选: 券商标记
    host='114.141.180.27',      # 可选: 柜台地址
    port=8002,                  # 可选: 端口
    timeout=20.0,               # 可选: 网络超时(秒)
    hosts=None,                 # 可选: 备用站点列表(故障切换)
    machine_info=None,          # 可选: 设备信息(默认自动采集)
)
```

### 连接与登录

```python
cli.start()      # 一步到位: connect + login + bootstrap(标准+沪市)
# 返回 {'sess': 4字节会话, 'iv': 8字节, 's2c1': 登录应答明文}

# 或分步（需要精细控制时）:
cli.connect(bind_port=0, dump_dir=None)   # bind_port: 固定本地端口; dump_dir: 落盘收发帧(调试)
cli.login()                                # 问候+登录
cli.bootstrap(include_sh=True)             # 启动序列(沪市交易必须含SH组)
cli.close()                                # 或使用 with 语句
```

> 顺序敏感：`login → bootstrap → 业务消息`。跳过 bootstrap 会回"数据包无效：帐户无效"。

### 预检 / 行情（只读）

```python
r = cli.precheck('601398', qty=100)
print(r['text'])          # 应答文本(含行情: zgj最高/zdj最低/open开盘/cjl成交量...)
print(r['plaintext'])     # 原始明文 bytes
print(r['type'])          # 帧类型 0x50(zlib)/0x10(加密)
kv = parse_kv(r['text'])  # 提取 key=value → dict
```

### 市价买入（真实委托）

```python
r = cli.buy_market('601398', 100)              # 沪市, 100股, 默认策略(五档即成剩撤)
r = cli.buy_market('000001', 100)              # 深市 (代码前缀自动识别市场)
r = cli.buy_market('000001', 100, sjwt=2)      # 指定策略(见下节; 深市默认2=对手方最优)
r = cli.buy_market('601398', 100, zxjg=8.60)   # 指定盘口参考价(默认自动预检获取)
r = cli.buy_market('000001', 100, market='1')  # 显式指定市场
print(r['text'])   # 成功=委托回报; 失败如"资金不足..."
```

### 市价卖出（真实委托）

```python
r = cli.limit_order('601398', 100, 8.50)              # 限价买入 (沪/深自动识别)
r = cli.limit_order('601398', 100, 8.50, is_sell=True)  # 限价卖出
r = cli.sell_market('601398', 100)                     # 沪市卖出需账户持有该证券
r = cli.sell_market('000001', 100)                     # 深市卖出 (自动识别市场)
r = cli.sell_market('601398', 100, bhjg=7.60)          # 指定保护限价(默认=参考价; 仅沪市)
print(r['text'])   # 失败如"当前账户暂未持仓该证券！"
```

### 查询（持仓/委托/成交）

```python
r = cli.query_positions(market='2')   # 持仓/股票余额 (0126); '1'=深市
r = cli.query_orders(market='2')      # 当日委托 (0326)
r = cli.query_trades(market='2')      # 当日成交 (0226)
b = cli.query_balance(market='2')     # 资金明细/余额 (0226 资金查询模板)
a = cli.account_info()               # 账户信息 (沪/深股东号+资金账号, 取自启动应答)
o = cli.market_options()             # 柜台支持的委托类型
allq = cli.query_all(market='2')      # 一次性拉取上面四项
c = cli.cached_query('orders')        # 读取启动序列缓存的应答(不发请求)

# 全参数形式 (market/date/page_roll/dataid/menuid 均可传)
cli.query_positions(market='1', date='20261016', page_roll=1, dataid='S', menuid=161)
cli.query_balance(both_markets=True, date='20261016')   # 沪深合并

# 每个查询返回:
#   plaintext  原始应答明文        columns  列名表(GBK)
#   rows       行标签(沪A股/本币…)  fields   hd1.0二进制字段[(tag,a,b)...]
#   count      字段区条目数        stats     会话统计(SX/T_WR/…)

print(r['columns'])    # 列名表(GBK): 持仓=['买入成本','总盈亏','浮动盈亏(金额)',...]
print(r['stats'])      # SX=2.0&SXL=... 会话统计
print(r['plaintext'])  # 原始应答明文(记录体为客户端 hd1.0 二进制格式)
```

> **参数说明**：`market` '2'=沪/'1'=深；`date` 交易日期 YYYYMMDD（补 jzrq/qsrq）；
> `page_roll` 分页号；`dataid` 数据标识（H=沪/S=深）；`menuid` 菜单号。
>
> **返回字段**：`ok` / `columns` 列名表 / `rows` 行标签 / `fields` hd1.0 二进制字段
> `[(tag,a,b)…]` / `count` 字段数 / `stats` 会话统计 / `plaintext`+`text` 原始明文。
> 数值语义（可用余额/市值/持仓数量）待账户有资金/持仓后对比两次查询确认字段含义。
>
> **委托/成交查询**：柜台对 0326/0226 有会话状态限制（单独重放回"无效请求"），
> 此时自动回退到 `start()` 启动序列中已收到的完整应答（`from_cache=True`）。

### 低层接口（高级用法）

```python
r = cli.send(wire_cmd, plaintext)   # 发送任意已构造明文(需自行保证签名/字段)
r = cli.recv()                      # 接收一帧
cli.conn                            # 底层 TradeConn(收发帧/启动序列/会话)
```

### 应答格式

所有业务方法返回统一字典：

| 键 | 说明 |
|---|---|
| `type` | 帧类型：`0x50`=zlib明文应答；`0x10`=DES加密应答 |
| `plaintext` | 解密解压后的明文 bytes |
| `text` | 明文按 GBK 解码的文本（方便正则/打印） |

---

## 市价策略码

沪市（界面 4 项，来自服务器账户表）：

| 界面选项 | 含义 | `sjwt` |
|---|---|---|
| **1-五档即成剩撤**（默认） | 对手五档连续成交，剩余即撤 | **4** |
| 2-五档即成剩转限 | 剩余转限价挂单 | 5 |
| 3-对手方最优 | 对手方最优价成交 | 2 |
| 4-本方最优 | 本方最优价委托 | 3 |

深市（`trade_msg.SJWT_SZ`）：1-对手方最优→2 / 2-本方最优→3 / 3-即成剩撤→6 / 4-五档即成剩撤→4 / 5-全额成交或撤→7

```python
from ths_client.trade_msg import SJWT_SH, SJWT_SZ
r = cli.buy_market('601398', 100, sjwt=SJWT_SH['五档即成剩转限'])
```

---

## 站点列表与故障切换

柜台有多个站点（主站/南方站点等）。配置里有 `hosts` 时，`connect()` 自动依次尝试：

```python
cli = TradeClient.from_profile()
cli.connect()
print(cli.host_used)     # 实际连上的站点 (ip, port)
```

- 抓包工具自动提取（15 个站点，当前站排第一）
- 主站不可用时自动切换到备用站（实测：切到南方站点 59.36.20.67:18001 登录成功）
- 也可手工指定：`TradeClient(..., hosts=[{'ip':'59.36.20.67','port':18001}])`

---

## 设备信息（机器指纹）

登录/启动帧中包含设备信息（hardwarecode/macinfo/cpuinfo/计算机名/卷序列号/GUID 等）。
服务端**实测不校验**这些字段（占位值也能登录），但真实值更自然（避免被风控关注）。

优先级：

1. **配置里的 `machine`**（抓包提取的真客户端指纹——跨平台最一致）✅ 优先
2. 没有配置时 → **程序自动采集本机**（`ths_client.machine.collect()`，Windows/Linux 均支持；
   容器内缺项自动降级占位值，不阻断登录）

```python
from ths_client import machine
print(machine.collect())   # 查看本机采集结果
```

---

## 推送回报 / 心跳 / 断线重连

客户端启动后即启用**后台读线程**，把柜台的下行帧按类型分流（实测判据）：

| 帧类型 | 含义 | 处理 |
|---|---|---|
| `0x10` | 请求应答（DES 加密） | 交给等待中的调用 |
| `0x50` | **推送**（zlib 明文 k=v） | 进 `pushes` 队列 + `on_push` 回调 |

推送内容为明文键值对，常见字段（实测）：

```
zqdm=600398   zqmc=海澜之家   s_typename=上证Ａ股
zgj=6.0500    zdj=5.9100      open=5.9500     # 最高/最低/开盘
cjje=...      cjl=...                         # 成交金额/成交量
ywzt=E110     zrlx=E  statusflag=D F N       # 业务状态/转让类型/状态标志
```

```python
def on_push(p):
    kv = p['kv']
    print(kv.get('zqdm'), kv.get('zqmc'), kv.get('cjje'))

cli = TradeClient.from_profile(on_push=on_push)
cli.start()

for p in cli.wait_pushes(timeout=5):    # 取待处理推送（成交回报等）
    print(p['kv'])
print(len(cli.pushes), '条历史推送')
```

**心跳**：默认每 30 秒发一个 3 字节保活帧（与真客户端一致），`heartbeat=0` 关闭。
实测：柜台**不回**保活确认帧（与真客户端行为相同），保活是单向 keepalive，
作用是告知柜台连接存活、避免被回收；实测 4 分钟会话不掉线。

```python
cli.conn.send_keepalive()      # 手动发一次保活
cli.conn.ack_count            # 收到的确认帧数 (该柜台恒为 0, 供排查参考)
```

**断线重连**：`auto_reconnect=True`（默认）时，业务请求遇连接错误会自动
`reconnect()`（重新 connect+login+bootstrap）并重试一次：

```python
cli.conn.sock.close()                  # 模拟断线
r = cli.request(cli.buy_market, '601398', 100)   # 自动重连后下单
```

或手动：`cli.reconnect()` / `cli.alive()`。

---

## 离线测试

不连柜台，用抓包脱敏样本做回归（16 项）：

```bash
python tests/test_offline.py       # 或 pytest tests/test_offline.py
```

覆盖：帧组帧/拆帧、DES-CBC+zlib、S2C 解密、md5 签名槽、限价/市价模板逐字节复现、
市价限价字段语义、hd1.0 应答解析、账号占位符补丁、市场推断、组帧长度字段。

---

## CI 与自动发布

**CI**（push main / PR 自动触发）

| 平台 | Python |
|---|---|
| ubuntu | 3.9 / 3.13 / 3.14 / 3.15 |
| windows | 3.12 / 3.15 |
| macos | 3.12 |

每个组合跑 16 项离线回归 + 导入自检；3.9 上额外跑依赖地板测试（`pycryptodome<4`）。
测试全绿后再构建 wheel/sdist，并校验 wheel 确实包含数据模板与两个命令入口点。

**发版**（二选一）

```bash
git tag -a v0.13.1 -m "..." && git push origin v0.13.1   # 打标签即发布
# 或在 GitHub 页面 Release -> Draft a release -> Publish
```

`Release` workflow 会：跑测试守门 → 校验标签与 `pyproject` 版本一致 → 构建 →
`twine check` → 自动创建 Release 并挂上 `.whl` 与 `.tar.gz`（Release 不存在会自动建）。

> 标签推送前请先把 `pyproject.toml` 的 `version` 和 `ths_client/__init__.py` 的
> `__version__` 改成新版本号，否则版本校验步骤会拦下。

**安全闸门**（自动拦截敏感信息）

发版流程里有两道强制检查，任何一项发现敏感信息都会**直接失败、不会产出 Release**：

| 闸门 | 检查内容 |
|---|---|
| ①源码 + git 历史 | `tools/prepublish_audit.py --history`：账号/股东号/MAC/GUID/电脑名/用户名/内网IP/32位散列 |
| ②构建产物 | `tools/audit_artifacts.py`：扫 whl（含内嵌 README 的 METADATA）与 sdist 全部文件 |

本地也可手动跑：

```bash
python tools/prepublish_audit.py --history   # 源码 + 全部提交历史
python tools/audit_artifacts.py dist/        # 构建产物
```

> 敏感信息一旦进了 git 历史，仅删除文件是不够的——必须重写历史。
> 处理流程见 `docs/开源与安全.md`。

**发到 PyPI**（可选，两步配置）
1. 仓库 Settings → Secrets → 新建 `PYPI_API_TOKEN`（PyPI 的 API token）
2. 仓库 Settings → Variables → 新建变量 `PYPI_PUBLISH`，值 `true`

之后每次发版会连同发布到 PyPI（未配置则自动跳过）。

---

## 框架接入示例

包内 `examples/` 两个可直接运行的示例（都在 `ths_client/examples/`）：

```bash
# ① 账户监控: 定时轮询资金/持仓/委托, 变化即打印; 推送回调实时打印
python -m ths_client.examples.monitor --interval 30
python -m ths_client.examples.monitor --interval 30 --market 1 --times 5

# ② 轮询策略骨架: 定时取参考价 -> 条件满足则下单
python -m ths_client.examples.polling_strategy --codes 601398,000001         --qty 100 --below 6.0 --dry-run          # 先干跑, 去掉 --dry-run 即实盘
python -m ths_client.examples.polling_strategy --codes 000001 --limit --below 11.0
```

> 策略示例的取价用 `precheck()` 的 `open=`（粗条件）。做真实策略请替换
> `get_price()` 接自己的行情源，其余流程（登录/风控/下单/重连/推送）不用改。

完整 API 参考见 **[docs/API.md](docs/API.md)**。

---

## 常见问题 FAQ

**Q: 需要先登录同花顺（扫码）吗？**
不需要。柜台登录只认资金账号（协议里没有同花顺凭证）。实测：hexin/xiadan/xiadan-plus
全部退出后，裸登录成功（会话分配+账户数据+行情预检均正常）。

**Q: 单独打开 xiadan 报"检测到还不是同花顺注册用户"？**
那是 xiadan.exe **客户端自己的本地门禁**（THS 商业策略，强制从主程序进入），与券商柜台
协议无关。本客户端直接和柜台通信，不经过 xiadan.exe。

**Q: 提示"资金不足"？**
账户可用资金不够。这是服务器业务拒绝，说明报文已到达柜台业务检查层、协议层通过；
但这不等于真实成交已验证——入金后仍须按「尚未完成与未验证事项」谨慎验证。

**Q: 提示"当前账户暂未持仓该证券！"？**
卖出需要账户先持有该证券。

**Q: 提示"不在引擎接受订单的时间范围 / 网关开关关闭"？**
A股交易时间外（9:30-11:30 / 13:00-15:00）柜台不接单。盘后登录/查询不受影响。

**Q: 为什么市价委托只支持沪市？**
- 市价买入: 沪/深模板已按真客户端操作抓包逐字节复现并达柜台业务检查（**无实盘买入真实成交验证**）。
  深市模板要点: workid=1(沪2)、bhjg=-1(沪=最新价)、cdr_type=22022(沪0)、默认sjwt=2(对手方最优)。
  注: 柜台对深市市价可能返回 `该交易时间段不允许市价` (业务规则, 与真客户端行为一致)。
- 市价卖出: 沪/深模板已按真客户端抓包逐字节复现并达柜台业务检查（**无实盘卖出真实成交验证**；卖出验证另需账户实际持仓）。
  深市模板要点: workid=2(买1)、menuid=472(买471)、
  wtjg=<最新价6位小数>(买-1)、bhjg=-1、cdr_type=22022、默认sjwt=2。
- 限价委托: 沪/深 × 买/卖 **四组合模板已复现并达柜台业务检查** (`cli.limit_order`，**无实盘限价真实成交验证**)。要点:
  `type=ptwt`(市价=sjwt)、无 `sjwt=` 行、`wtjg=<价6位小数>`、float@0x113=限价正数、
  menuid=买161/卖162(市价471/472)、workid=沪买5/沪卖7/深买6/深卖8。
- 撤单: 尚未实现。已锁定命令族（内部 cmd `0x0202`/`0x0302`），但柜台一律回
  「功能的服务，敬请谅解！」, 且用 8 种不同报文体（加 `htbh`/`ddhb`/`cxbh`、换
  `type=cxtd`、截短体…）结果完全一致 —— 属**服务层拒绝**, 与报文字段无关,
  纯黑盒探测到此为止。报文结构只能靠"有资金挂单后撤单"抓包获得。
- 北交所: 尚未支持。三板代码 (43/83/87/88/920 前缀) 会明确拒绝,
  不会误发到错误市场。(扩展北交所需: 账户开通北交所权限 + 抓包一次北交所委托)
（需要扩展时用 `ths-capture-orders (pip 命令) / ths_client/capture_orders.py` 抓一次真客户端对应操作即可。）

**Q: 换一台机器/换账号要改什么？**
重跑 `ths-capture-profile` 生成新配置即可（或手改 `local_profile.json`）。

**Q: 登录模板是作者机器的，会有问题吗？**
模板中的账号/股东号/户名/营业部/设备指纹在运行时会被你的配置替换；
其余字段（客户端版本等）为协议公共值。实测跨机器（含 Docker）登录正常。

**Q: 连续查询后柜台回"非法软件"？**
某些券商对查询帧有风控：连续发送查询帧（持仓/委托/成交/资金）超过 7 次必回 `非法软件`。
本客户端默认本地限制（`max_consecutive_queries=7`）：第 8 个连续查询帧发出前抛
`QueryRateLimited`（该帧不发送）；间隔超过 `query_burst_reset`（默认 10s）无查询、或插入一帧
预检/委托后计数清零。若柜台已回该文本，查询抛 `IllegalSoftwareError` 并锁定至重新登录
（不回退启动缓存、不自动重连重试）。确知柜台无此限制时可传 `max_consecutive_queries=0` 关闭本地上限。
注：本地计数仅含 `query_*` 接口帧，不含 `bootstrap` 启动序列回放；柜台真实判定窗口未确证。

**Q: 报错/无响应怎么办？**
用 `cli.connect(dump_dir='dump')` 落盘全部收发帧排查；或检查网络能否访问柜台
（`host`/`hosts` 里的地址）。

---

## 服务端常见应答对照

| 应答文本（截取） | 含义 | 处理 |
|---|---|---|
| `资金不足：fund_account_id[...]` | 可用资金不足 | 入金；仅证明报文达业务检查层，无真实成交验证 |
| `当前账户暂未持仓该证券！` | 卖出无持仓 | 先买入/换股 |
| `股票代码<999998>不存在` | 代码不存在 | 用真实代码 |
| `不在引擎接受订单的时间范围！` | 非交易时段 | 交易时段下单 |
| `网关开关关闭[100101101]` | 柜台网关关闭(盘后) | 交易时段下单 |
| `数据包无效：帐户无效` | 未做启动序列 | 调用 `bootstrap()`/`start()` |
| `数据包无效：验证签名错` | 报文被拒(签名/字段问题) | 检查构造参数 |
| `非法软件` | 某些券商: 连续查询帧 >7 次触发风控 | 停止连续查询；默认本地上限 7 次并抛 `QueryRateLimited`，已触发则锁定至重新登录 |

---

## 包结构与开发

```
ths_client/
├── client.py            # TradeClient 高层 API（推荐入口）
├── trade_conn.py        # 柜台TCP: 问候/登录/会话/收发帧/启动序列/读线程/心跳/重连
├── trade_msg.py         # 报文构造: 登录/预检/市价/限价/资金查询 (脱敏模板+MD5签名)
├── parse.py             # hd1.0 应答结构化解析 (fields/columns/rows/stats)
├── machine.py           # 设备信息采集与注入 (Windows/Linux)
├── capture_profile.py   # ths-capture-profile 抓包提取配置工具
├── capture_orders.py    # ths-capture-orders 委托报文抓包（自动扫 IV）
├── trade_crypt/         # DES-CBC + zlib 编解码 (收发双向)
├── data/                # 运行必需模板: hello.bin + startup/ + startup_sh/
└── examples/            # monitor.py 账户监控 / polling_strategy.py 轮询策略

.github/workflows/       # CI + Release 自动打包
tests/                   # test_offline.py + fixtures/(抓包脱敏黄金样本)
tools/                   # keysniff.py 等逆向工具（不随包分发）
docs/                    # API.md / CHANGELOG.md / 工作计划 / 逆向进展
```

开发工具（仓库内 `tools/`，不随包分发）：`keysniff.py`（各连接 DES 密钥嗅探）等。

```bash
# 离线自测
python tests/test_offline.py

# 构建 wheel + sdist
python -m build

# 只构建 wheel
python -m pip wheel . -w dist --no-deps
```

协议逆向记录与工程文档：
[docs/API.md](docs/API.md)（API 参考）· [docs/CHANGELOG.md](docs/CHANGELOG.md)（版本演进）·
[docs/下单逆向进展-3.md](docs/下单逆向进展-3.md)（协议细节）· [docs/借鉴核对与登录改造方案.md](docs/借鉴核对与登录改造方案.md)（同类开源仓库离线核对）· [docs/工作计划.md](docs/工作计划.md)。

---

## 安全与开源

本项目处理真实交易账户，**账户信息严禁进入仓库**。仓库内置两道 CI 安全闸门：

```bash
python tools/prepublish_audit.py --history   # 源码 + 全部 git 历史
python tools/audit_artifacts.py dist/        # 构建产物（含内嵌 README 的 whl）
```

处理规范、敏感信息分类、历史重写操作手册见 **[docs/开源与安全.md](docs/开源与安全.md)**。

发现敏感信息请勿公开讨论，直接提 Issue（不要贴原文）。

---

## 免责声明（仅供学习用途）

**本项目仅供个人学习、协议研究与离线测试使用。**

- 禁止将本项目用于实盘交易、自动化下单、商业用途，或任何需要资质、授权与合规审批的场景；
- 本项目不构成投资建议，不保证协议可用性、正确性与持续可用性，且可能随客户端/柜台版本更新失效；
- 本项目中的下单类接口发出的是真实委托指令，可能真实占用资金、成交并产生亏损，后果由使用者自行承担；
- 使用者须自行评估并承担资金损失、账户限制/封禁、合规与法律风险（包括但不限于违反相关服务条款），作者不对任何直接或间接损失负责；
- 本项目与同花顺（xiadan）、任何证券公司无关，为非官方的逆向研究实现，不代表其立场。

下载、复制或使用本项目即视为已阅读并同意上述声明；如不同意，请勿使用本项目。

---

## License
MIT
