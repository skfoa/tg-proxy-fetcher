# TG-Proxy-Fetcher —— Telegram 代理与 Cloudflare 优选 IP 自动化同步工具

[![GitHub Actions](https://img.shields.io/badge/GitHub_Actions-Automated-2088FF?logo=github-actions&logoColor=white)](https://github.com/skfoa/tg-proxy-fetcher/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg?logo=python&logoColor=white)](https://www.python.org/)

每天自动从 Telegram 公开频道与交流群（[@otcjlq](https://t.me/otcjlq)、[@danfeng_chat](https://t.me/danfeng_chat)）抓取多协议代理节点、Cloudflare 优选 IP 以及反代 ProxyIP。系统具备**增量持久化**、**去重合并**与**多阶段主动质检淘汰机制**，自动导出通用代理列表、纯净 `IP:端口` 文本列表以及结构化测速数据表格，并通过 GitHub Actions 每天北京时间 08:15 定时自动执行质检流水线并推送到仓库。

---

## ⚡ 运行模式与能力对比

系统支持**免登录 Web 模式**与**官方 API 模式**两种运行方式，了解不同模式的能力边界有助于按需选择配置：

| 特性 / 产物 | 🚀 免登录 Web 模式<br>(零门槛开箱即用) | 🛡️ 官方 API 模式<br>(全功能完整版 · 强烈推荐) |
| :--- | :---: | :---: |
| **运行门槛** | **无需任何密钥或账号**<br>Fork 仓库开启 Actions 即可全自动运行 | **需配置 3 项 Secret**<br>`TG_API_ID`、`TG_API_HASH`、`TG_SESSION_STR` |
| **底层原理** | 爬取 Telegram 公开网页预览 (`t.me/s/`) | 启用 Telethon 客户端直连 MTProto 协议 |
| **正文通用代理 (`data/proxies.txt`)** | ✅ 支持自动抓取 | ✅ 支持自动抓取 |
| **频道正文单条优选 (`data/cf_ips.*`)** | ✅ 支持自动抓取 | ✅ 支持自动抓取 |
| **频道附件自动下载解析** | ❌ **不支持**（网页端无附件下载接口） | ✅ **完全支持自动下载解析** |
| **批量扫描大池 (`data/scan_ips/`)** | ❌ 无法自动下载（产物为 0） | ✅ 自动下载解析 OTC/DanFeng 测速附件 |
| **反代 ProxyIP 池 (`data/proxyip.*`)** | ❌ 无法自动下载（产物为 0） | ✅ 自动下载解析反代文件附件 |
| **全协议鉴真与缓冲淘汰** | ✅ 支持（对抓取到的正文节点鉴真） | ✅ 全量支持（覆盖正文与海量附件大池） |
| **适用场景** | 快速验证、仅需基础正文代理与单条 IP | 正式部署、需要机房扫描测速池与反代池 |

---

## 🌟 核心特性亮点

- **🚀 免登录基础模式**：未配置 API 凭据时自动启用，零门槛抓取频道消息正文中的通用代理与单条优选 IP。
- **🛡️ 官方 API 全功能模式**：配置 `TG_API_ID`、`TG_API_HASH` 与 `TG_SESSION_STR` 后自动激活，解锁频道附件自动下载，获取机房测速扫描 IP 与反代文件。
- **📦 增量持久化与缓冲保护**：历史抓取的有效节点自动累积留存，新节点自动追加去重，同时引入公网抖动缓冲保护（节点连续 3 次全网不可达方才剔除死节点），兼顾历史留存与可用性筛选。
- **🔍 跨文件唯一去重**：以 `IP:端口` 为全局主键，新老文件重复提取自动刷新覆盖，避免重复行；IP 归属更正时自动迁移所属 ASN 文件。
- **📁 智能 ASN 分组与命名**：
  - **DanFeng 测速**：CSV 内部无 ASN 列时自动从文件名（如 `AS45102_CNNICALIBABACNNETAP_*.csv`）解析归类。
  - **OTC 优选扫描**：单 ASN 文件以文件名目标 ASN 为准；混合扫描文件（如 `OTC_SCAN_YX_杂.txt`）自动逐行提取具体 ASN 与 ISP 拆分归类。
- **🔬 报文特征级质检识别、权威缓存防回退与 Cloudflare 入口永久拒收**：质检引擎深入分析响应报文底层特征，并在全链路执行入口鉴真与入/出口纠偏隔离：
  - **永久拒收 Cloudflare 自身入口，保留第三方 VPS + WARP 出站**：在抓取、加载、四阶段质检与全量校准中，通过官方 CIDR、`ip_cache` 与在线 BGP 纠偏（`rescue_mislabeled_cloudflare_rows`）永久剔除 Cloudflare 自身入口节点（直接移除、不入墓地）；对仅因 WARP 出站被上游误标为 `AS13335` 的第三方节点，先做在线 BGP 反查纠偏后再裁决，避免误删；
  - **入/出口权威 `ip_cache` 防回退纠偏 + 上游标签降级兜底**：在 `parsers`、`tg_fetch`、`proxyip_verify`、`cf_verify` 及 `--calibrate` 分流裁决前，统一调用 `apply_authoritative_ip_cache` 以非占位 `ip_cache` 同时覆写入口 `asn`/`isp` 与出口 `exit_asn`/`exit_isp`（Cloudflare CIDR 网段 `exit_ip` 仅采信同源 CF 缓存防反向污染）；对上游未获文件名权威锚定或来源可疑的文本 ASN 仅降级暂存为 `asn_hint`，经双池定量在线反查（`P1` 新入库 6,000 配额与 `P2-P4` 存量/次优先 2,000 配额隔离，配合 7 天失败冷却与活跃代理轮换熔断）后再决定兜底分流，防止脏标签次日污染回退；
  - **识别第三方反代 1034 边缘受限响应**：针对第三方优选 IP / ProxyIP 穿透访问 Cloudflare 目标站点时返回 403 但包含官方 `Server: cloudflare` 与 `CF-RAY` 的响应提取三字机房代码（`colo`），不放行 Cloudflare 自身入口 IP；
  - **识别并剔除异构 CDN 伪节点 (`non_cf_cdn`)**：准确识别并剔除混入的 Fastly、Akamai 等非 Cloudflare 伪造节点，保证优选节点池纯净度。
- **📊 通用代理质检可观测性与分流策略**：`proxies_verify.py` 引入失败原因分布统计（细分 `connect_timeout`、`tls_error`、`http_status_xxx` 等）与协议明细汇总日志；实行精细化分协议淘汰机制（明文 HTTP 专属严格阈值 `--http-max-fails 1`，其他高可用协议维持缓冲容错），并支持 `--strict` 极致纯净模式。
- **🌐 原生支持 TURN 穿透协议**：完整支持 `turn://` 协议节点的解析、存活质检与单协议数据导出（`.txt` / `.csv` / `.json`），兼容 RFC 5389 STUN Binding 校验与自定义外部检测端点，并支持自动区分机房与家庭宽带（`isp`）等网络画像。
- **🗃️ `ip_cache` 活跃集修剪与墓碑死节点隔离**：`prune_ip_cache` 动态对齐 `proxies`、`cf_ips`、`scan_ips` 与 `proxyip` 全量在用活跃节点（含域名、多跳落地出口与解析映射），自动剔除已淘汰节点的孤儿缓存；配合 `tombstone.json` 墓碑冷却库，对连续探测失败达标的物理死节点实行 7 天隔离冷却与生命周期闭环管理，杜绝公网死节点被重复引入浪费探测配额。
- **🧪 演练诊断模式（Dry-run & Diag Output）**：`proxyip_verify.py` 与 `cf_verify.py` 支持 `--dry-run` 诊断与 `--diag-output` 输出详细故障分布，便于在不触碰生产数据的前提下全景评估网络状况。
- **⚡ 精细化分段锁调度（`ip:port` 锁粒度）**：内置基于 `zlib.crc32` 的 8192 桶位哈希分段锁（`get_keyed_lock`），并发互斥粒度细化至 `ip:port`，同 IP 异端口节点并发探测，彻底解除死节点多端口串行死锁排队（单个死 IP 挂载数十个端口排队超时从 50s+ 骤降至秒级）；异 IP 互不干扰，分段锁内存维持在常数级 $O(1)$。
- **⚡ 全量 SSL 上下文单例复用**：质检引擎全面复用全局单例 SSL 证书上下文（`INSECURE_SSL_CTX` 与 `SSL_CTX`），杜绝每次高并发探测协程重复同步读取操作系统 CA 根证书（消除 ~26ms 阻塞开销），事件循环并发吞吐能力彻底释放。
- **🛡️ 全链路原子安全写入（Windows 锁冲突免疫）**：封装统一的 `atomic_writer` 及 `atomic_write_*` 工具套件，规范执行「写盘 ➔ 显式关闭句柄 ➔ `os.replace` 原子替换」生命周期，彻底根治 Windows 平台 `PermissionError: [WinError 32]` 文件占用锁冲突；异常崩溃时自动清理 `.tmp` 脏文件。
- **🧩 双轨质检管道归一化**：`cf_verify.py` 将单条优选与机房扫描优选合流为 `_verify_and_persist` 高阶流水线协程，统一驱动探测并发、存活/淘汰统计、墓地冷却隔离与双重稳定质量排序（`first_seen` 降序 + `(fail_count, delay_ms)` 升序），消除 100+ 行重复样板代码，保证质检规则永久 100% 同步。
- **🚀 解析器模块性能跃升与入/出口解耦**：`parsers.py` 预编译 13+ 项高频正则；抽象统一测速转换 `parse_speed_to_kbs`，全量支持各类单复数与带宽单位，启发式适配 CloudflareST / DanFeng 无单位输出（`< 50` 自动判定为 MB/s）；支持 OTC 分离式入/出口独立解析与权威 `ip_cache` 前置校验，将不可信文本 ASN 降级为 `asn_hint` 避免污染真实画像。
- **🧠 双向索引 ASN 离线知识库与 BGP 字典体系**：引入 `data/asn_database.json` 维持 3,170+ 条正向与 3,080+ 条反向双向索引字典（`isp_to_asn` 3,170+ 条与 `asn_to_isp` 3,080+ 条）以及 4,070+ 条自治系统网络分类基准表（`asn_to_net_type`），配合权威 SSOT 字典与三级分层分类架构（L0 权威云厂商与人工纠偏覆写 + Cloudflare 全网段 CIDR 锁定 ➔ L1 4,070+ 精准 ASN 字典 ➔ L2 启发式词根规则与机房兜底）实现解析归一化；运行时支持活跃代理轮换并发反查、动态增量自愈维护与持久化；内置防污染保护（保留权威标准命名不被第三方脏标签篡改）与两级查表机制（精准查表 + 边界安全词根匹配），兼顾解析性能与自治系统归属；支持多品牌别名保留（如 `AS63023 Ipxo LLC (GTHost)`）与幂等处理。
- **🔄 反代池与扫描池双向动态流转与终态校准闭环**：全面打通 `data/proxyip.*` 与 `data/scan_ips.*` 的双向流转——对反代池中检出的数据中心机房或 Cloudflare WARP 出口节点执行**零容忍自动降级分流**至扫描优选池；对扫描优选池中经外部探针实测确认为非机房（原生家宽 `isp` / 商业专线 `business` / 教育 `education` / 政务 `government`）且非 Cloudflare 出口的优质节点执行**自动晋升收录**至反代池，并在流水线末端通过 `calibrate_all_datasets()` 完成全库零交叉重叠一致性校准。
- **💡 未收录 ASN 动态发现与自适应预警**：增量抓取遇外部新自治系统时，自动比对内置权威对照库；若发现未收录 ASN，将在 Telegram 卡片中提示并展示待确认明细，提示管理员按需确认并补充入库；若无未知 ASN 则自动隐藏。
- **📱 动态双状态 Telegram 运行卡片**：首行支持「🟢 发现新增 + 🗑️ 剔除死节点」双状态动态呈现，底栏包含细分引擎淘汰明细 `[代理 X, 反代 Y, 扫描 Z]`，锁屏即知变动。
- **🛡️ 响应防截断与协议级精准校验**：质检引擎采用统一 Deadline 超时控制与循环读取（`read_full_response`），完整获取 `/cdn-cgi/trace` 响应中的 `colo` 属性，非 200 响应快速退出；严格切分 Header 与 Body 区域，校验状态码（`301`/`200`）与 `Server: cloudflare`。
- **🛡️ 静态安全门禁**：在数据抓取前首先通过 `py_compile` 拦截语法错误、`ruff` 拦截未定义变量，由 `providers.py --validate` 校验数据库一致性；若流水线任何环节异常中断，自动推送 Telegram 告警卡片并附带日志直链。
- **🧹 自动维护与构建瘦身**：每次运行自动清理 GitHub Actions 历史记录（工作流已显式预置 `actions: write` 权限），始终**仅保留最近 4 次运行记录**，告别冗余历史堆积！

---

## 架构与工作流程

```text
                                     Telegram 公开频道
                          ┌─── @otcjlq ────────┐
                          │   (代理 + 优选IP)  │
    tg_fetch.py ──────────┤                    ├────► 增量抓取 & 全局智能去重 ──┬──► data/proxies.txt / proxies.csv
    (免登录/官方API双模)   │                    │                               ├──► data/cf_ips.txt / cf_ips.csv
                          └─── @danfeng_chat ──┘                               ├──► data/scan_ips.txt / scan_ips.csv
                               (优选IP 专属)                                     ├──► data/scan_ips/AS{ASN}_{ISP}.txt *
                                                                                └──► data/proxyip.txt / proxyip.csv *
                                    ▲                                          
                                    │ 统一接入公共映射与离线字典
                              providers.py ◄──► data/asn_database.json & data/ip_cache.json
                     (网络分类与双向流转 SSOT)  (离线双向索引字典 + IP 物理画像缓存)
                                    │ 统一接入公共映射
                                    ▼
                            四阶段流水线主动鉴真与双向流转引擎
  ┌───────────────────────┬─────────────────────────┬─────────────────────────┐
  ▼                       ▼                         ▼                         ▼
Step 1: tg_fetch        Step 2: proxies_verify    Step 3: proxyip_verify    Step 4: cf_verify
多协议增量抓取          多协议质检                /cdn-cgi/trace + 外部探针 全量优选 TLS+301 鉴真
全局唯一去重合并        SOCKS5/HTTP/TURN/SSTP 穿透 机房降级分流 ➔ scan_ips   家宽晋升 ➔ proxyip + 终态校准
                                                                            + 全局四合一 TG 统一卡片

* 注：标记 * 的扫描机房大池与反代池需配置【官方 API 模式】方可自动下载获取。
```

### 核心模块清单

| 模块文件 | 定位与职责 |
| :--- | :--- |
| **`tg_fetch.py`** | **数据抓取与合并核心**：实现免登录 Web 爬虫与 Telethon API 双模抓取；在抓取与入库阶段执行双池定量在线反查（`_targeted_asn_probe` 隔离 `P1` 与 `P2-P4` 配额 + 7 天失败冷却）、全链路 `apply_authoritative_ip_cache` 防回退纠偏、跨文件全局唯一去重合并，并在 `merge_and_save` 末尾统一原子落盘 `ip_cache.json` 与联动分流晋升/降级。 |
| **`parsers.py`** | **文本提取与数据格式解析模块**：预编译 13+ 项高频正则，实现通用代理提取、单条优选卡片解析、测速附件与 OTC/DanFeng 扫描清单解析；抽象 `parse_speed_to_kbs` 与 `resolve_and_clean_asn`，支持分离式入/出口独立解析、前置权威 `ip_cache` 纠偏与不可信文本标签降级为 `asn_hint`。 |
| **`providers.py`** | **公共规范、安全落盘与网络分类中心**：全系统单一真相源（SSOT）。维护云厂商与关键 ASN 映射表、`apply_authoritative_ip_cache` 入/出口权威纠偏、在线 BGP 探测活跃代理跨桶轮换熔断（`_build_proxy_trials`）与三级分层网络分类引擎（`resolve_node_exit_and_net_type`）；加载维护 `data/asn_database.json` 与 `data/ip_cache.json`；提供全量数据集一致性校准（`--calibrate`）、静态自检（`--validate`）、Windows-Safe 原子写入套件（`atomic_writer`）、8192 桶哈希分段锁与墓地黑名单冷却管理。 |
| **`proxies_verify.py`** | **多协议通用代理质检引擎**：全局单例 SSL 上下文复用；基于 RFC 1928、RFC 5389 (STUN/TURN Binding)、HTTP CONNECT 穿透及 MS-SSTP 隧道状态握手检验，支持配置自建 CF Worker 探测真实出口 IP。 |
| **`proxyip_verify.py`** | **反代 ProxyIP 穿透质检引擎**：抗分包/防截断（Header/Body 隔离），结合外部鉴真端点与本地 `/cdn-cgi/trace` 验证反代真实穿透能力，写盘分流前先以本地 `ip_cache` 执行权威入/出口纠偏并将 `ip_cache` 传入裁决引擎，自动将检出的机房/WARP 出口节点降级分流至 `scan_ips.csv`，按质检状态分层导出分国（含 `OTHER_其他地区`）与网络属性纯净列表。 |
| **`cf_verify.py`** | **全量优选 IP 鉴真、家宽晋升与最终卡片推送**：双轨归一化流水线驱动（`_verify_and_persist`）；基于 `ip:port` 精细化分段锁调度与全局单例 SSL 上下文，执行 TLS 官方证书鉴真 + HTTP 301 重定向抗截断精准校验；联动外部探针补全 `scan_ips` 出口画像并将原生非机房节点自动晋升至 `proxyip.csv`；持久化前执行权威 `ip_cache` 纠偏并自动调用终态校准闭环，最后推送统一 TG 统计卡片。 |
| **`gen_session.py`** | **Telethon Session 辅助生成器**：本地运行快速交互登录 Telegram 并输出 Session 字符串，供 GitHub Actions 免交互调用。 |

---

## 产物清单与订阅直链

所有数据产物集中收纳于 **`data/`** 目录，保持根目录代码纯净：

| 文件名 | 内容说明 | 生成条件 | GitHub Raw 永久直链（点击即可导入） |
| :--- | :--- | :---: | :--- |
| **`data/proxies.txt`** | 质检存活的多协议通用代理全量清单（按协议分段注释归类，纯文本；每段以 `# {协议} 代理 - N 个` 开头，客户端订阅时请过滤 `#` 注释行，或直接使用下方单协议纯文本） | 全模式支持 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/proxies.txt` |
| **`data/proxies.csv`** | 代理质检数据总表（15 字段完整元数据，含出口国家、出口真实 IP、ASN、ISP、网络分类与来源渠道 `source`） | 全模式支持 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/proxies.csv` |
| **`data/proxies/*.txt`** | 按协议独立拆分的纯净单协议代理清单（涵盖 `socks5.txt`、`http.txt`、`https.txt`、`turn.txt`、`sstp.txt`，纯文本无注释行） | 全模式支持 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/proxies/{协议}.txt` |
| **`data/proxies/*.csv`** | 按协议独立拆分的纯净单协议结构化数据表（涵盖 `socks5.csv`、`http.csv`、`https.csv`、`turn.csv`、`sstp.csv`，15 字段含 `source`） | 全模式支持 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/proxies/{协议}.csv` |
| **`data/proxies/*.json`** | 按协议独立拆分的标准化 JSON 端点（涵盖 `socks5.json`、`http.json`、`https.json`、`turn.json`、`sstp.json`，结构化输出协议、国家、出口真实 IP、ASN、网络属性与来源 `source`，兼容 EDT-Toolkit / 油猴脚本及各类客户端导入） | 全模式支持 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/proxies/{协议}.json` |
| **`data/cf_ips.txt`** | 频道日常与动态域名优选 IP（纯文本，已剔除 CF 自身入口） | 全模式支持 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/cf_ips.txt` |
| **`data/cf_ips.csv`** | 频道日常与动态域名优选 IP（数据表，已剔除 CF 自身入口） | 全模式支持 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/cf_ips.csv` |
| **`data/cf_ips/domains.txt`** | 单条优选 IP 人工维护动态域名清单（每行一个域名，DoH `A` 记录增量发现） | 人工维护输入 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/cf_ips/domains.txt` |
| **`data/scan_ips.txt`** | 扫描测速总清单（按存活/缓冲质检状态分层排序，纯文本） | 需官方 API 模式 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/scan_ips.txt` |
| **`data/scan_ips/*.txt`** | 独立 ASN + 厂商纯文本列表（单文件） | 需官方 API 模式 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/scan_ips/AS{ASN}_{ISP}.txt` |
| **`data/scan_ips.csv`** | 扫描测速优选 IP（出入口双维度解耦数据表，16 字段含 `exit_ip`, `exit_asn`, `exit_isp`, `exit_location`） | 需官方 API 模式 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/scan_ips.csv` |
| **`data/proxyip.txt`** | 反代 ProxyIP 总清单（按存活/缓冲质检状态分层排序，纯文本） | 需官方 API 模式 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/proxyip.txt` |
| **`data/proxyip.json`** | 反代 ProxyIP 全量标准化 JSON 端点（包含 `ip`, `port`, `tls`, `clientIp` 出口真实 IP, `clientIps` 真实出口列表, `clientIpv4`, `clientIpv6`, `dual_stack` 双栈标识, 国家, ASN, ISP 与网络属性） | 需官方 API 模式 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/proxyip.json` |
| **`data/proxyip/*.txt`** | 独立国家/地区纯净反代列表（纯文本 `IP:端口`，如 `US_美国.txt`、`JP_日本.txt`、`OTHER_其他地区.txt`） | 需官方 API 模式 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/proxyip/{地区}.txt` |
| **`data/proxyip/*.json`** | 独立国家/地区标准化 JSON 反代数据（如 `US_美国.json`、`JP_日本.json`、`OTHER_其他地区.json`，含 `clientIp`/`clientIps` 双出口画像） | 需官方 API 模式 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/proxyip/{地区}.json` |
| **`data/proxyip/【...】.txt` / `.json`** | 稀缺网络属性独立反代列表与 JSON（原生宽带/商业/教育/政务，ASN 粗筛） | 需官方 API 模式 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/proxyip/【ISP_运营商原生宽带】.json` 等 |
| **`data/proxyip/domains.txt`** | 反代 ProxyIP 人工维护动态域名清单（DoH `A` 默认 `443` + `TXT` 严格 `IP:端口` 增量发现） | 人工维护输入（重建保留） | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/proxyip/domains.txt` |
| **`data/proxyip.csv`** | 反代 ProxyIP 详细数据表（17 字段出入口双维度解耦，含 `net_type` 网络分类、`exit_ip` 真实出站落地 IP、`exit_ipv6` 出口 IPv6、`exit_asn` 出口 ASN 与 `exit_isp` 出口运营商） | 需官方 API 模式 | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/proxyip.csv` |
| **`data/asn_database.json`** | 内置离线 ASN 知识库（收录 3,170+ 条正向与 3,080+ 条反向双向索引映射、4,070+ 条网络分类基准；遇到新 ASN 时自动在线查询增量同步） | 运行时增量维护（由 CI 自动提交） | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/asn_database.json` |
| **`data/tombstone.json`** | 质检死节点冷却库（7 天隔离冷却与生命周期闭环防回流，仅登记连续失败达标的死节点，机房拒收节点不进墓地） | 全模式支持（质检引擎运行触发） | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/tombstone.json` |
| **`data/ip_cache.json`** | 持久化 IP 物理画像知识库（严格对齐 ipinfo.io 五大标准，规范化纯净 ASN 字典，动态活跃集修剪） | 运行时增量维护（由 CI 自动提交） | `https://raw.githubusercontent.com/skfoa/tg-proxy-fetcher/main/data/ip_cache.json` |

---

## 支持提取的节点与内容类型

1. **通用标准代理 URL**：
   - `socks5://...`、`http://...`、`https://...`（兼容免密与带账号密码认证）
2. **TURN 穿透协议节点**：
   - `turn://114.34.87.173:3479#TW...` 或 `turn://user:pass@host:port`
   - 自动识别 `turn://` 协议，智能剥离测速后缀与中文标签，兼容免密与账号密码认证；
   - 支持基于 RFC 5389 STUN Binding 校验与扩展外部检测端点双重鉴真；
   - 自动识别并打标数据中心（`datacenter`）与运营商原生宽带（`isp`）等网络画像。
3. **SSTP 安全隧道协议节点（含 VPNGate 外部订阅）**：
   - `sstp://vpn:vpn@public-vpn-xxx.opengw.net:443`（自动识别与提取，支持通过 `SUB_URLS` 环境变量直接拉取外部订阅链接并自动去重合并）
4. **Telegram 官方 SOCKS5 一键直连链接**：
   - `tg://socks?server=8.210.224.195&port=6666&user=6666&pass=6666`
   - `https://t.me/socks?server=8.210.224.195&port=6666&user=6666&pass=6666`
   - 自动无损转换为通用标准 `socks5://user:pass@ip:port` 格式，支持任意第三方客户端直接导入。
5. **开放代理/服务通报消息（已做防污染隔离）**：
   - `[发现开放 HTTP 代理] 174.138.165.213:34887` ➔ 自动补全为 `http://174.138.165.213:34887`
   - `[发现开放 HTTPS 代理] https://121.42.225.20:443#CN` ➔ 自动提取为 `https://121.42.225.20:443`
   - `[发现开放 SOCKS5 代理] IP:Port` ➔ 自动补全为 `socks5://IP:Port`
   - `[发现开放 TURN 代理/服务] IP:Port 或 turn://IP:Port` ➔ 自动提取为 `turn://IP:Port`
   - `[发现开放 SSTP 代理/服务] IP:Port 或 sstp://IP:Port` ➔ 自动提取为 `sstp://IP:Port`
   - 🛡️ **目标隔离**：通报消息中附带的第三方 SNI 目标域名（如 `域名:https://...`）会被自动过滤，仅保留代理服务器自身的主机与端口。
6. **代理附件文件自动解析（需官方 API 模式）**：
   - 自动识别频道发布的代理附件文件（如 `http_proxies.txt`、`https_proxies.txt`、`turn_proxies.txt` 等）。
   - 自动提取行首有效节点与认证信息，过滤后续测速说明与反向 PTR 域名别名，统一去重合并至 `data/proxies.txt`。
7. **Cloudflare 优选 IP 与反代池（需官方 API 模式）**：
   - 提取包含 IP、端口、TLS、网络延迟（纯数值 ms）、下载速度（纯数值 kB/s）、数据中心（Colo）、落地位置、ASN、运营商、测速时间等全量指标。
8. **外部订阅与开源代理源拓展**：
   - 支持通过环境变量配置自定义公开订阅链接、镜像源或第三方在线归档端点（覆盖 HTTPS / HTTP / SOCKS5 / SSTP 等多协议）；
   - **多源并发竞速**：支持配置多个镜像或备用地址并发拉取，最快有效返回者率先采用，防止单源超时阻塞；
   - **质量与类型过滤**：支持基于网络属性筛选非机房资产，自动记录来源渠道并拦截已淘汰的墓地黑名单。

---

## 输出产物与去重规则详细说明

### 1. `data/proxies.txt`、`data/proxies/` 与 `data/proxies.csv`（通用代理汇总与独立协议拆分）
* **增量合并**：每次抓取优先比对历史库，新发布的节点自动追加并去重，以 `host:port` 为唯一标识刷新认证与配置。
* **主动质检淘汰（`proxies_verify.py`）**：集成 RFC 1928（SOCKS5 协商/认证/CONNECT 隧道穿透）、RFC 5389（STUN/TURN Binding 鉴真）、HTTP CONNECT 穿透、MS-SSTP 标准双工隧道握手真实网络协议握手校验。
* **协议分流淘汰阈值与延迟风控**：
  - **明文 HTTP 专属严格阈值（`--http-max-fails 1`）**：因公网明文 HTTP 代理极易短时间内失效，采取严格策略，探测失败立即剔除；
  - **高可用协议缓冲容错（`--max-fails 3`）**：SOCKS5、HTTPS、TURN、SSTP 等协议维持连续 3 次全网不可达方才淘汰的缓冲保护，避免网络抖动误杀；
  - **延迟熔断与极致纯净**：支持 `--http-max-latency` 超时剔除与 `--strict` 极致纯净模式（全协议失败 1 次即刻淘汰）。
* **全链路失败可观测性**：探测过程由 `reasons_counter` 细分记录具体失败成因（`connect_timeout`、`tls_error`、`http_status_xxx`、`dc_rejected` 等），并在日志中输出详细的协议分布与成因汇总。
* **来源分层机房准入控制**：
  - **频道与用户来源白名单**：来自 Telegram 公开频道/群组（以 `@` 开头，如 `@danfeng_chat`、`@otcjlq`、`@otcfxq` 等）以及用户自留提供者（`@user`、`user`、`manual`、`custom`）执行全收策略，允许连通的机房节点保留存活；
  - **外部源严格过滤机房（零容忍）**：其余所有外部订阅与公开数据源（涵盖 `EDT-Pages`、`vpngate`、`proxifly`、`subscription` 等）一律严格过滤机房托管节点，一旦被权威知识库或探针确认为 `datacenter`，在抓取载入、存活质检与终态校准三大防线中坚决剔除淘汰，确保外部引入的均为优质原生网络资产。
* **协议专属分类与多格式导出（按协议分块归类，避免混杂）：**
  - `data/proxies.txt`：全量代理汇总纯文本，按协议分段归类输出（`# SOCKS5 代理`、`# TURN 协议`、`# SSTP 协议` 等），段内按实测延迟严选升序排列。
  - `data/proxies.csv`：结构化质检总表（15 字段完整凭据），严格按协议大类分块聚集排序（SOCKS5 块 ➔ TURN 块 ➔ SSTP 块），行与行之间无交错混插。
  - `data/proxies/`：专属单协议独立拆分子目录，提供单协议 `.txt`、`.csv` 与 `.json` 文件：
    - `data/proxies/socks5.txt` / `socks5.csv` / `socks5.json`：SOCKS5 代理节点列表、表格与 JSON 数据源（便于定向导入 Telegram / Proxifier / EDT-Toolkit 等）；
    - `data/proxies/turn.txt` / `turn.csv` / `turn.json`：TURN 穿透协议节点列表、表格与 JSON 数据源；
    - `data/proxies/sstp.txt` / `sstp.csv` / `sstp.json`：SSTP 安全隧道协议节点列表、表格与 JSON（VPNGate 等）；
    - `data/proxies/http.txt` / `http.csv` / `http.json`：HTTP 代理节点列表、表格与 JSON；
    - `data/proxies/https.txt` / `https.csv` / `https.json`：HTTPS 代理节点列表、表格与 JSON。

### 2. `data/cf_ips.txt` / `data/cf_ips.csv`（频道日常与动态域名优选 IP）
* 收录频道日常消息正文中发布的单条优选 IP（如 `@danfeng_chat`、`@otcjlq` 的实时测速通报），以及 `data/cf_ips/domains.txt` 动态域名清单通过 DoH `A` 记录增量发现的非 Cloudflare 自身入口节点。
* 若某域名在后续解析中不再返回历史 IP，已入库的历史 IP 仍按现有 `cf_verify.py` 质检生命周期保留与淘汰，不因 DNS 变更直接抹除。
* `data/cf_ips.txt` 为纯文本格式，每行一个 `IP:端口`。
* `data/cf_ips.csv` 为 UTF-8-SIG 结构化表格，可直接用 Excel 查看。

### 3. 扫描文件优选 IP（按 ASN 智能去重与分组）
* **与单条日常 IP 物理隔离**：独立收录来自测速扫描附件（如 OTC 的 `OTC_SCAN_YX_*.txt`、DanFeng 的 `AS*.csv` 与云厂商测速 `Aliyun.csv`/`Tencent.csv`/`DMIT.csv`/`Akile.csv` 等常见云厂商及 VPS）。
* **智能归类与解析规则**：
  1. **DanFeng 命名规范（`AS{ASN}_{ISP}_{DATE}_{TIME}.csv`）**：
     - DanFeng 导出的 CSV 文件内部只有 `IP地址,端口,TLS,数据中心,地区,城市,网络延迟`，**内部无 ASN 与 ISP 列**；仅以文件名中的目标 `AS{编号}` 作为权威锚点。
     - 若文件名仅含云厂商名、或含表头 CSV 内的文本 ASN 未获文件名权威锚定，解析期先降级为 `asn_hint`，经权威 `ip_cache` 纠偏与双池定量在线反查后再决定是否兜底消费，彻底避免脏标签污染。
  2. **OTC 扫描文件（`OTC_SCAN_YX_*.txt`）**：
     - **文件名含目标 ASN 时**（如 `OTC_SCAN_YX_AS210644.txt`）：全文件节点以文件名中的目标 ASN 为准，避免扫描端本地过时 GeoIP 离线库误标老旧上游历史 AS。
     - **文件名无目标 ASN 时**（如混合扫描文件 `OTC_SCAN_YX_杂.txt`）：对分离式入/出口字段分别独立提取，文本标签仅暂存为 `asn_hint`，优先通过权威 `ip_cache` 校验与批量在线 BGP 反查确权后逐条归入对应机房组，禁止反向覆盖已核实的入/出口 ASN。
* **跨文件去重与时效刷新**：
  - **主键去重**：无论新老文件，均以 `IP:端口` 为全局主键，避免在产物中出现重复 IP 行。
  - **时效覆盖**：新文件中的最新延迟、更新时间与配置自动覆盖刷新老旧数据。
  - **归属迁移**：若某 IP 在新文件中被修正了归属机房，它会自动迁移至新机房的 `data/scan_ips/AS{新ASN}_{厂商}.txt`，旧分组中自动清除，绝不跨组重复。
* **多模导出输出**：
  1. **总汇总清单（`data/scan_ips.txt`）**：按缓冲状态与存活状态分段，段内按实测延迟升序排列；机房 ASN 专属分类则由 `data/scan_ips/*.txt` 独立提供。
  2. **独立机房厂商文本（`data/scan_ips/ASxxx_厂商.txt`）**：在 `data/scan_ips/` 目录下按 ASN 及厂商名拆分生成独立文件（如 `data/scan_ips/AS906_DMIT.txt`、`data/scan_ips/AS210644_Aeza.txt`、`data/scan_ips/AS212336_ByteVirt.txt`），内容为纯净的 `IP:端口`，无任何注释，方便单独导入或按机房远程订阅。
  3. **结构化总表（`data/scan_ips.csv`）**：按 ASN 字母序聚合排序，方便通过 Excel 集中筛选分析。

### 4. `data/proxyip/`（反代 ProxyIP 专属池、分国别与网络属性分类）
* **独立反代池**：专门收录来自频道发布的反代文件（如 `Global-proxyip-443.csv`、`Global-proxyip-8443.csv` 等）、外部订阅源及人工维护的动态域名输入清单 `data/proxyip/domains.txt`。
* **动态域名增量发现（`data/proxyip/domains.txt`）**：每行配置一个域名（可选 `:端口`），抓取阶段仅读取该输入清单（不从输出分组文件反推），通过 DoH 查询 `A` 记录（默认端口）与 `TXT` 记录（仅接受显式 `公网IP:端口`）增量入库；DoH 查询失败时不清理历史记录，历史解析出的旧 IP 由 `proxyip_verify.py` 正常验证与淘汰，分国导出重建时始终保留 `domains.txt`。
* **质检分层排序与分国专属列表**：`data/proxyip.txt` 按缓冲状态与存活状态清晰分段，段内按实测延迟升序排列；各国家/地区专属分类由 `data/proxyip/*.txt` 独立提供。
* **分国家/地区独立单文件**：
  - `data/proxyip/*.txt` / `*.json`：在 `data/proxyip/` 目录下按国家/地区拆分为独立文件（如 `data/proxyip/US_美国.txt`、`data/proxyip/JP_日本.txt`、`data/proxyip/HK_香港.txt`、`data/proxyip/OTHER_其他地区.txt` 及对应 `.json`），内容为纯净的 `IP:端口` 格式或标准化 JSON，方便直接复制或作为分地区订阅。仅有效 ISO 3166-1 alpha-2 国家/地区码才独立成国别文件，无法确权的节点统一折叠进 `OTHER_其他地区.*`（JSON 中 `country=""`、`country_name="其他地区"`、`country_emoji="🌐"`）。
* **纯净反代准入与双向自动分流（CF 入口永久拒收 + 机房降级 + 家宽晋升）**：
  在抓取的反代与扫描节点中，系统全面实施**「入口排他 + 出口鉴真」深度纠偏与双向动态流转**策略：
  - **Cloudflare 自身入口永久拒收，第三方机房/WARP 出口自动降级（`proxyip` ➔ `scan_ips`）**：经官方 CIDR、`ip_cache` 或在线 BGP 确认为 Cloudflare 自身入口的节点在全链条直接移除（不入墓地）；若为第三方反代节点但其真实落地出口（`exit_ip` / `exit_ipv6`）或自治系统经权威库、`ip_cache` 画像或 Cloudflare 官方 IPv4/IPv6 CIDR（`_CF_NETWORKS`）确权为数据中心机房（`datacenter`/`hosting`）或 Cloudflare WARP 出口，系统自动将其从 `proxyip.csv` 中剔除并无损降级迁移至 `data/scan_ips.csv` 扫描优选池；
  - **原生非机房节点自动晋升（`scan_ips` ➔ `proxyip`）**：若扫描优选池中的存活节点经外部鉴真端点或权威画像确认为真实非 Cloudflare 出口且属于非机房网络（`isp` / `business` / `education` / `government`），系统自动将其晋升合流至 `data/proxyip.csv` 并从 `scan_ips.csv` 中移出，确保双池零交叉重叠；
  - **专属稀缺网络独立导出**：经过分流清洗后，`data/proxyip.csv` 仅保留 100% 纯净的运营商原生宽带、商业专线、教育与政务网络资产，并在 `data/proxyip/` 目录下单独导出（文件名前缀加 `【...】`，排序置顶）：
    - **`【ISP_运营商原生宽带】.txt`**：电信运营商原生宽带与精品线路网络（收录 中国电信 CN2、中国联通 9929/CUG、中国移动 CMIN2，以及 Comcast, Spectrum, Cox, HKT, HKBN, KT, SK Broadband, Vodafone, Orange 等常见电信服务商）。
    - **`【BIZ_商业企业专线】.txt`**：企业商业专线与商务宽带（收录 AT&T Enterprises, PCCW Business 等）。
    - **`【EDU_高校教育科研】.txt`**：高校与学术科研网（收录 CERNET, University 等科研学术网络）。
    - **`【GOV_政务公共网络】.txt`**：政务公用网与国家通信骨干。
  所有特殊分类清单同样采用 **纯净 `IP:端口`（按延迟升序排列，无多余注释）**，方便直接使用。
* **技术实现与边界说明（三级分层分类体系）**：
  - **执行逻辑（由 `resolve_node_exit_and_net_type` 统一驱动）**：
    1. **Tier 0（权威云厂商与人工纠偏最高优覆写 + Cloudflare CIDR 锁定）**：优先核验 `MANUAL_OVERRIDE_NET_TYPES`、`AUTHORITATIVE_CLOUD_NET_TYPES` 与 Cloudflare 全网段 CIDR（`is_cloudflare_ip`），对 AWS、Google Cloud、Azure、Oracle、Cloudflare WARP 以及伪装为 ISP 的机房 ASN（如 AS27284 等）强制锁定为 `datacenter`；
    2. **Tier 1（内置精准对照，Fast-path Lookup）**：智能提取 AS 编号，与 `ASN_EXACT_NET_TYPE`（4,070+ 条精准自治系统分类字典，涵盖电信 CN2 AS4809、联通 9929 AS9929、移动 CMIN2 AS58807 以及 HKT、HKBN、Comcast、Chunghwa Telecom 等）及 `ip_cache` 硬件级 `is_hosting` 标记比对，快速判定网络类型；
    3. **Tier 2（启发式词根规则智能匹配，Pattern Fallback）**：针对对照表中未收录的冷门/新出现 ASN，或上游仅提供文本名称的数据行，自动进入词根模式识别（优先识别教育与政务网，排除 `host`/`cloud`/`vps`/`datacenter` 等机房关键词，随后识别商业专线与运营商原生宽带）；
    4. **Tier 3（降级兜底，Default Fallback）**：未命中的节点稳妥归入 `datacenter` 机房，避免泛化误分类。
  - **网络分类对照基准**：
    代码内置与 `asn_database.json` 合并维护 4,070+ 条独立自治系统的网络分类基准表（`ASN_EXACT_NET_TYPE`，与 3,170+ 条正向 / 3,080+ 条反向双向索引字典独立分工），覆盖主流电信运营商、企业专线与机房；遇到未收录的冷门自治系统时，分类引擎会自动进入启发式词根识别与机房兜底；且在 `tg_fetch.py` 增量抓取到未收录新自治系统时，会自动在线解析入库并在 Telegram 卡片中提示归属确认。
  - **挑选定位与后续筛选（粗筛候选池）**：
    本项目中的 ISP 及特殊网络归属主要作为**第一阶段的「ASN 粗筛」**。其核心作用是从海量混合扫描池中，通过自治系统属性快速甄别出潜在的民用宽带资产并剔除托管机房。这批导出的特殊列表本质上是**经过自治系统分类后的粗筛候选池**，使用者后续可根据具体应用需求，将粗筛出的节点**继续进行深入的连通性与穿透检测筛选**。
  - **客观界限**：
    由于 Tier 1 / Tier 2 顶级电信运营商（如 HKT, SK Broadband, Comcast, Charter 等）名下的自治系统（ASN）属于综合广播，同一个自治系统内部通常既广播给普通居民家庭宽带，也广播给本地商户静态专线，甚至包含部分自建机房。因此，**在不调用商业付费 IP 库的前提下，本机制依据的是自治系统（ASN）广播属性筛选（排除已知托管机房），无法保证属于居民家庭光纤。**
  - **风控特性参考**：
    非机房 ASN 在部分网站的 IP 风险评分中通常被定性为 ISP 或 Business，相比机房 Hosting IP 较少被直接标记为代理，但在实际使用中效果仍取决于目标站点的风控策略与节点当前状态。
* **结构化数据**：`data/proxyip.csv` 与 `data/proxies.csv` 均包含 `net_type` 字段（取值严格对齐 ipinfo.io 业界权威五大标准：`datacenter`、`isp`、`business`、`education`、`government`），保留网络属性画像，基于内置 4,070+ 条网络分类字典快速定性。

### 5. 数据表通用字段说明
* 采用 `UTF-8-SIG` 编码，Windows Excel 直接双击打开不乱码。
* 数值字段（`delay_ms`, `speed_kbs`）均为纯数字，并在保存时按**质检状态（`fail_count` 升序）、可用性与低延迟（`delay_ms` 升序）、首次收录时间（`first_seen` 降序）**执行多重稳定质量排序。
* 全项目共有 4 个核心 CSV 数据表，按用途与结构分为以下 3 大规范体系：

#### ① 优选 IP 测速数据表（`data/cf_ips.csv`）
*共 12 个字段，记录第三方 Cloudflare 优选 IP 的真实测速指标与机房归属（已永久排除 Cloudflare 自身入口）：*

| 字段 | 类型 | 说明 | 示例 |
| :--- | :--- | :--- | :--- |
| `ip` | 字符串 | 优选 IP 地址 | `23.249.18.144` |
| `port` | 整数 | 服务端口 | `8581` |
| `tls` | 字符串 | 是否开启 TLS (`true`/`false`) | `true` |
| `delay_ms` | 整数 | 网络延迟（毫秒纯数值，便于排序） | `2` |
| `speed_kbs` | 整数 | 下载速度（kB/s 纯数值，便于排序） | `89086` |
| `colo` | 字符串 | Cloudflare 数据中心三字代码 | `HKG`、`NRT`、`LAX` |
| `cf_location` | 字符串 | Cloudflare 接入地理位置 | `亚太 · 香港` |
| `asn` | 字符串 | **【核心规范】** 『ASN 编号 + 服务商名称』一体化直观标签 | `AS400618 Prime Security Corp.` |
| `isp` | 字符串 | 自治系统所属运营商 / 托管商组织名称 | `Prime Security Corp.` |
| `fail_count` | 整数 | 连续探测失败次数（默认 0，连续失败 ≥ 3 次自动淘汰剔除） | `0` |
| `first_seen` | 时间字符串 | 首次收录时间（以第一次抓取入库为准，永久不变） | `2026-09-13 18:00:33` |
| `channel` | 字符串 | 来源频道 | `@danfeng_chat` / `@otcjlq` |

#### ② 扫描测速反代数据表（`data/scan_ips.csv`，出入口双维度）
*共 16 个字段，彻底解耦【入口物理网络】与【真实出口落地】：*

| 字段 | 类型 | 说明 | 示例 |
| :--- | :--- | :--- | :--- |
| `ip` | 字符串 | 客户端直接连接的入口 IP | `38.92.214.45` |
| `port` | 整数 | 入口服务端口 | `443` |
| `tls` | 字符串 | 是否开启 TLS (`true`/`false`) | `true` |
| `delay_ms` | 整数 | 网络延迟（毫秒纯数值，便于排序） | `149` |
| `speed_kbs` | 整数 | 下载速度（kB/s 纯数值，便于排序） | `5120` |
| `colo` | 字符串 | Cloudflare 接入机房三字码 | `SJC` |
| `cf_location` | 字符串 | Cloudflare 入口接入位置 | `北美洲 · 圣何塞 · 美国` |
| `asn` | 字符串 | **【入口物理网络】** 入口 IP 的 BGP 广播自治系统 | `AS174 Cogent Communications, LLC` |
| `isp` | 字符串 | 入口物理运营商 / 托管商组织名称 | `Cogent Communications, LLC` |
| `fail_count` | 整数 | 连续探测失败次数 | `0` |
| `first_seen` | 时间字符串 | 首次收录时间 | `2026-10-18 21:50:14` |
| `channel` | 字符串 | 来源频道 | `@danfeng_chat` |
| `exit_ip` | 字符串 | **【真实出口落地】** 穿透测试测出的出站落地真实 IP（未测通则为空） | `192.241.216.172` |
| `exit_asn` | 字符串 | **【真实出口网络】** 最终出站访问目标时的落地 ASN | `AS14061 DigitalOcean, LLC` |
| `exit_isp` | 字符串 | 最终出站落地的托管商组织名称 | `DigitalOcean, LLC` |
| `exit_location` | 字符串 | 最终出站落地的地理位置 | `美国 · 旧金山` |

#### ③ 反代 ProxyIP 穿透与网络属性数据表（`data/proxyip.csv`）
*共 17 个字段，彻底解耦【反代接入入口】与【真实出站落地】，包含 `net_type`（三级分层网络识别）核心资产属性与 `exit_ip` / `exit_ipv6` / `exit_asn` / `exit_isp`（原生支持 IPv4 / IPv6 双出口及双栈解耦）：*

| 字段 | 类型 | 说明 | 示例 |
| :--- | :--- | :--- | :--- |
| `ip` | 字符串 | 反代 IP 地址 | `218.157.145.120` |
| `port` | 整数 | 反代端口 | `443` |
| `tls` | 字符串 | 是否开启 TLS (`true`/`false`) | `true` |
| `delay_ms` | 整数 | /cdn-cgi/trace 穿透响应延迟（毫秒） | `145` |
| `speed_kbs` | 整数 | 下载速度（kB/s 纯数值，保留字段） | `0` |
| `colo` | 字符串 | 穿透返回的 Cloudflare 实际处理机房三字码 | `HKG` |
| `cf_location` | 字符串 | 落地地理位置 | `中国 · 香港特别行政区` |
| `asn` | 字符串 | **【核心规范】** 『ASN 编号 + 服务商名称』一体化直观标签 | `AS9269 HKBN Hong Kong Broadband` |
| `isp` | 字符串 | 自治系统组织 / 运营商组织全称 | `HKBN Hong Kong Broadband` |
| `fail_count` | 整数 | 连续探测失败次数（连续失败 ≥ 3 次永久物理删除） | `0` |
| `first_seen` | 时间字符串 | 首次收录时间（以第一次抓取入库为准，永久不变） | `2026-09-19 18:00:00` |
| `channel` | 字符串 | 来源频道或附件源 | `@danfeng_chat` |
| `net_type` | 字符串 | **【核心属性】** 网络类型归属（仅收录非机房原生资产） | `isp` |
| `exit_ip` | 字符串 | **【真实出站落地】** 穿透测试测出的出站落地真实 IP（双栈时为 IPv4 出口，仅 IPv6 时继承 IPv6 以向下兼容旧解析器，未测通则为空） | `192.241.216.172` |
| `exit_ipv6` | 字符串 | **【IPv6 出口落地】** 穿透测试测出的 IPv6 出站落地真实 IP（无 IPv6 出口或未测通则为空） | `2602:f988:210:c4f::7f4` |
| `exit_asn` | 字符串 | **【真实出口网络】** 最终出站访问目标时的落地自治系统（一体化直观标签） | `AS9269 HKBN Hong Kong Broadband` |
| `exit_isp` | 字符串 | **【真实出口运营商】** 最终出站落地的运营商 / 服务商组织全称 | `HKBN Hong Kong Broadband` |

> 📌 **`net_type` 网络分类取值与对应导出品（严格对齐 ipinfo.io 业界权威分类标准）**：
> - `isp`：运营商原生民用宽带（ASN 粗筛候选） ➔ 对应导出 `data/proxyip/【ISP_运营商原生宽带】.txt`
> - `business`：商业专线、企业宽带与银行金融机构 ➔ 对应导出 `data/proxyip/【BIZ_商业企业专线】.txt`
> - `education`：高校教育科研网 ➔ 对应导出 `data/proxyip/【EDU_高校教育科研】.txt`
> - `government`：政务公用网与国家机构 ➔ 对应导出 `data/proxyip/【GOV_政务公共网络】.txt`
> - `datacenter`：常规数据中心/托管机房（hosting）或 Cloudflare WARP 出口 ➔ **0 容忍，自动降级分流至 `data/scan_ips.csv` 扫段优选库**

#### ④ 通用代理质检数据表（`data/proxies.csv`）
*共 15 个字段，记录 SOCKS5/HTTP/HTTPS/TURN/SSTP 等通用代理应用层穿透结果、出口机房国家、出口真实 IP、自治系统 ASN、运营商 ISP 组织、原生家宽/数据中心属性、质检状态、首次收录生命周期与代理来源渠道：*

| 字段 | 类型 | 说明 | 示例 |
| :--- | :--- | :--- | :--- |
| `url` | 字符串 | 包含协议、账号密码、主机的完整代理 URL | `socks5://user:pass@1.2.3.4:1080` |
| `proto` | 字符串 | 协议类型（`socks5`、`http`、`https`、`turn`、`sstp`） | `socks5` |
| `host` | 字符串 | 节点域名或 IP 地址 | `1.2.3.4` |
| `port` | 整数 | 服务端口 | `1080` |
| `delay_ms` | 整数 | RFC 1928 握手与穿透测速延迟（毫秒纯数值） | `320` |
| `fail_count` | 整数 | 连续探测失败次数（连续失败 ≥ 3 次自动淘汰剔除） | `0` |
| `status` | 字符串 | 探测状态（`alive` 存活 或 `fail` 失败） | `alive` |
| `colo` | 字符串 | 通过该代理中继访问返回的 Cloudflare 机房代号 | `NRT` |
| `country` | 字符串 | 出口落地国家或地区 ISO 二字代码（Cloudflare trace `loc`） | `JP`、`US` |
| `egress_ip` | 字符串 | 代理节点向外访问时 Cloudflare 观测到的出口真实 IP（直连隧道为节点 host） | `198.51.100.2` |
| `asn` | 字符串 | 自治系统编号与运营商标准归属（一体化直观标签） | `AS24940 Hetzner`、`AS34343 Eweka` |
| `isp` | 字符串 | **【核心凭据】** 自治系统所属运营商 / 托管商组织名称（与 `proxyip.csv` 规范统一对齐） | `Hetzner Online GmbH`、`Eweka Internet Services B.V.` |
| `net_type` | 字符串 | **【核心凭据】** 网络类型属性分类（`isp` 原生家宽 / `datacenter` 机房 / `business` 商业专线等） | `isp`、`datacenter` |
| `first_seen` | 时间字符串 | 首次收录时间（以第一次抓取入库为准，永久不变，用于统计节点存活时长与长期可用性；注：针对 2026-10-01 前无此字段的历史旧节点，统一兼容赋予 2026-10-01 00:00:00 作为基准初值） | `2026-10-01 00:00:00` |
| `source` | 字符串 | **【来源渠道】** 代理节点抓取/获取渠道（如 `EDT-Pages`、`@danfeng_chat`、`@otcjlq`、`vpngate` 等，精准标识来源） | `EDT-Pages`、`@danfeng_chat` |

#### ⑤ 标准化 JSON 接口与双出口（Dual-Stack Egress）设计规范（`data/proxyip.json` 与 `data/proxies/*.json`）
为全面兼容第三方前端订阅、EDT-Toolkit、油猴脚本以及现代化双栈路由客户端，全站 JSON 端点统一采用标准化双出口画像格式：

| 字段 | 类型 | 说明 | 示例 |
| :--- | :--- | :--- | :--- |
| `proxy` | 字符串 | 节点连接串（ProxyIP 为 `ip:port`，通用代理为完整 URL） | `218.157.145.120:443` 或 `socks5://...` |
| `protocol` | 字符串 | 协议类型（仅 `data/proxies/*.json` 包含） | `socks5`、`http`、`turn`、`sstp` |
| `ip` | 字符串 | 节点入口 IP 地址或域名 | `218.157.145.120` |
| `port` | 整数 | 服务端口 | `443` |
| `tls` | 布尔值 | 是否开启 TLS（仅 `data/proxyip*.json` 包含） | `true` |
| `clientIp` | 字符串 | **【主要出口 IP】** 单一出口 IP 字符串（向下兼容旧版前端与解析器；双栈时优先填入 IPv4，无 IPv4 时填入 IPv6） | `192.241.216.172` |
| `clientIps` | 字符串数组 | **【全量出口列表】** 穿透测试出的所有真实出口 IP 数组（去重有序排列，含 IPv4 与 IPv6） | `["192.241.216.172", "2602:f988:210:c4f::7f4"]` |
| `clientIpv4` | 字符串 | **【IPv4 出口落地】** 穿透测试出的 IPv4 出站落地 IP（若无则为空串 `""`） | `192.241.216.172` |
| `clientIpv6` | 字符串 | **【IPv6 出口落地】** 穿透测试出的 IPv6 出站落地 IP（若无则为空串 `""`） | `2602:f988:210:c4f::7f4` |
| `dual_stack` | 布尔值 | **【双栈路由能力】** 是否同时具备 IPv4 与 IPv6 双出口能力（`true`/`false`） | `true` |
| `country` | 字符串 | ISO 3166-1 alpha-2 两位大写国家代码（`OTHER_其他地区` 中为 `""`） | `US`、`HK` |
| `country_name` | 字符串 | 国家/地区中文名称 | `美国`、`香港` |
| `country_cn` | 字符串 | 国家/地区中文名称别名字段（与 `country_name` 同步提供以兼容多前端解析） | `美国`、`香港` |
| `country_emoji` | 字符串 | 国家/地区国旗 Emoji 标识符 | `🇺🇸`、`🇭🇰` |
| `asn` | 字符串 / 整数 | 自治系统纯数字编号 | `9269` |
| `asOrganization` | 字符串 | 自治系统组织 / 运营商全称 | `HKBN Hong Kong Broadband` |
| `isp` | 字符串 | 运营商实体名称 | `HKBN Hong Kong Broadband` |
| `net_type` | 字符串 | 网络类型归属（`isp`/`business`/`education`/`government`/`datacenter`） | `isp` |
| `source` | 字符串 | 来源渠道或频道 | `@danfeng_chat` |

---

### 6. 核心认知与架构解析：ASN 与 ISP 的本质区别与一体化设计规范

为确保全系统数据结构的科学严谨性与日常使用的极致直观性，本项目彻底厘清了 **ASN（自治系统编号）** 与 **ISP（互联网服务提供商）** 的定义边界、层级关系与工程协同：

#### ① 什么是 ASN（自治系统编号，Autonomous System Number）？
* **定义与技术本质**：
  ASN 是由全球互联网数字分配机构（**IANA**）及其下属五大区域性互联网注册机构（**RIR**，如负责亚太的 APNIC、负责北美的 ARIN、负责欧洲的 RIPE NCC 等）全球统一分配的**自治网络唯一数字标识号**（格式固定为 `AS` 前缀加纯数字，如 `AS906`、`AS13335`、`AS4134`）。
* **网络层意义（BGP 路由自治体）**：
  拥有独立 ASN 的机构，代表其拥有在跨国骨干网之间运行 **BGP（边界网关协议）** 的自主权，能够自主宣告其持有的 IP 地址块（IP Prefixes），并与全球其它电信运营商建立互联对等（Peering / Transit）。全球跨网数据路由寻路，本质上就是在不同 ASN 之间跳转。
* **技术唯一性**：ASN 是**机器可读、全球绝对唯一**的网络层技术编号。

#### ② 什么是 ISP（互联网服务提供商，Internet Service Provider）？
* **定义与实体本质**：
  ISP 是现实商业世界中实际出资建设、物理拥有并运营维护该网络设施与数据中心/宽带业务的**商业法人实体、电信运营商或云厂商组织机构**（例如 `China Telecom`、`DMIT Inc.`、`Cloudflare, Inc.`、`Hong Kong Broadband Network`）。
* **业务层意义（商业与运营实体）**：
  它代表的是**商业实体身份与法律责任主体**。现实中，用户订购宽带、租用服务器、购买专线，合同签约方都是该实体 ISP。
* **名称多样性**：ISP 名称通常为商业注册文字，常伴有别名、母子公司简称或地方分部名称（如 `The Constant Company, LLC` 俗称 `Vultr`）。

#### ③ ASN 与 ISP 的关键区别与多维映射关系对照

| 对比维度 | ASN（自治系统编号） | ISP（互联网服务提供商） |
| :--- | :--- | :--- |
| **所属层级** | 互联网网络技术与 BGP 动态路由层（**网络层技术身份**） | 现实商业世界与网络运营实体（**现实商业实体身份**） |
| **标识表现** | 严谨的全球唯一数字编号：如 `AS906`、`AS4134` | 商业机构名称/商标全称：如 `DMIT`、`China Telecom` |
| **分配管理** | IANA / APNIC / ARIN 等国际 IP 与自治网络管理机构 | 各国工商企业登记及工信电信监管部门 |
| **映射关系** | **1 对 N / N 对 1 复杂非对称映射**：<br>1. **一个 ISP 拥有多个 ASN**：电信巨头往往按业务分拆多个 ASN（如中国电信同时拥有 `AS4134` 骨干网、`AS4809` CN2 高端精品网、`AS58772` 国际分部）；<br>2. **多个主体共用上游 ASN**：小型转售商可能广播于上游机房的同一个 ASN 下。 | 实体公司可拥有一个或多个自治网络运营资质与号段 |
| **本项目存储** | **『ASN + 服务商名称』一体化直观标签**：<br>例如 `AS906 DMIT Cloud Services`、`AS13335 Cloudflare`<br>（兼具人类肉眼快速辨识与机器正则提取 `AS\d+`） | **规范机构组织全称**：<br>例如 `DMIT Inc.`、`Cloudflare, Inc.`<br>（用于底层实体溯源、Tier 1 权威映射与离线分析） |

#### ④ 常见认知混淆说明
1. ❌ **误区一：拿技术编号当商业品牌（数字冒充 ISP）**
   * *常见情况*：直接将 `AS906` 填入 ISP 字段，导致用户仅看到纯数字代号，无法直观辨识具体服务商。
2. ❌ **误区二：拿商业品牌丢弃技术编号（品牌冒充 ASN）**
   * *常见情况*：将 `DMIT` 填入 ASN 字段，丢失了原始的 `AS906` 编号，导致无法按自治系统编号进行网络聚类。
3. ❌ **误区三：单向割裂无映射**
   * *常见情况*：命名格式不一致，导致同一机房不同批次的数据难以对齐。

#### ⑤ 本项目的数据展示规范
* **`format_asn_isp()` 一体化直观标签与别名保留**：输出为 `AS{编号} {服务商}` 结构，使在查看 CSV 表格、订阅列表文件名（如 `data/scan_ips/AS906_DMIT.txt`）以及 Telegram 统计卡片时既能看清编号也能辨识品牌。对于多租户品牌（如 GTHost 租用 Ipxo LLC 广播），规范保留别名为 `AS63023 Ipxo LLC (GTHost)`，具备幂等性避免嵌套。
* **`asn_database.json` 双向索引与网络分类知识库**：维持 3,170+ 条正向与 3,080+ 条反向服务商双向索引字典（`isp_to_asn` 3,170+ 条 / `asn_to_isp` 3,080+ 条）及 4,070+ 条网络分类基准表（`asn_to_net_type` 4,070+ 条），配合权威字典对 `asn` 列实现一体化直观归类，并在抓取阶段支持自动在线解析与增量持久化回写。

---

### 7. 主动质检与缓冲淘汰体系
为防止失效节点堆积，系统配备了多阶段主动质检与报文级深度鉴真探测机制：

#### ① 多协议通用代理质检引擎（`proxies_verify.py`）
* **协议握手探测**：
  * **SOCKS5**：RFC 1928 握手协商（无密 `0x00` / 账密 `0x02` RFC 1929）➔ 发送 CONNECT 指令 ➔ 穿透请求 `/cdn-cgi/trace` 检验 200 与机房。
  * **HTTP / HTTPS**：CONNECT 隧道穿透 + 正向代理回退双路径校验；支持配置 `--http-max-latency` 对超高延迟节点实施熔断。
  * **TURN / STUN**：构造 RFC 5389 STUN Binding Request 二进制包，校验 Magic Cookie (`0x2112A442`) 与 Transaction ID，支持扩展外部自建探针端点校验。
  * **SSTP**：MS-SSTP 标准双工隧道握手（TLS 握手 + `SSTP_DUPLEX_POST` 校验 `HTTP/1.1 200 OK` 确认服务就绪）；支持配置自建 Cloudflare Worker 进行第二阶段真实出口 IP 与 PPP 链路鉴真。
* **分协议淘汰策略与延迟风控**：
  * **明文 HTTP 专属严格淘汰（`--http-max-fails 1`）**：公网明文 HTTP 极易失效与遭受封禁，默认失败 1 次立即清除，杜绝死节点长期积压占用资源；
  * **其余协议缓冲容错（`--max-fails 3`）**：SOCKS5、HTTPS、TURN、SSTP 等保持 1~2 次网络抖动缓冲期，连续 3 次失败才彻底物理淘汰；
  * **极致纯净模式（`--strict`）**：开启后强制将所有协议淘汰阈值设为 1，只要探测失败立即移出；
  * **数据画像补全模式（`--enrich-only`）**：跳过网络探测，仅针对现有 `proxies.csv` 极速重算 ASN、ISP 与网络属性画像。
* **全链路失败可观测性**：引入 `reasons_counter`，在日志中全面统计 `connect_timeout`、`tls_error`、`http_status_xxx`、`dc_rejected` 等失败原因分布，并按协议汇总存活率。

#### ② 反代 ProxyIP 穿透质检引擎（`proxyip_verify.py`）
* **报文特征级穿透鉴真**：
  * 向反代节点发起 TLS 握手，发送 HTTP/1.1 GET `/cdn-cgi/trace` 探针请求。采用统一 Deadline 超时控制与循环读取（`read_full_response`），严格切分 Header 与 Body 区域，校验状态码与 Server 标头，提取有效 `colo` 机房代号。
  * **放行 Cloudflare 1034 边缘真节点**：报文虽为 403，但同时包含官方 `Server: cloudflare`、`CF-RAY` 与 `error code: 1034`，证明其确属官方受限的 Anycast 边缘真服务器，自动判定存活并通过 `CF-RAY` 准确提取三字机房代号；
  * **严格排查并过滤异构 CDN 伪节点 (`non_cf_cdn`)**：检出 Fastly（`421` 或包含 `fastly.com`）、Akamai（`Server: AkamaiGHost`）等异构 CDN 指纹时，判定为错误标记 `non_cf_cdn` 并自动淘汰。
* **参数配置**：握手与连接超时设为 `4.0s`（HTTP 读取 `3.5s`），兼容高延迟跨洲网络；默认并发控制为 `250` 协程，配合哈希分段锁平滑调度。
* **演练诊断支持**：支持 `--dry-run` 演练模式（仅探测与统计，不改动生产数据与墓地库）与 `--diag-output` 输出详细 JSON 故障日志。

#### ③ 优选 IP 两阶段主动鉴真引擎（`cf_verify.py`）
* **全量优选 IP 覆盖与报文特征排他**：
  * **阶段一（TLS 握手 + 证书鉴真）**：建立 TLS 握手并验证 `crypto.cloudflare.com` 官方证书有效性。
  * **阶段二（同一连接 HTTP 301 重定向 + 报文特征校验）**：在同一连接发送 GET 请求，循环读取切分 Header 区域，校验状态行 `301` 与 `Server: cloudflare`。同样支持放行官方 1034 边缘真节点，并自动拦截过滤 Fastly / Akamai 等 `non_cf_cdn` 异构伪节点。
  * **端口与格式校验**：入库加载前进行端口范围校验（`1 <= port <= 65535`），非法格式行自动累加失败计数并剔除。
* **官方 Anycast 基线自检（`--probe-baseline`）**：内置 300 个 Cloudflare 官方 Anycast IP 作为基线池，可一键验证当前并发槽位与本地网络质量。
* **联动剔除与演练模式**：达到淘汰阈值（默认 3 次）的失效节点，同步从 `scan_ips` 与 `cf_ips` 各产物中清理删除；支持 `--dry-run` 与 `--diag-output`。

#### ④ 淘汰节点墓地冷却机制（`data/tombstone.json`）
* **阻断失效节点回流**：由于抓取存在历史回溯窗口（默认 3 天），若仅在质检时删除节点，下一次抓取历史消息时容易重复抓回。墓地机制通过登记失效节点的主键，在抓取阶段直接过滤。
* **机制特点**：
  * **跨工作流持久化**：被淘汰的节点提取键名（`canonical_key`，如 `host:port`）登记入 `data/tombstone.json`，由 Git 跟踪并在工作流运行时同步。
  * **7 天隔离期与自动修剪**：默认设置 7 天冷却期，覆盖 3 天抓取回溯窗口。在读取与登记时自动清除超过 7 天的过期记录，保持轻量。
  * **源头拦截**：`tg_fetch.py` 在加载本地历史、抓取正文消息及解析附件时比对墓地记录，过滤已淘汰的失效节点，避免因频道历史回溯重复抓取入库。

#### ⑤ 双向索引与网络分类知识库（`data/asn_database.json`）
* **双向索引与网络分类分层维护**：维护 3,170+ 条正向与 3,080+ 条反向权威服务商双向索引（`isp_to_asn` 3,170+ 条 / `asn_to_isp` 3,080+ 条）以及 4,070+ 条独立自治系统网络分类基准表（`asn_to_net_type` 4,070+ 条），优先通过本地离线数据与云厂商特征词库匹配，零外部网络查询开销。
* **自动增量维护与权威防回退持久化**：
  - 抓取阶段若遇未收录新 ASN 或未入库 IP，由 `_targeted_asn_probe` 执行双池限额反查（`P1` 新入库 6,000 配额与 `P2-P4` 存量/次优先 2,000 配额隔离 + 7 天失败冷却 `probe_failed_at`），经活跃代理池跨桶轮换与失活熔断（`_build_proxy_trials`）完成并发反查后统一落盘 `data/ip_cache.json` 与 `data/asn_database.json`。
  - 所有数据源加载、分流裁决与保存前均由 `apply_authoritative_ip_cache` 以 `ip_cache` 权威覆写入/出口 ASN（CF CIDR `exit_ip` 仅采信 CF 缓存），防止次日增量重抓被上游脏文本反向污染回退。
* **防覆盖与安全隔离**：
  * **权威名称防污染**：反查出的 ASN 若已收录于本地权威字典，保留规范化标准名称；针对多租户/分销品牌（如 Claw Cloud 复用阿里云 `AS45102`），保留别名为 `AS45102 Alibaba Cloud (Claw Cloud)`。
  * **两级查表匹配**：第一级执行精准哈希匹配，避免将含 IDC 字符串的名称误判为具体 ASN；第二级仅对权威别名执行词界匹配。
  * **分类保护**：仅对明确的云主机厂商归入机房类别，避免高校学术网与电信宽带被误打标。

#### ⑥ 极速并发探测、缓存修剪与原子安全写入底座（系统级优化）
* **精细化分段互斥锁（`ip:port` 锁粒度）**：
  在 `cf_verify.py` 中，将分段锁主键由传统的粗粒度 `ip` 细化为 `f"{ip}:{port}"`。传统锁会导致某个死 IP 下挂载的数十个不同端口在同一协程队列中被迫串行探测（单 IP 产生高达 50~60 秒的死锁等待）。精细化后，同一 IP 的不同端口可并发建立握手，遇到死节点瞬间并发超时并快速打标淘汰，探测总耗时缩减数倍。
* **全局 SSL 证书上下文单例复用**：
  在 `proxies_verify.py` 与 `cf_verify.py` 中，全面复用模块级单例 `INSECURE_SSL_CTX` 与 `SSL_CTX`。杜绝每次探针请求重复调用 `ssl.create_default_context()` 同步加载操作系统 CA 根证书（单次耗时约 26ms），在高并发下彻底释放异步事件循环，避免协程卡顿。
* **`ip_cache` 活跃集修剪与紧凑序列化（`prune_ip_cache`）**：
  在抓取、代理质检落盘及全流程终态校准后自动执行缓存修剪：动态提取 `cf_ips`、`scan_ips`、`proxyip` 的入出口 IP 以及 `proxies` 的入口 IP/域名、多跳落地出口（`egress_ip`）与域名解析映射（`resolved_ip`），完整保留在用活跃画像；已从全部活跃库淘汰的孤儿记录直接剔除（不保留静态机房 IP 黑名单），并以紧凑 Compact JSON 格式原子覆写，防止缓存文件膨胀。
* **Windows-Safe 全链路原子文件落盘（`atomic_writer`）**：
  封装了具备 Windows 锁兼容与异常清理能力的原子文件写入套件。写盘时先写入 `.tmp` 临时文件，在进入 `os.replace` 覆写之前强制显式执行 `f.close()` 释放文件句柄，彻底杜绝 Windows 平台上的 `PermissionError: [WinError 32]`；若写入中途发生异常，自动拦截并清理未完成的 `.tmp` 临时文件，杜绝污染磁盘。
* **双轨质检管道归一化（`_verify_and_persist`）**：
  `cf_verify.py` 中单条优选与机房扫描优选合流采用统一步调驱动。两阶段质检、缓冲状态统计（`buf_new`、`buf_rec`）、淘汰节点墓地登记与双重稳定质量排序（`first_seen` 降序 + `(fail_count, delay_ms)` 升序）实现 100% 同步执行与代码去重。

---

## 环境变量配置

在 GitHub 仓库 **Settings -> Secrets and variables -> Actions** 中进行配置：

### 1. Repository Secrets（机密密钥 · 位于 Secrets 标签页）

> 💡 **项目只需这 5 项敏感凭据，绝无遗漏**：
> - 启用**全功能官方 API 模式**只需配置前 3 项；
> - 启用 **Telegram 消息推送**只需配置后 2 项；
> - `GITHUB_TOKEN` 为 GitHub Actions 官方内置，无需手动添加。

| 变量名 | 用途 | 适用模式 | 必要性 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `TG_API_ID` | Telegram API ID（纯数字） | 官方 API 模式 | API 必填 | 从 [my.telegram.org](https://my.telegram.org) 获取 |
| `TG_API_HASH` | Telegram API Hash（32位字符） | 官方 API 模式 | API 必填 | 从 [my.telegram.org](https://my.telegram.org) 获取 |
| `TG_SESSION_STR` | Telethon 会话认证字符串 | 官方 API 模式 | API 必填 | 本地运行 `python gen_session.py` 登录生成。<br>⚠️ **极高敏感度凭据**：Session 字符串等价于 Telegram 账号在当前设备的完整登录凭据（可免验证码直接访问），请严密保管，切勿在公开 Issues、截图或构建日志中暴露！ |
| `TG_BOT_TOKEN` | Telegram 通知机器人 Token | 推送卡片 | 可选 | 从 [@BotFather](https://t.me/BotFather) 获取 |
| `TG_CHAT_ID` | 通知接收人 / 频道 / 群组 ID | 推送卡片 | 可选 | 机器人的目标推送聊天 ID |

### 2. Repository Variables（常规运行变量 · 位于 Variables 标签页 · 全可选）

> 💡 **自适应配置机制**：
> - **Variables 默认全部留空即可正常自动运行**，仓库代码内置了开箱即用的默认值。
> - **覆盖优先级（网页配置优先）**：若在 GitHub 网页的 Variables 标签页中配置了自定义变量，系统将优先采用您自定义配置的频道或参数；若留空或未配置，则自动无缝回退至代码内置默认值（如未配置时自动抓取 `@otcjlq` 与 `@danfeng_chat`），完全无需手动干预。

| 变量名 | 用途 | 默认值 | 必要性 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `FETCH_DAYS` | 单次增量回溯天数（扫描时间窗口） | `3` | 可选 | 增量模式下只读取最近 N 天频道消息，加快运行速度 |
| `FETCH_MAX_PAGES` | Web 免登录模式最大抓取页数 | `35` | 可选 | 控制无凭据网页爬虫向前抓取历史消息的最大分页数（每页约 20 条消息） |
| `PROXY` | 抓取代理设置 | 留空 | 可选 | GitHub Actions 云端默认直连 Telegram 无需配置；自建私有 Runner 或特殊网络时可按需配置 |
| `PROXY_CHANNELS` | 代理抓取目标频道/群组（逗号/空格分隔） | `@otcjlq, @danfeng_chat` | 可选 | 自定义抓取通用代理的频道/群组（若未配置自动回退至全局 `CHANNELS` 或默认值） |
| `CF_IP_CHANNELS` | 优选 IP 抓取目标频道/群组（逗号/空格分隔） | `@otcjlq, @danfeng_chat, @C_CFly` | 可选 | 自定义抓取 Cloudflare 优选 IP、轮换优选卡片与测速附件的频道/群组（若未配置自动回退至全局 `CHANNELS` 或默认值） |
| `SUB_URLS` | 外部通用订阅源 URL 列表（逗号/换行分隔） | 内置公共订阅镜像（留空默认） | 可选 | 配置外部公开订阅链接（用于拓展 SSTP 等节点）；如需**彻底禁用外部订阅**，设置为 `off`、`none` 或 `false` 即可；亦可填入自定义订阅链接 |
| `EDT_MIRRORS` | 外部代理源镜像加速前缀列表（逗号/空格分隔） | 留空（自动竞速多组内置镜像源） | 可选 | 配置自定义加速镜像域名或前缀。**系统采用多源并发竞速机制**：所有候选源并发请求，最快有效返回者率先采用，防止单源超时阻塞；若需彻底禁用外部镜像拉取，设为 `off` 即可 |
| `EDT_URLS` | 自定义代理完整 JSON URL 列表（逗号/空格分隔） | 留空（由镜像自动推导） | 可选 | 直接传入多个完整的 proxy json 链接（支持同时混合 https/http/socks5，系统自动按文件名路由），进入并发竞速池 |
| `EDT_BASE_URL` / `EDT_BASE_URLS` | 自建 Worker/CDN 代理基址（支持单个或多个，逗号分隔） | 留空（由镜像自动推导） | 可选 | 用于自建反代加速服务（如 `https://my-proxy.workers.dev/data`），自动拼接 `{base}/{proto}.json` 并参与竞速；注：默认 `fetch.yml` 未透传该变量，主要供本地或自定义部署脚本使用（GitHub Actions 建议使用 `EDT_MIRRORS` 或 `EDT_URLS`） |
| `EDT_HTTPS_URLS` | 专属 HTTPS 代理完整 JSON 候选列表（逗号分隔） | 留空（由镜像自动推导） | 可选 | 高级自定义：直接指定抓取非机房 HTTPS 代理的完整 JSON 地址列表（支持多源并发竞速，协议级最高优先级） |
| `EDT_HTTP_URLS` | 专属 HTTP 代理完整 JSON 候选列表（逗号分隔） | 留空（由镜像自动推导） | 可选 | 高级自定义：直接指定抓取非机房 HTTP 代理的完整 JSON 地址列表（支持多源并发竞速，协议级最高优先级） |
| `EDT_SOCKS5_URLS` | 专属 SOCKS5 代理完整 JSON 候选列表（逗号分隔） | 留空（由镜像自动推导） | 可选 | 高级自定义：直接指定抓取非机房 SOCKS5 代理的完整 JSON 地址列表（支持多源并发竞速，协议级最高优先级） |
| `PROXIFLY_HTTPS_URLS` | 外部 HTTPS 代理源候选列表（逗号/空格分隔） | 留空（默认并发竞速内置源） | 可选 | 支持自定义传入外部代理源 JSON 链接，并发多源竞速拉取 |
| `PROXYIP_ZIP_URLS` | 反代 ProxyIP 外部 JSON 聚合源 URL 列表（逗号/空格分隔） | 内置多源端点（留空默认） | 可选 | 按来源分组拉取并执行高纯度非机房筛查（同源多镜像并发竞速，默认含 cmliussss 与 Xiaobei09/proxyip 高纯度子集）；可自定义覆盖或设 `off` 禁用 |
| `CF_CHECK_ENDPOINT` | SSTP 代理出口检测端点 URL | 留空（不执行） | 可选 | 用于存活 SSTP 节点的第二阶段真实出口 IP 与链路鉴真。<br>💡 **建议自行部署**：本项目**默认不预设第三方公共端点**（避免依赖外部私人服务或产生不可控限流）。推荐使用开源项目 [CF-Workers-CheckSocks5](https://github.com/cmliu/CF-Workers-CheckSocks5) 部署到个人 Cloudflare Workers 免费账号，部署后将个人 Worker 域名填入此处。若留空则仅使用本地探测，完全不调用外部服务。 |
| `CF_CHECK_TOKEN` | SSTP 代理检测端点鉴权 Token | 留空（不鉴权） | 可选 | 当自建的 Cloudflare Worker 开启了 `AUTH_TOKEN` 鉴权时配置，请求时自动附带 `Authorization: Bearer <token>` 请求头（支持自动回退读取 `AUTH_TOKEN`） |
| `CHECK_PROXYIP_URL` | 外部探针鉴真检测 API 端点 | 留空（不执行） | 可选 | 用于存活反代 ProxyIP 与扫描优选出口画像的穿透鉴真与补全。<br>💡 **建议自行部署**：推荐使用开源项目 [CF-Workers-CheckProxyIP](https://github.com/cmliu/CF-Workers-CheckProxyIP) 部署到个人 Cloudflare Workers 免费账号，部署后将个人 Worker 域名填入此处。配置后系统自动对缺少出口信息或未识别 ASN 的节点进行在线探测；默认留空，仅依赖本地原生探测与自带库，不调用任何外部服务。 |
| `CHECK_PROXYIP_TOKEN` | Check ProxyIP 外部鉴真端点鉴权 Token | 留空（不鉴权） | 可选 | 当自建的 Check ProxyIP 端点开启了 `AUTH_TOKEN` 鉴权时配置，请求时自动附带 `Authorization: Bearer <token>` 请求头（支持自动回退读取 `CF_CHECK_TOKEN` 或 `AUTH_TOKEN`） |

### 3. 高级调优参数与本地调试对照（可选）

各引擎脚本还支持以下高级命令行参数，可在本地开发或工作流调整时使用（GitHub Actions 默认已自动配置最优参数）：

| 参数名 / 选项 | 对应脚本 | CI 预设值 | 默认值 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `--concurrency` | 校验脚本 | `反代 250 · 优选 250 · 代理 300` | `代理 300 · 反代 250 · 优选 250` | 质检异步并发协程数，平滑并发兼顾探测速度与对端防刷 |
| `--max-fails` | 校验脚本 | `全部引擎统一为 3` | `全部引擎统一为 3` | 连续失败物理淘汰阈值（全线引擎统一默认 3 次，允许 1~2 次网络抖动缓冲；设为 `1` 即为严格无缓冲模式） |
| `--http-max-fails` | `proxies_verify.py` | `1` | `1` | 明文 HTTP 协议专属淘汰阈值（默认 1 次失败立即移出，杜绝短效僵尸节点占用资源） |
| `--strict` | `proxies_verify.py` | 关闭 | 关闭 | 极致纯净模式（全协议淘汰阈值强制设为 1，等价于 `--max-fails 1 --http-max-fails 1`） |
| `--timeout` | 校验脚本 | `代理 3.0 · 反代 4.0 · 优选 4.0` | `代理 3.0 · 反代 4.0 · 优选 4.0` | 单节点连接建立与 TLS 握手超时秒数（反代与优选默认 4.0s 兼容跨洲 RTT） |
| `--http-timeout` | `proxyip_verify.py` / `cf_verify.py` | `反代 3.5 · 优选 3.0` | `反代 3.5 · 优选 3.0` | HTTP 响应读取与 301 重定向检测统一 deadline 超时秒数 |
| `--http-probe-timeout` | `proxies_verify.py` | `2.0` | `2.0` | 明文 HTTP 协议握手与穿透专属严格超时秒数 |
| `--http-max-latency` | `proxies_verify.py` | `10000` | `10000` | 明文 HTTP 协议最大允许延迟毫秒数，超出直接判定为 slow_timeout 淘汰 |
| `--enrich-only` | `proxies_verify.py` | 关闭 | 关闭 | 极速画像补全模式：仅对现有 `proxies.csv` 补全 ASN 与网络属性打标，跳过网络连通性探测 |
| `--dry-run` | `proxyip_verify.py` / `cf_verify.py` | 关闭 | 关闭 | 演练诊断模式，仅探测统计原因，不覆写数据文件也不登记墓地，自动跳过通知 |
| `--diag-output` | `proxyip_verify.py` / `cf_verify.py` | 留空 | 留空 | 诊断结果输出 JSON 路径，记录每个节点的探测原因明细 |
| `--probe-baseline` | `cf_verify.py` | 关闭 | 关闭 | 探测 300 个官方 Cloudflare Anycast IP 作为并发与网络基线 |
| `--cf-check-endpoint` | `proxies_verify.py` | 留空 | 留空 | SSTP 真实出口与 PPP 链路鉴真端点 URL（默认留空不执行外部检测，可配置个人自建 Worker 端点） |
| `--cf-check-token` | `proxies_verify.py` | 留空 | 留空 | Cloudflare Workers 代理检测端点鉴权 Token (Bearer，默认读取环境变量 `CF_CHECK_TOKEN` / `AUTH_TOKEN`) |
| `--check-endpoint` | `proxyip_verify.py` / `cf_verify.py` | 留空 | 留空 | 外部穿透鉴真端点 URL（默认读取环境变量 `CHECK_PROXYIP_URL`，留空使用本地直接探测） |
| `--check-token` | `proxyip_verify.py` / `cf_verify.py` | 留空 | 留空 | Check ProxyIP 外部穿透鉴真端点鉴权 Token (Bearer，默认读取环境变量 `CHECK_PROXYIP_TOKEN` / `AUTH_TOKEN`) |
| `--check-concurrency` | `proxyip_verify.py` / `cf_verify.py` | `32` | `32` | Check ProxyIP 外部穿透鉴真并发线程数 (默认读取环境变量 `CHECK_CONCURRENCY`，并发多线程调度不盲等) |
| `--no-enrich-exits` | `cf_verify.py` | 关闭 | 关闭 | 禁用扫描优选 IP 存活节点的出口画像探测与非机房反代晋升 |
| `--validate` | `providers.py` | CI 自动运行 | - | 静态门禁预检：校验 ASN 数据库结构完整性、字段合法性与代码内置映射一致性 |
| `--calibrate` | `providers.py` | 由 `cf_verify.py` 末端内置自动调用 | - | 全量数据一致性终态校准：同步以权威 `ip_cache` 纠偏 `cf_ips.csv`、`scan_ips.csv` 与 `proxyip.csv` 的入/出口并剔除 CF 入口、重新计算分类、分流机房反代至扫描池、更新分协议与分国列表；也可单独手动执行 |
| `--no-notify` | 校验脚本 | 流水线静默 | 关闭 | 不单独推送各引擎卡片，由流水线终点聚合为四合一卡片 |
| `DEFER_NOTIFY` | `tg_fetch.py` | `1` | `0` | 延迟 Telegram 推送标记，确保四合一卡片聚合完整 |

---

## 📱 Telegram 运行通知卡片示例

配置 `TG_BOT_TOKEN` 与 `TG_CHAT_ID` 后，流水线运行完成会自动发送四维合一的现代精简风统计卡片：

```text
🚀 节点与优选 IP 同步完成 (🟢 发现 +38 新增 · 🗑️ 剔除 21 死节点)
━━━━━━━━━━━━━━━━━━━━
📅 时间：2026-10-23 18:00:00 (北京时间)
📫 可用代理：1,622 个 (✅ 1,580 存活 · ⚠️ 42 缓冲 [+6 新进 · 12 恢复] · ⚡ 均延 480ms)
   └ 协议分布: TURN 320, SSTP 210, HTTPS 180, SOCKS5 150, HTTP 30
🌐 单条优选：37 条 (✅ 31 存活 · ⚠️ 6 缓冲 [+1 新进 · 2 恢复])
📁 扫描优选：30,096 条 (✅ 29,420 存活 · ⚠️ 676 缓冲 [+45 新进 · 58 恢复] · 440 个 ASN)
   └ 涵盖: Alibaba Cloud, Amazon AWS, Tencent Cloud, DMIT, Aeza, ByteVirt 等
🔀 反代 ProxyIP：1,678 条 (✅ 1,612 存活 · ⚠️ 66 缓冲 [+14 新进 · 19 恢复])
   └ 出口画像: ISP/原生宽带 201 个 · 商业专线 15 个 · 教育政务 6 个
💡 新收录 ASN (已自动归类入库)：
   • AS24940 Hetzner Online GmbH (12 条)
   • AS210644 Aeza Group LLC (8 条)
   └ 共 2 个已自动收录入库
━━━━━━━━━━━━━━━━━━━━
🛡️ 主动鉴真淘汰：
   • 质检规范：报文级穿透鉴真 (永久拒收 CF 自身入口 · 保留第三方 1034 反代 · 过滤异构 CDN · 多协议穿透)
   • 缓冲动态：⚠️ 新增缓冲 66 条 · ♻️ 取消缓冲 91 条 (恢复健康)
   • 淘汰死节点：21 条 [代理 3, 反代 8, 扫描优选 10] (连续失败 ≥ 3 次)
📡 频道与数据源：@danfeng_chat, @otcjlq 等公开频道与外部订阅源
━━━━━━━━━━━━━━━━━━━━
⚡ 总耗时: 182.5s · 🔗 Action #42 · 📦 产物仓库
```

* **锁屏即知变动**：首行支持 `(🟢 发现 +N 新增 · 🗑️ 剔除 N 死节点)` 双状态动态高亮组合呈现，变动一目了然。
* **增量与健康一览（核心：什么是“存活”、“新进缓冲”与“自愈恢复”？）**：
  - **✅ 当次存活（`fail_count = 0`）**：在当次 CI 流水线中成功通过真实握手/穿透质检的节点，排在产物最前列优先使用。
  - **⚠️ 缓冲保护（`1 <= fail_count < 3`）**：在当次探测中因公网跨洲抖动、偶发丢包或目标端短暂限流导致超时的节点。系统设定了 **1~2 次容忍缓冲期**（排在存活节点之后保留，连续 3 次失败才彻底物理淘汰）。
  - **📊 跨轮次动态对比（评估质检算法准确性）**：
    - **`+N 新进`（首次转入缓冲）**：上一次运行还是健康可用（`old_fail_count = 0`）的节点，在本次探测中首次出现不可达（`new_fail_count = 1`）。若单次大面积激增，通常提示外部跨洲网络波动或对端短时限流。
    - **`N 恢复`（自愈恢复健康）**：上一次运行处于缓冲期（`old_fail_count > 0`）的节点，在本次探测中重新连通成功、`fail_count` 自动清零恢复健康！
    - **准确性评估价值**：「恢复健康」的持续发生，直接印证了缓冲保护机制的抗误杀鉴真能力——成功挽救了被瞬时网络波动假死误伤的有效节点；通过观察新进缓冲与自愈恢复的动态平衡，可以清晰量化当前网络环境与校验方法的真实稳定性。
  - **⚡ 均延计算纯净度**：实测平均延迟（如 `均延 520ms`）**仅计算当次实测存活节点**的最新耗时，严格排除处于缓冲期失败节点的历史陈旧数据污染。
* **自动分类入库审计**：遇未收录新自治系统时动态展示 `💡 新收录 ASN (已自动归类入库)` 明细（展示前 4 个及收录总数），全量命中时自动隐藏，0 视觉噪音。
* **主动鉴真审计**：实时汇报全协议穿透质检、TLS + 301 重定向鉴真与连续失败永久淘汰数量。
* **细分淘汰明细**：底栏汇报各引擎分类淘汰数量 `[代理 X, 反代 Y, 扫描优选 Z]`，精准掌控全库死节点流失情况。
* **厂商覆盖一览**：自动统计展示覆盖的主力机房与服务商。
* **一键直达日志**：附带 GitHub Action 运行记录与产物仓库直达超链接。

---

## 🚀 云端自动化部署指南（推荐 · 3步极简托管）

本项目可完全托管于 **GitHub Actions** 自动运行，所有抓取、质检、推送到 `data/` 及日志维护完全在云端完成，**日常使用无需在本地电脑常开脚本，也无需自备服务器**。

### 第一步：Fork 本仓库
点击仓库右上角 **Fork** 按钮，将本项目复制到您的个人 GitHub 账号下。

### 第二步：配置 GitHub Secrets（按需选择模式）
进入您的 Fork 仓库，点击 **Settings -> Secrets and variables -> Actions**，添加 Repository secret：

#### 方案 A：🚀 零门槛免登录模式（开箱即用）
* **无需配置任何密钥**！
* 保持 Secrets 留空即可，系统自动以 Web 免登录模式运行，定时同步公开频道消息正文中的通用代理与单条优选 IP。

#### 方案 B：🛡️ 官方 API 全功能模式（强烈推荐 · 解锁机房测速大池与反代池）
若需要自动下载附件（获取 DanFeng CSV、OTC 测速扫描 TXT、ProxyIP 反代池等附件）：
1. 访问 [my.telegram.org](https://my.telegram.org) 登录获取 `API ID` 与 `API Hash`。
2. **（仅需在本地运行一次）** 生成认证字符串（因 Telegram 登录需交互式输入手机验证码）：
   ```bash
   pip install telethon
   python gen_session.py
   ```
   按终端提示输入手机号与验证码后，控制台将输出一串 Session 字符串。（脚本内置自动识别本地运行的代理端口，并以 SOCKS5 远程 DNS（`rdns=True`）模式直连 Telegram，国内开发环境免受 DNS 污染困扰，开箱平滑直连）。
3. 在 GitHub Secrets 中填入对应 3 项：
   - `TG_API_ID`：你的 API ID（纯数字）
   - `TG_API_HASH`：你的 API Hash（32 位字符）
   - `TG_SESSION_STR`：生成的 Session 字符串

#### 方案 C：📱 Telegram 统计卡片与即时告警（可选）
若希望每天收到汇总统计卡片，并在流水线异常时及时收到警报：
- `TG_BOT_TOKEN`：Telegram 机器人 Token（从 [@BotFather](https://t.me/BotFather) 获取）
- `TG_CHAT_ID`：目标接收人 / 频道 / 群组 ID

---

### 第三步：启用 Actions 定时任务
1. 打开仓库的 **Actions** 标签页，点击绿色按钮开启工作流权限（*“I understand my workflows, go ahead and enable them”*）。（注：流水线 YAML 已显式声明 `permissions: contents: write` 与 `actions: write`，开箱即支持自动提交数据产物与清理历史运行；若为 Fork 仓库，可在 Settings -> Actions -> General 中确认 "Workflow permissions" 允许读写）。
2. **自动定时调度**：每天 **北京时间 08:15（UTC 00:15）** 自动执行完整的流水线（位于 Cloudflare Workers 每日免费额度刷新后，并微调 15 分钟避开整点排队拥堵）。
3. **手动随时触发**：在 Actions 页面左侧点击 **Fetch Proxies and CF IPs** ➔ **Run workflow**，支持自定义输入回溯天数 `fetch_days`、检测端点 `cf_check_endpoint`、镜像加速源 `edt_mirrors` 与自定义地址 `edt_urls`，按需随时触发同步。

---

## 🛠️ 开发者指南与本地离线调试（可选）

> 💡 **普通使用者无需阅读本节**。仅供希望修改爬虫规则、二次开发或本地排查问题的开发者参考。

### 本地环境配置
```bash
git clone https://github.com/你的用户名/tg-proxy-fetcher.git
cd tg-proxy-fetcher
pip install -r requirements.txt
```
*注：若在中国大陆本地开发，脚本会自动尝试读取系统代理设置（如 v2rayN）；或通过 `$env:PROXY="socks5h://127.0.0.1:10808"` 显式指定代理。*

### 本地回归校验与测试命令
```bash
# ① 语法与静态门禁预检（与 GitHub Actions 门禁一致，执行语法、未定义变量与 ASN 数据库一致性校验）
python -m py_compile *.py
pip install ruff
ruff check . --select F,E9 --ignore E501
python providers.py --validate

# ② 通用代理连通性质检（支持按协议分流阈值，明文 HTTP 专属严格淘汰；支持 --strict 或 --enrich-only）
python proxies_verify.py --concurrency 100 --no-notify
# 极速画像补全模式（跳过网络连通性探测，仅刷新 ASN/ISP/net_type）：
python proxies_verify.py --enrich-only

# ③ 反代 ProxyIP 应用层穿透质检（永久拒收 CF 自身入口，校验第三方 1034 反代并过滤异构 CDN 伪节点）
python proxyip_verify.py --concurrency 150 --no-notify
# 演练诊断模式（仅探测与统计，不覆写生产数据也不登记墓地）：
python proxyip_verify.py --concurrency 150 --dry-run --diag-output diag_proxyip.json

# ④ 全量优选 IP 两阶段（TLS + HTTP 301）主动鉴真（永久拒收 CF 自身入口，执行报文特征排他）
python cf_verify.py --concurrency 150 --timeout 3.0
# 官方 Anycast 300 基线诊断与演练（仅诊断探测，不纳入产物池）：
python cf_verify.py --probe-baseline
python cf_verify.py --dry-run --diag-output diag_cf.json

# ⑤ 全量数据一致性终态校准（重新计算分类、机房反代分流至扫描池、更新分协议与分国列表）
python providers.py --calibrate
```

---

## 🙏 致谢

本项目节点与优选 IP 数据源及配套工具来自以下公开频道与开源项目，在此表示诚挚感谢：

- **Telegram 公开频道与交流群**：
  - [OTC 交流群 (@otcjlq)](https://t.me/otcjlq)
  - [DanFeng 交流群 (@danfeng_chat)](https://t.me/danfeng_chat)
- **开源代理与工具项目**：
  - [EDT-Pages/Proxy-List](https://github.com/EDT-Pages/Proxy-List)（开源多协议代理数据源）
  - [Proxifly/free-proxy-list](https://github.com/proxifly/free-proxy-list)（开源多协议代理镜像）
  - [cmliu/CF-Workers-CheckSocks5](https://github.com/cmliu/CF-Workers-CheckSocks5)（开源 Cloudflare Workers 多协议鉴真检测端点实现）
  - [cmliu/CF-Workers-CheckProxyIP](https://github.com/cmliu/CF-Workers-CheckProxyIP)（开源 Cloudflare Workers 反代 ProxyIP 穿透检测端点实现）
  - [VPN Gate 学术实验项目](https://www.vpngate.net/)（日本国立筑波大学研究生院全球分布式学术中继网络）

---

## 📄 开源许可证 / License

本项目遵循 [MIT License](LICENSE) 协议开源。
