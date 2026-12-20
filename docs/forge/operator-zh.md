# REA Forge：面向 Agent 的逆向工作台

这是本地发行版的交付记录，不是已连接客户端列表。2026-12-12 核对的目录标识为
`rea` / `6.7.0`，发行标识为 `forge-local`，Node 固定为 `24.18.0`。
当时的构建目录有 194 条 CLI 命令、314 个 MCP 名称（其中 94 个以 `forge_`
开头）和 6 个提示。它包括开发中的声明，不能用总数推算可用数量。
独立候选 `0742f99` 有 304 个 MCP 名称（含 84 个 Forge），已用自建样本直调核对下表五类文件。
新源码、独立候选、已注册服务与当前聊天是四种不同状态。

## Agent 入口

先核对当前会话实际列出的 MCP 工具，再按任务选择操作。CLI 与 MCP 复用同一服务，
无需为每个引擎另开常驻进程。安装预演或本地构建成功不等于客户端已接入。
配置见[本地选择](static-configuration.md)，接入核对见[本地发行](local-distribution.md)。

## 常用文件：先取最少事实

首个参数是显式的本地 `path`。按需读当前能力状态，不在每次查询前跑安装或诊断。
先对照输入 SHA-256、参数、引擎版本和配置。相同才复用，缺件或不匹配时标明原因。
历史回执用 `receipt_path` 与 `receipt_sha256` 成对定位。分页读出所需行，
注明来源和未覆盖部分。把观察、推断和未知分开；反编译文本不是原始源码。

仅当回读工具的契约列出 `check_current` 时，才可用它核对当前文件。
PE 静态检查传 `{path}`，APK 验签传 `{path, timeout_ms}`，超时值沿用原请求。
成功时 `historical_readback` 和 `current_input_match` 都为真：原文件与分析条件匹配，
没有重新分析。旧回执、配置或文件变化不能证明当前状态，需要时重新查询原件。
会话内的证据 ID 失效后，应重新获取父证据；不要重复提交已失效的 ID。

| 问题 | 第一次读取 | 下一步与限制 |
| --- | --- | --- |
| PE 是什么架构、依赖什么？ | `forge_inspect_pe` 的 `value.machine` | 用原回执调用 `forge_read_pe_result`，选择 `facet: "imports"`，看 `rows[].value.dll`。仅说明声明的导入；`is_pe: false` 时停止 PE 分析 |
| JAR 里有什么类和成员？ | `forge_inspect_java` | 只有类清单时用 `forge_disassemble_java`，指定 `class_name` 和 `engine: "javap"`，按描述符区分重载。不运行类 |
| .NET 程序集有哪些类型？ | `forge_inspect_dotnet`，`view: "types"`、`details: false` | 用 `offset` 和 `limit` 续页；类型清单不证明执行过 |
| APK 包名与签名是否有效？ | `inspect_android_package` 的 `summary`；验签另用 `forge_verify_apk` | 用 `receipt_path` 与 `receipt_sha256` 调用 `forge_read_android_result`。历史证据不代表文件未变，验签不证明发布者可信 |
| 离线 PCAP 有哪些协议？ | `inspect_pcap_capture`，仅要概览时用 `detail: "summary"` | 缺具体协议事实时回读已保留视图；未覆盖字段标为未知，不启动采集 |

## 任务选路

下表的“已验”指[历史分组验证](verification.md)，不代表本次运行或本次修改后的原生回归。
只列有证据的代表性操作；每个工具还取决于所选配置、输入、依赖和授权。
遇到离线或占用条件时保留用户会话，不启动替代服务。

| 组 | 任务 | 首选操作或状态 | 环境与限制 |
| --- | --- | --- | --- |
| G01 | 读取字节、查找、模板结构 | `forge_read_binary_bytes`、`forge_search_binary_bytes`、`forge_inspect_binary_structure` | 宿主已验；模板另需准入，分块优化只做离线验证 |
| G02 | JAR、类和成员清单 | `forge_inspect_java` | 宿主已验；要求已配置工具，新存储归属待原生复验 |
| G03 | .NET 类型和资源 | `forge_inspect_dotnet` | 宿主已验；输入与派生产物分离 |
| G04 | 编码、压缩和格式配方 | `forge_list_cyberchef_operations`、`forge_validate_cyberchef_recipe` | 宿主已验；仅登记的离线操作 |
| G05 | 读取 IDA 已有结果 | `forge_read_ida_result` | 宿主静态组已验；按路径与摘要读取，不借用用户 GUI |
| G06 | Python 字节码版本、读取结果 | `inspect_python_pyc`、`forge_read_python_result` | 仅非模型部分；模型推理受资源限制 |
| G07 | PE 头和依赖关系 | `forge_inspect_pe`、`forge_resolve_pe_dependencies` | 宿主部分通过；静态结果不等于系统装载，DiE 等仍有缺口 |
| G08 | 读取已有静态报告 | `forge_read_enrichment_result` | 宿主已验；回执与摘要必须匹配 |
| G09 | APK 清单、签名 | `inspect_android_package`、`inspect_apk_signature` | 宿主已验；不涉及安装或运行 |
| G10 | HAP 清单 | `forge_inspect_hap` | 宿主已验；D03 另列 |
| G11 | VM 会话 | 部分完成 | 需要指定 guest；本机不替代 |
| G12 | Windows 调试 | 未交付 | 不声明可用 |
| G13 | 雷电与设备 | 部分完成 | 旧操作中断不代表成功；当前可用性由对应版本及实例的实际状态决定，不自动重试 |
| G14 | 移动端运行 | 未交付 | 不声明可用 |
| G15 | 实时流量 | 未交付 | 主机代理不变，不依据旧请求判定正在运行 |
| G16 | 已保存的流量、API 文件 | `inspect_pcap_capture` 概览、`inspect_packet_capture` 字段、`forge_inspect_api_asset` 文档 | 仅已选离线文件；guest 部分未交付 |
| G17 | 读取已有系统观测 | `forge_read_system_result` | 宿主已验；留存记录不是当前状态 |
| G18 | DudeSuite / Yakit | 部分验证，整组阻塞 | 没有可靠的 DudeSuite 调用接口证据 |

## 数据保留

脚本、草稿和版本历史由独立的[离线归档工具](migration-inventory.md)核验。
归档只作数据读取，不执行恢复文件。未确认备份、依赖和所有权前不得删除原件。

## 暂缓、条件与排除

- D01：Burp 配置暂缓。项目配置首字符 U+FEFF 与 Target 初始化错误有独立记录，因果关系未确认；保留原有安装。
- D02：JEB 版本、许可及接口未确认；远程调试暂缓。
- D03：ark_asm、Linux arkdecompiler、ReArk/Hyle 的可用依赖或执行环境未确认。
- D04：G18 与 Apipost 部分功能缺实测或接口证据，不以同类工具冲抵。
- D05：独立确认、进程互斥和操作后核验已用 SDK 客户端与模拟后端验证。
  日常客户端尚未接通这套管理会话，未执行真实删除、回滚或重置。结果未知时保留未决记录，禁止自动重试。
- X01：淘汰的旧工具、旧路由不再单列适配器，不代表可以删除用户软件。
- X02：独立内存取证、排除的鸿蒙组件、杂项和资料库不在范围内。
- X03：不引入第二套代理平台、路由、编排语言。
