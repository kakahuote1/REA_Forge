# REA Forge 使用速查

这是本地发行版的交付记录，不是已连接客户端列表。2026-12-12 核对的目录标识为
`rea` / `6.7.0`，发行标识为 `forge-local`，Node 固定为 `24.18.0`。
当时的构建目录有 194 条 CLI 命令、314 个 MCP 名称（其中 94 个以 `forge_`
开头）和 6 个提示。它包括开发中的声明，不能用总数推算可用数量。
新源码、旧构建、已注册服务与当前聊天是四种不同状态。

## 人工入口

在本地仓库根目录，使用已有的固定版本 Node 和本地构建，按需运行单条：

```powershell
node scripts/rea.mjs --help
node scripts/forge/verify-setup-preview.mjs
```

第一条查看 CLI 帮助。第二条只在临时目录预演 Codex 安装，检查入口、技能、配置保留及备份，
不会把 MCP 接入日常客户端。配置路径见[本地选择](static-configuration.md)，
接入与身份核对见[本地发行](local-distribution.md)。未完成真实客户端读回前，
不要把它当作本次聊天正在使用的工具；也不需要按引擎分别开服务。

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
| G13 | 雷电与设备 | 部分完成 | 实例归属与待核对操作未结清，不自动重试 |
| G14 | 移动端运行 | 未交付 | 不声明可用 |
| G15 | 实时流量 | 未交付 | 主机代理不变，不依据旧请求判定正在运行 |
| G16 | 已保存的流量、API 文件 | `inspect_pcap_capture` 概览、`inspect_packet_capture` 字段、`forge_inspect_api_asset` 文档 | 仅已选离线文件；guest 部分未交付 |
| G17 | 读取已有系统观测 | `forge_read_system_result` | 宿主已验；留存记录不是当前状态 |
| G18 | DudeSuite / Yakit | 部分验证，整组阻塞 | 没有可靠的 DudeSuite 调用接口证据 |

## 工作台与保留

`bridge/forge/workbench/lite-xl` 为未部署的独立用户配置源，沿用已有 Lite XL 的
文件树、中文字体、标签、文件查找和显式保存。需要现有数据目录中的
`fonts/NotoSansCJKsc-Regular.otf`。它不加载旧控制插件、LSP 或自动恢复工作区；
未替换用户现有编辑器。无界面布局检查不等同于 GUI 验收。

检查 Windows 便携布局时，程序同级的 `user` 优先于 `LITE_USERDIR`，不能仅凭
环境变量认定配置隔离。普通目录使用同级 `data`，放进 `bin` 时改为读取上级的
`share/lite-xl`。不得直接覆盖现有用户配置。

长路径优先显示文件名末尾、扩展名和未保存标记。顶部「保存」只作用于当前显示的文档；
如果项目、文档或文件名在点击前后改变，旧点击失效，核对标题后再保存。
常规索引和大项目目录搜索都会跳过历史、草稿、内部缓存、私有归档等保留名称；
相近的名称（如 .history-old）仍可见。这是浏览过滤，不是访问限制。

Lite XL 2.1.8 按文本行保存，可能给空文件或末尾无换行的文件补换行，
也可能把混合行尾统一成 CRLF。需要原始字节时，请使用[归档版本副本](migration-inventory.md)，
不要用编辑器重新保存来验证原始摘要。

在该配置源中，顶部「侧栏」控制侧栏显隐。左侧「脚本库」就地列出当前主项目已有的项目、公共、应用、
模板、社区和生成目录。选择后仍用原生文件树展开和打开文件。「文件树」恢复全部
项目；切换视图不关标签、不写文件。没有对应目录时显示「暂无脚本库」。
键盘可用命令面板查找 `Forge Library`，选择对应分组或 `All`。
顶部「输出」或命令 `Forge Editor: Toggle Output` 展开或收起下方的 Lite XL 日志，
可拖动分隔条调高。此处是编辑器日志，不是终端或设备输出，不会发起连接。

未接后端时显示“离线编辑”。仅保留请求时显示“已请求”；“当前就绪”只接受同一选择、
同一代次和同一轮刷新在 5 秒以内的有效观测。主机来源未核实则显示“未核实”，
显示层不自动切换代理，不能把此状态当作已停止或正在采集的证明。

文件保留见[迁移库存](migration-inventory.md)。没有完成恢复、旧路径依赖、
锁与共用环境检查前，不删除旧目录。开发中源文件不等于已安装发行包。

## 暂缓、条件与排除

- D01：Burp 配置暂缓。项目配置首字符 U+FEFF 与 Target 初始化错误有独立记录，因果关系未确认；保留原有安装。
- D02：JEB 版本、许可及接口未确认；远程调试暂缓。
- D03：ark_asm、Linux arkdecompiler、ReArk/Hyle 的可用依赖或执行环境未确认。
- D04：G18 与 Apipost 部分功能缺实测或接口证据，不以同类工具冲抵。
- D05：单对象确认、拒绝与串行规则只做契约验证。未执行真实删除、回滚或重置。
- X01：淘汰的旧工具、旧路由不再单列适配器，不代表可以删除用户软件。
- X02：独立内存取证、排除的鸿蒙组件、杂项和资料库不在范围内。
- X03：不引入第二套代理平台、路由、编排语言或编辑器底座。
