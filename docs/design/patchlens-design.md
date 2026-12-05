补丁差异分析工具设计文档
2026-12-03 起草 · 2026-12-04 更新（新增已定决策、实现规格、任务清单）

摘要
PatchLens 是一个开源的二进制补丁差异分析工具。给它一次安全更新的新旧两版二进制，或者直接给 CVE、KB 编号，它会自动完成下载、反汇编、函数匹配和控制流图对比，输出三样东西：按可疑度排序的改动函数、并排对齐的 CFG 差异视图，以及每条都附带证据的漏洞假设。

BinDiff、Diaphora、Ghidra 版本追踪和 ghidriff 已经能回答“哪里变了”，但“修了什么”仍要研究员一个函数一个函数地读。PatchLens 把这一步也放进流水线：先用补丁模式规则、可达性分析和噪声过滤给出排序与证据，LLM 只作为可选的解释层；整条流程既能在界面里交互使用，也能在命令行里端到端跑完。核心指标是让真正的修复函数排进前五：不开 LLM 时不低于 60%，开 LLM 时不低于 80%。

关键设计决定：

反汇编不自研。默认用 Ghidra 无头模式（PyGhidra），同时支持 IDA（idalib）、Binary Ninja 和 BinExport 导入，结果可以导出成 BinDiff 格式。
特征、匹配和差异放在 Rust 核心引擎里，打包成 Python 库发布；编排、规则和插件用 Python。
函数匹配分锚点、传播、全局指派、校验四个阶段，相似度和置信度分开计算；CFG 对比用基本块指派，再叠加指令级和伪代码级差异。
界面以 Web 为主，并排 CFG 用并集图统一布局；报告可以导出成单文件 HTML、JSON 和 SARIF。
以 Apache-2.0 许可开源。
按 2 到 3 名核心开发者的节奏估算，约 14 周交付跑通 Windows 补丁日场景的 MVP，约 40 周发布 1.0。

原来的 7 个待决问题已在 2026-12-04 全部定案（见“已定决策”）。“实现规格”和“任务清单”两节把设计细化到版本、目录、表结构、接口和 54 个带验收标准的任务，可以直接交给编码智能体按顺序实现。代码仓库：github.com/FLAMINGOFF/PatchLens。

背景与目标
厂商发布安全更新时很少说明修了什么，研究员只能对比新旧二进制自己找修复点。PatchLens 要把这件事从几小时的手工排查，压缩成几分钟就能拿到的一张带证据的候选排序表。

现状的痛点
定位慢：一次更新里“有变化的函数”动辄成百上千，绝大多数是编译器噪声、重构或功能改动。Bishop Fox 的四个测试用例中，改动函数分别有 27、134、708 和 1424 个（来源）。
工具链割裂：下载补丁、解包、拉符号、反汇编、对比、读伪代码分散在五六个工具里。BinDiff 和 Diaphora 依赖桌面交互，ghidriff 只输出静态报告。
只回答“哪里变了”：现有工具给出相似度和差异，判断“这是不是安全修复、修的是哪类漏洞”全靠人。
时间窗口在缩短：Mandiant 统计 2023 年漏洞从披露到被利用平均只有 5 天，2018–2019 年是 63 天；12% 的 n-day 在一天内就被利用（来源）。M-Trends 2026 显示漏洞利用连续第六年是第一大初始入侵途径，占 32%（来源）。防守方同样要快速读懂补丁，才能排修补优先级、写检测规则。
目标用户
用户	典型任务	最在意
漏洞研究员、N-day 研究者	从补丁反推漏洞根因与触发路径	定位准确、能深入到指令和伪代码
检测工程与应急响应	补丁日当天判断风险、写检测规则	速度、批量处理、可分享的报告
安全厂商情报团队	每月批量分析全部更新	自动化、可接入流水线
学术研究者	二进制相似性与补丁分析研究	开放数据格式、可复现的基准
目标与非目标
自动定位：输出按“是安全修复的可能性”排序的改动函数，每个分数都能拆开看由哪些证据构成。
四层差异：函数级、基本块级、指令级、伪代码级差异，并排可视化。
端到端自动化：从 CVE、KB 编号或两个固件包出发，一条命令得到报告。
免费可用、后端无关：默认只依赖 Ghidra，已有 IDA 或 Binary Ninja 许可的用户可切换后端。
可扩展：匹配阶段、安全模式规则、报告模板、LLM 接入都是插件。
非目标：不自研反汇编器和反编译器；不生成可用的利用代码；首版不处理加壳混淆样本、跨架构对比（如 x64 对 ARM64）和 .NET、Java 等托管代码。

成功指标（1.0 版本）
指标	目标值	说明
函数匹配 F1	≥ 0.95	用带符号版本对作真值，去符号后测试
修复函数进入 Top-5 的比例（不用 LLM）	≥ 60%	在自建的补丁基准集上测量
修复函数进入 Top-5 的比例（开启 LLM 复核）	≥ 80%	同上
中型驱动端到端耗时（约 3 万函数，分析已缓存）	≤ 2 分钟	8 核、32 GB 内存
无安全修复的更新被误报为高分的比例	≤ 10%	负对照样本
这些目标值需要在第一个阶段先跑出 ghidriff、BinDiff 的基线后再校准。作为参照，Patch2Vuln 的确定性排序在 20 个 Ubuntu 安全更新上 Top-5 命中 7 个（来源），Akamai 的 LLM 流水线在 Windows 补丁上找对漏洞函数的比例为 83.9%（来源）。

使用场景
首发场景定为 Windows 补丁日：系统二进制基本都有公开 PDB，需求量最大，最容易做出效果；固件与 Linux 场景在 Beta 阶段补齐。

场景	输入	主要难点	计划支持
Windows 补丁日	CVE 或 KB 编号、组件名	补丁包是差分格式，需要还原完整文件；微软常把修复包在功能开关后面	MVP
IoT 固件静默修复	两个版本的固件包	无符号、MIPS/ARM 架构、先要找出哪些文件变了	Beta
Linux 发行版与开源库更新	新旧 .deb/.rpm 包	发行版回移补丁与上游代码不一致，需要调试符号	Beta
防守方批量分析	一整个月的更新	数百个文件里先挑出与安全相关的变化	Beta
macOS / iOS 更新	两个 IPSW	dyld 共享缓存体积大，需先拆出单个库	1.0 之后
以 Windows 补丁日为例，端到端流程如下：

研究员看到公告“某驱动权限提升，CWE-416 释放后使用”，执行 patchlens fetch，工具通过 Winbindex 索引从微软符号服务器拉取补丁前后的驱动文件和对应 PDB。
patchlens diff 调用 Ghidra 无头分析两个版本（按文件哈希缓存），完成函数匹配和函数内差异，写入一个 .pldb 会话文件。
patchlens triage 结合公告里的组件和漏洞类型给改动函数打分，列出 Top-10 候选及其命中的模式，例如“引用计数释放改为条件执行”“新增功能开关检查”。
研究员在 Web 界面里打开第一名，看并排控制流图和伪代码差异，确认修复点，并写下结论。
导出单文件 HTML 报告发给团队；需要时导出 Markdown 用于写博客或工单。
现有工具调研
“找出哪里变了”已经有成熟的开源方案，但它们都停在差异本身；回答“修了什么”的只有近两年的 LLM 研究原型。下表的星标和最近提交时间取自 GitHub，截至 2026-12-03。

成熟的差异工具
工具	形态与后端	匹配与差异方法	面向补丁分析的能力	许可证	星标 / 最近提交
BinDiff	桌面 GUI 加命令行；经 BinExport 支持 IDA Pro、Ghidra、Binary Ninja	多轮函数与基本块匹配，沿调用图传播；MD-index 等方法见其 2005 年论文	并排 CFG、相似度与置信度；没有安全语义	Apache-2.0	3.3k / 2026-11-26
Diaphora 3.4	IDA 插件，支持 IDA 7.4 到 9.4	数十种启发式，含伪代码、微码和编译单元特征	汇编、CFG、伪代码并排差异；提供“潜在已修复漏洞检测”	AGPL-3.0	4.5k / 2026-11-25
Ghidra 版本追踪与 BSim	Ghidra 内置，当前为 12.1（2026 年 5 月）	多种关联器（精确字节、指令、助记符、符号、引用、隐含匹配）；BSim 做特征向量相似检索	主要用于在版本间迁移标注；12.0 起函数比较窗口支持双反编译视图和函数图	Apache-2.0	—
ghidriff	Python 命令行，用 PyGhidra 驱动 Ghidra 无头分析	SimpleDiff、StructualGraphDiff、VersionTrackingDiff 三种引擎	输出 Markdown、JSON、并排 HTML，补丁日分析文章里最常见	GPL-3.0	829 / 2026-11-29
QBinDiff	Python 库，读取 BinExport 和 Quokka 导出	把差异建模为网络对齐问题，用置信传播同时考虑特征相似度和调用图拓扑	没有安全语义；也能对齐任意图	Apache-2.0	252 / 2025-05-05
diffrays	IDA Pro 9.1 以上，基于 IDA Domain API	提取并对比伪代码，结果存 SQLite	自带 Web 界面；可按 CVE 自动拉取 Windows 组件	MIT	352 / 2025-12-02
Binary Ninja 二进制相似性	6.0 版（2026-09-03）新增，仅 Ultimate 版，实验特性	以 BinDiff 和 WARP 作为匹配提供方，可用插件扩展	同步的图视图和线性视图；官方说明它不是新的差异引擎	商业	—
LLM 辅助的补丁分析
方案	做法	公开结果
Bishop Fox（2025-08）	Binary Ninja 加 BinDiff 取出改动函数的 MLIL；LLM 先逐个总结，再结合公告用 raink（MIT）做列表排序	66% 的测试用例在 Top-25 里找到已知漏洞函数；公告信息少时效果差
Akamai PatchDiff-AI（2025-12）	三个智能体分工：Windows 内部知识、逆向与差异、漏洞研究	三个补丁日的结果：文件选对 88.6%，函数选对 83.9%，根因正确 71.4%；平均每份报告约 0.14 美元；仓库未声明许可证
Patch2Vuln（UCL，2026-05）	离线智能体：ghidriff 差异，加入内存安全特征的确定性排序，再做本地验证	20 个 Ubuntu 安全更新定位 10 个；Top-1 命中从 2 个提到 4 个；失败里有 6 个源于差异或排序漏掉
学术进展
SigmaDiff（NDSS 2024）：在反编译伪代码上构建过程间程序依赖图，用深度图匹配做伪代码级差异，论文报告准确率和效率都优于 Diaphora 与 DeepBinDiff。
BARRACUDA（NDSS 2026，港科大）：用强制执行和动态指令对齐产生高置信锚点，锚点精度 92.1%，让 DeepBinDiff 的 F1 提升 12.3% 到 42.7%。
对 PatchLens 的启示
匹配算法不是空白：BinDiff、QBinDiff 都是 Apache-2.0，可以直接互通或借鉴。PatchLens 的精力应放在补丁场景的调优上：符号、噪声、置信度。
安全语义是空白：成熟工具里只有 Diaphora 有“潜在已修复漏洞”提示，其余都停在“哪里变了”。
LLM 的上限取决于差异质量：Patch2Vuln 的失败一半以上出在差异或排序；Bishop Fox 也要专门提示模型忽略栈 cookie 的变化。所以先做好确定性的差异与排序，LLM 只做上层解释。
缺少能交互、能分享的结果：ghidriff 的静态报告最接近，但不能在报告里联动查看 CFG 和伪代码。
许可证边界：Diaphora（AGPL-3.0）和 ghidriff（GPL-3.0）只能借鉴思路，代码不能并入 Apache-2.0 的 PatchLens。
下图按两条轴摆放这些工具：成熟工具集中在下半区，上半区只有 LLM 研究原型。PatchLens 的位置是上半区里开源、可复现、带可视化的工程化工具。

图：现有工具定位（自动化程度 × 结论层次）。Markdown 版省略此图，要点见本节文字。

右上区现有的三个方案都以 LLM 为核心；PatchLens 让确定性证据先行、LLM 只作可选的一层，并提供交互式可视化和 Apache-2.0 许可。

总体架构
PatchLens 是一条五段流水线：获取、导出、匹配与差异、推断、展示。反汇编交给成熟引擎，自研部分集中在匹配、差异和推断三层。层与层之间只通过两种稳定的文件交接：按二进制缓存的分析导出（PLX）和每次对比一份的会话库（.pldb）。

图：PatchLens 架构（七层模块与两种交接文件）。Markdown 版省略此图，各层职责见下方“模块职责”表。

虚线框都可以不装：只用 Ghidra、不开 LLM，整条流水线依然完整可用。

模块职责
层	职责	实现
获取层	按 CVE、KB、包版本或固件下载并解包，还原完整二进制，拉取 PDB 与调试符号	Python；Winbindex 索引加微软符号服务器、debuginfod、unblob
分析后端	调用反汇编器自动分析，导出函数、基本块、指令、CFG、调用图、引用和伪代码	Ghidra（默认，PyGhidra 无头）、IDA（idalib）、Binary Ninja、BinExport 导入
特征层	计算函数与基本块的哈希、结构指纹、引用集合和可选的嵌入向量	Rust
匹配层	多阶段函数匹配，给每个配对打相似度和置信度，并记录证据	Rust
差异层	基本块匹配，指令级、伪代码级和调用图差异，噪声标注	Rust；伪代码语法树差异由 Python 编排
推断层	安全补丁模式规则、可疑度评分、公告关联、可选的 LLM 解释	Python 规则引擎加 Rust 评分
存储	PLX 按文件 SHA-256 缓存；.pldb 是单个 SQLite 文件	SQLite，大字段用 zstd 压缩
展示层	命令行、Web 界面、单文件 HTML 报告、Markdown/JSON/SARIF、反汇编器插件、MCP 服务	TypeScript/React、Python
技术选型
决策	选择	理由	备选
默认分析后端	Ghidra 12.x，PyGhidra 无头模式	免费开源、架构覆盖广、支持 PDB 和 DWARF、自带反编译器；12.0 起 Python 脚本默认走 PyGhidra	IDA 9.x 的 idalib；Binary Ninja（无头模式需商业版）
互通格式	读 BinExport，写 BinDiff 结果库	直接复用 Google 维护的三家导出器，结果能在 BinDiff 界面里打开	Quokka
核心引擎语言	Rust，用 PyO3 和 maturin 打包成 Python 轮子	十万级函数的特征计算和匹配需要原生性能与并行；用户仍然只需 pip install	C++（构建复杂）；纯 Python（慢一个数量级）
编排与插件语言	Python 3.11 以上	逆向社区的通用语言，三家后端都有 Python API	—
存储	SQLite 单文件	一次对比一个文件，便于分享，其他工具也容易读	Parquet（不便随机读写）
Web 界面	TypeScript 加 React；CFG 用 ELK.js 分层布局；大图用 WebGL 渲染	分层布局最适合控制流图，WebGL 能撑住上千个节点	Cytoscape.js、dagre
LLM 接入	OpenAI 兼容接口，可接本地或云端模型，默认关闭	离线可用，不绑定单一厂商	—
数据模型与交换格式
两种文件把各层解耦。每个二进制一份分析导出（PLX），按文件 SHA-256 缓存，同一文件只分析一次；每次对比一份会话库（.pldb），装着匹配、差异、评分和人工结论，可以直接发给同事打开。

PLX 是 BinExport 的超集：多了归一化指令、伪代码及其语法树、IR 摘要（Ghidra P-code、IDA 微码或 Binary Ninja MLIL 的统计特征）、符号来源和函数分块信息。PLX 和 .pldb 都用 SQLite，大字段用 zstd 压缩。

核心实体
实体	关键字段	说明
Program	SHA-256、文件格式、架构、基址、编译器指纹、符号来源、后端及版本	一个被分析的二进制
Function	入口地址、名称及来源（PDB、DWARF、导出表、推断）、大小、块数、特征	冷热分离的多段代码合并为一个函数，并记录各段地址
BasicBlock	起止地址、原始指令、归一化 token、出边类型	出边类型分顺序、真分支、假分支、跳转表第 k 项
Reference	字符串、常量、全局变量、导入函数、调用点	锚点和特征的来源
FunctionMatch	旧函数、新函数、相似度、置信度、匹配阶段、证据	也记录“疑似内联”“疑似拆分”等非一对一关系
BlockMatch、Edit	块对、增删改操作、操作数级差异	函数内差异的最小单元
Finding	函数对、命中规则、证据位置、疑似 CWE、分数分解	推断层的输出
Annotation	备注、重命名、人工结论（确认、否定、待定）	人工研判结果，导出报告时保留
交换与兼容
输入兼容 BinExport：可以直接读取 Google 维护的 IDA、Ghidra、Binary Ninja 导出器生成的文件；没有伪代码时自动降级为汇编级差异。
输出兼容 BinDiff：会话可以导出为 BinDiff 结果库，在 BinDiff 界面或它的反汇编器插件里查看。
JSON：稳定的 schema，带版本号，给脚本和 CI 用。
SARIF 2.1：把“疑似修复点”作为结果输出，可以接入已有的代码扫描平台。
确定性与演进：同样的输入必须得到同样的输出，方便做回归测试；两种文件都带 schema 版本，跨大版本提供迁移脚本。
技术难点一：二进制反汇编与归一化
差异质量的上限由反汇编决定：一个函数边界划错，匹配就会连锁出错。PatchLens 不自研反汇编器，而是在成熟引擎之上做三件补丁场景特有的事：尽量拿全符号、校验函数边界、把指令归一化成可比较的形式。

符号优先
Windows：微软公共符号服务器为大部分系统二进制提供公共 PDB，Winbindex 的下载链接也指向这台服务器（来源）。有 PDB 时，绝大多数函数可以直接按名称配对。
补丁包里没有完整文件：累积更新只携带相对 RTM 版本的正向与反向差分，完整文件在设备上才还原（来源）。获取层优先从符号服务器下载完整文件，只在必要时在 Windows 上用 msdelta 还原。
Linux：通过 debuginfod 或发行版的调试符号包（-dbgsym、-debuginfo）拿 DWARF。
语言运行时线索：Go 二进制即使去了符号也保留 pclntab 函数表；C++ 的 RTTI 和虚表能恢复类名。
无符号固件：先用库函数签名（Ghidra FID、IDA FLIRT、Binary Ninja WARP）识别静态链接的库函数，把它们当作锚点。
函数边界与 CFG 恢复
问题	对差异的影响	对策
尾调用被并进调用者	两版函数边界不一致，出现假的“大改动”	用调用图一致性检查，疑似尾调用的跳转单独标注
冷热分离（MSVC PGO、GCC .cold 段）	一个函数被拆成几段，单独匹配会失败	导出时合并函数分块，记录各段地址
跳转表解析失败	CFG 缺块，switch 分支看起来像被删除	依赖后端的跳转表分析；失败时把该函数标为“CFG 不完整”并降低差异置信度
不返回函数判断错误	多出或少了边	后端的 noreturn 分析，加上已知不返回函数表（abort、__fastfail、KeBugCheckEx 等）
相同代码折叠（ICF）	多个名字指向同一地址	记录别名，匹配时作为一组处理
ARM/Thumb 切换、MIPS 延迟槽	指令解码错误	交给后端处理，用第二个后端交叉抽查
边界校验还有几条可靠线索：x64 PE 的 .pdata 展开信息、ELF 的 .eh_frame、CET 的 endbr64 指令、Control Flow Guard 的函数表，都能给出函数起点。

指令归一化
同一段源码在两个版本里，地址、寄存器分配和栈布局都可能不同。PatchLens 为每条指令保留三种表示：

原始指令：用于展示，保持反汇编器的原样输出。
归一化 token：跳转目标、RIP 相对地址、全局变量和导入槽换成符号化引用（目标函数的匹配 ID、字符串内容、导入名）；栈偏移换成按偏移排序的局部变量编号；小立即数保留，因为 0x200 这类边界值往往就是修复本身。用于哈希和差异。
IR 语义摘要：从 Ghidra P-code（或 IDA 微码、Binary Ninja MLIL）提取操作统计和 def-use 特征，抵消指令选择差异，例如 xor eax,eax 与 mov eax,0。用于相似度。
编译器噪声先标注、后处理
编译器升级、PGO 与 LTCG 带来的内联变化、基本块重排，以及栈 cookie、CFG 检查、Spectre 栅栏等缓解措施，都会制造“看起来变了”的函数。反汇编阶段只负责识别并打标签，例如识别 __security_check_cookie、_guard_dispatch_icall 的调用模式；过滤和降权在推断层统一处理。

技术难点二：函数匹配算法
函数匹配要在两张调用图之间找出部分一一对应，并给每个配对附上置信度。补丁对比是“近邻版本”问题：两版来自同一份源码，多半由同一个编译器构建，大多数函数能被符号或精确哈希直接配上。例如 CVE-2025-29824 的 clfs.sys 对比里，3,624 个已配对函数中只有 8 个有代码变化（来源）。所以 PatchLens 采用“先锚定、再传播、最后全局指派”的多阶段策略：每一步只处理上一步剩下的函数，并记录每个配对是哪一步、凭什么证据配上的。

问题形式化
记旧版函数集合为 A、新版为 B，两版的调用边为 E_A 和 E_B。要找一个部分一一映射 M，使下式最大：

\max_{M \subseteq A \times B}\; \sum_{(a,b)\in M} \mathrm{sim}(a,b) \;+\; \lambda \sum_{(a,b),(a',b')\in M} \mathbb{1}\!\left[(a,a')\in E_A \wedge (b,b')\in E_B\right]
第一项要求配对的函数彼此相似，第二项奖励保住调用关系的配对。这是二次指派问题，属于 NP 难；QBinDiff 把它建模为网络对齐问题，用最大积置信传播近似求解（论文）。PatchLens 先用分阶段启发式解决绝大部分函数，再把剩下的难例交给指派求解器。下图是这条流水线。

图：函数匹配流水线（四个阶段与一条回路）。Markdown 版省略此图，步骤见下方“四个阶段”。

全局指派得到的新配对会回到传播阶段，作为新种子继续扩展，直到不再新增；校验之后，每个配对连同它的阶段和证据一起写入会话库。

四个阶段
锚点：只收高精度配对
名称完全一致：来自 PDB、DWARF 或导出表，处理 C++ 修饰名和编译器生成的后缀。
精确哈希一致：原始字节哈希或归一化指令哈希相同，并且在两边都唯一。
唯一引用：某个字符串、常量或导入组合在两边都只被一个函数使用。
BinDiff 的 hash matching、name hash matching、string references 等算法属于这一类（BinDiff 手册）。
传播：以已配对函数为种子向外扩展
在已配对函数的调用者和被调用者里找候选。邻域内候选很少，可以放宽阈值。
调用点顺序也是证据：旧函数里第 k 个调用点通常对应新函数里第 k 个。
反复迭代到不再新增配对，BinDiff 手册描述的调用图传播也是这样做的。
全局指派：处理剩余函数
候选召回：对特征做 MinHash 或 SimHash 分桶，可选用函数嵌入向量做近似最近邻检索，每个函数只留 k 个候选，避免两两比较。
打分：多特征加权，权重用带符号的版本对训练得到。
求解：候选簇小时用匈牙利算法求最优指派；簇大时用贪心加比值检验；可选 QBinDiff 式置信传播，把调用结构一致性一起优化。
新配对回到第 2 步继续传播。
校验
冲突消解：同一函数被不同路径配给不同目标时，留下置信度高的那个，另一个退回候选池。
校准置信度，并识别内联、拆分、合并等非一对一关系。
特征设计
特征	粒度	对重新编译的稳定性	主要用途
原始字节哈希	函数、块	很低，任何地址变化都会破坏它	精确锚点
归一化指令哈希	函数、块	中，抗地址变化，不抗寄存器重分配	精确锚点
助记符直方图、n-gram	函数、块	中高	相似度
素数乘积签名（与指令顺序无关）	函数、块	中高	快速分桶，BinDiff 与 Diaphora 都在用
CFG 规模：块数、边数、圈复杂度、循环数	函数	高，但区分度低	过滤候选
MD-index	函数、调用图	高	结构匹配
Weisfeiler-Lehman 图哈希（带块标签）	函数	中高	近似图同构
字符串、常量、导入调用集合	函数	高	锚点与相似度
已配对的调用者与被调用者	调用图	高	传播与置信度
IR 语义摘要	函数	中高，抗指令选择差异	相似度
函数嵌入向量（可选）	函数	高，抗优化级别变化	候选召回
BinKit 的大规模实验支持“简单特征优先”：可解释的数值特征（如调用入度、出度）在不同编译器和版本之间就相当稳定，补上类型信息后准确率超过 99%（来源）。嵌入模型主要服务跨编译器、跨优化级别的检索，在近邻版本对比里只做候选召回的补充。

相似度与置信度
两个数分开算。相似度回答“两个函数有多像”，置信度回答“这个配对有多可能是对的”。一个被大改的函数相似度可能只有 0.6，但只要名字一致、调用者都已配对，置信度仍可接近 1。

\mathrm{sim}(a,b) = \sum_i w_i\, s_i(a,b)
\mathrm{conf}(a,b) = \sigma\!\left(\theta_{\mathrm{stage}} + \alpha\,\mathrm{sim}(a,b) + \beta\,\big[\mathrm{sim}(a,b) - \mathrm{sim}(a,b_2)\big] + \gamma\,\mathrm{nbr}(a,b)\right)
s_i 是第 i 项特征的相似度；b_2 是 a 的次优候选，最优与次优差得越多越可信；nbr 是已配对邻居里保持一致的比例；θ_stage 是匹配阶段的先验，名称锚点最高。权重用逻辑回归在基准集上拟合。BinDiff 同样区分两者：它的函数相似度约一半权重来自 CFG 的 MD-index 差异，最后再乘以置信度（BinDiff 手册）。

非一对一关系
内联：新版里某函数消失，原调用点所在函数获得与消失函数相似的主体指令和引用，标为“疑似被内联”。
提取：反过来，新函数的代码来自旧函数的一部分，标为“疑似被提取”。
合并：相同代码折叠让多个旧函数对应一个新函数。
新增与删除：未配对函数单独列出。新增函数常常就是修复的一部分，例如新的校验辅助函数或功能开关存根。
技术难点三：控制流图对比
函数配对之后，要回答“哪几个基本块、哪几条指令变了”。精确的图编辑距离是 NP 难问题，PatchLens 在函数内部复用“锚定、传播、指派”的思路做基本块匹配，再在块内对齐指令、在伪代码层对齐语句。

基本块匹配
锚点：入口块对入口块；归一化指令哈希相同且在两图中都唯一的块；引用同一字符串、常量或调用同一函数的块。BinDiff 的块匹配算法也以这些为主，包括素数乘积、字符串引用、调用引用、入口与出口点等（BinDiff 手册）。
传播：沿已配对块的前驱和后继扩展，并要求出边类型一致：真分支对真分支，跳转表第 k 项对第 k 项。
结构位置：拓扑序、支配树深度、循环嵌套层数、到入口和出口的距离，用来区分内容相近的块。
剩余块：构造代价矩阵，用匈牙利算法求最小代价指派。为“删除”和“新增”加入虚拟节点后，这就是图编辑距离的二分图近似（Riesen 与 Bunke 的方法）。大函数只给每块保留 k 个候选，矩阵保持稀疏。
c(u,v)=\lambda_1\, d_{\mathrm{ins}}(u,v)+\lambda_2\,\lVert \mathrm{pos}(u)-\mathrm{pos}(v)\rVert+\lambda_3\,\big(1-\mathrm{nbr}(u,v)\big),\qquad c(u,\varepsilon)=c(\varepsilon,v)=\tau
d_ins 是两块归一化指令序列的编辑距离（按长度归一化），pos 是结构位置向量，nbr 是已配对邻居的一致比例，τ 是新增或删除一个块的代价。

块和边的分类
块：不变、修改（配上但内容不同）、新增、删除。
边：新增、删除、改指向、条件反转。je 换成 jne 并伴随两块对调，通常是编译器调整，不算语义变化。
布局变化：只有块顺序变、内容和边都不变的函数，标为“布局变化”，不进入候选排序。
指令级差异
在归一化 token 序列上做 Myers 最小编辑差异，再到操作数层面高亮。补丁里很多关键改动只有一个操作数或一个助记符，例如 cmp eax, 100h 变成 cmp eax, 200h，或者有符号跳转 jl 变成无符号跳转 jb。

伪代码级差异
两侧反编译后，对局部变量做 α 重命名（按首次出现顺序统一命名），消除 local_28、uVar3 这类自动命名带来的假差异。
不做逐行文本对比，而是在语法树上做树差异（GumTree 类算法），得到“新增了一个 if 条件”“比较运算符被修改”这样的结构化编辑。
每个语法树节点记录对应的指令地址：点击伪代码行即可高亮对应的 CFG 块，反过来也一样。
高精度模式参考 SigmaDiff：在伪代码上建程序依赖图后做图匹配，列为 1.0 之后的增强项。
每个函数对的差异摘要
输出变化块数与总块数、新增和删除的边、指令编辑距离、伪代码编辑操作列表，以及基于 IR 摘要比较的“是否有语义变化”判断。这些都是下一节评分的输入。

噪声过滤与漏洞推断
推断层把“哪些函数变了”变成“哪个变化最可能是安全修复”：先剔除编译器与工程噪声，再用一组可解释的安全补丁模式打分并结合公告排序，最后才可选地让 LLM 在证据范围内写出假设。每个候选都能展开看到分数由哪些证据构成。

噪声过滤
噪声类型	识别方法	处理
地址与布局漂移	归一化后无差异	不计入变化
版本号、构建时间等元数据	只有版本资源、日期字符串或构建号常量变化	标为“元数据变化”
编译器缓解措施	栈 cookie、CFG 检查（_guard_*）、Spectre 栅栏等已知调用与指令模式	降权。Bishop Fox 的栈溢出用例就必须提示模型忽略栈 cookie 变化
内联决策变化	调用点消失、函数体变大、新增块与被调函数相似	展开内联后再比较
遥测与功能管理代码	wil_details_*、ReportUsageToService 等 WIL 辅助函数	降权，但见下一行
功能开关包着的修复	新增 Feature_<id>__private_IsEnabled* 检查，旧路径保留在另一分支	加分：微软常把修复放在功能开关后面
功能开关这条对 Windows 特别有用。例如 CVE-2025-29824 的 clfs.sys 对比里，新增的两个函数就是 Feature_2931883321__private_IsEnabled… 系列的开关检查（来源）。

安全补丁模式库
模式	二进制层面的信号	常对应的漏洞类型
新增边界或长度检查	新块里与常量或长度字段比较，条件跳到错误返回（STATUS_INVALID_PARAMETER、-EINVAL、E_INVALIDARG）或 __fastfail	越界读写（CWE-787、CWE-125）
整数溢出检查	新增 jo、jc 判断，或调用 RtlULongAdd、SizeTMult 等安全整数函数	整数溢出（CWE-190）
有符号比较改无符号	jl、jg 变成 jb、ja，或 movsx 变成 movzx	符号错误（CWE-195）
新增空指针检查	test reg, reg 后跳到错误路径	空指针解引用（CWE-476）
引用计数或锁的调整	新增、移动或条件化 ObReferenceObject、ObDereferenceObject、InterlockedIncrement、kref_get、kref_put、加锁解锁	释放后使用（CWE-416）、竞争条件（CWE-362）
用户态指针校验	新增 ProbeForRead、ProbeForWrite、ExGetPreviousMode 判断，或 copy_from_user 前的长度检查	不可信指针解引用（CWE-822）
权限与身份检查	新增 SeAccessCheck、SeSinglePrivilegeCheck、RpcImpersonateClient、令牌完整性级别比较	权限提升（CWE-269、CWE-863）
路径与链接处理	新增路径规范化、.. 检查、重解析点或符号链接检查	路径遍历（CWE-22）、链接跟随（CWE-59）
内存初始化	新增 memset、RtlZeroMemory，或分配函数换成清零版本	未初始化内存与信息泄露（CWE-908、CWE-200）
危险 API 替换	memcpy 换成 memcpy_s，strcpy 换成 StringCchCopy，sprintf 换成 snprintf	缓冲区溢出（CWE-120）、格式化字符串（CWE-134）
释放后置空	free(p) 之后新增把指针写零	释放后使用、双重释放（CWE-416、CWE-415）
功能开关包裹	新增 Feature_* 检查，新旧两条路径并存	任意类型，是 Windows 上的强修复信号
收缩攻击面	某分支直接返回错误，或删除对某函数的调用	视具体功能而定
规则用 YAML 描述，作用在差异结果上（新增块、指令编辑、API 调用变化），不写代码也能贡献。每条规则附带正例和反例测试，格式见“接口设计”一节。

可疑度评分
\mathrm{score}(f)=\sum_{r} w_r\,\mathrm{hit}_r(f)\;+\;w_m\,g(\Delta_f)\;+\;w_e\,\mathrm{reach}(f)\;+\;w_a\,\mathrm{adv}(f)\;-\;w_n\,\mathrm{noise}(f)
hit_r(f)：规则 r 的命中强度，取值 0 到 1。
g(Δ_f)：变化幅度的“甜点”函数。新增 1 到 5 个块的小而集中的改动最可疑，大面积重写更像功能更新。
reach(f)：从攻击面入口到 f 的调用距离。入口包括导出函数、IOCTL 分发、RPC 接口、系统调用和网络解析函数。
adv(f)：与公告的吻合度，包括组件名、影响类型（远程代码执行、权限提升、信息泄露）以及 CWE 是否与命中规则一致。有符号时，函数名与公告关键词的相似度也很有效。
noise(f)：噪声得分。
权重先人工设定，等基准集规模够了再用排序学习（如 LambdaMART）拟合。模型保持可解释：界面上每个候选都显示各项贡献，研究员能看懂“它为什么排第一”。Patch2Vuln 在 ghidriff 的排序上加入内存安全特征后，Top-1 命中翻了一倍，说明这一层的投入回报很高。

公告关联
输入 CVE 编号时，获取层从 MSRC 或 NVD 拉取描述、CWE 和受影响组件，用于三件事：确定该对比哪个文件，给评分提供 adv(f)，在报告里引用公告原文。

LLM 辅助（可选）
输入：Top-N 候选的伪代码差异、规则命中和公告摘要，不上传整个二进制。
输出：结构化的“补丁假设卡片”，包括修复点、根因推测、触发条件、从入口到修复点的调用路径、置信度，以及引用的证据（地址或伪代码行）。
重排：借鉴 raink 的列表排序方法，分批、多轮打乱比较，对 Top-N 重新排序。
证据校验：校验器检查 LLM 引用的地址和代码行是否真实存在于差异中；引用不存在的结论直接丢弃，没有引用的结论标为“推测”。
隐私：默认关闭；支持本地模型；发送前在界面上预览将要发出的内容。
LLM 擅长读懂伪代码差异并对候选重排，但当差异或排序漏掉了真正的修复函数时，它无从补救（数据见“现有工具调研”）。所以它始终是确定性流水线之上的一层，关掉它工具依然完整可用。

可视化与交互设计
界面围绕“从排序表到证据”的阅读路径设计：先看哪几个函数最可疑，再看它们的控制流图哪里变了，最后看伪代码和指令确认。下图是核心的函数差异视图草图，数据为示意。

图：函数差异视图草图（示意数据）。Markdown 版省略此图，布局见“并排 CFG 的布局算法”。

两侧共用并集图的坐标：未变的块左右对齐，新版新增的检查块和错误返回在旧版一侧留出虚线空位。

五个视图
视图	回答的问题	主要元素
总览	这次更新改了多少，先看哪里	匹配、未匹配、有变化、仅噪声的统计；可疑度排序表（分数分解、规则标签、变化块数）；按模块和规则过滤；函数变化热力图
函数差异	这个函数具体改了什么	并排 CFG、指令差异、伪代码差异三栏联动；顶部显示相似度、置信度和匹配依据；规则标签可点击跳到证据块
调用图差异	修复点从哪里可达，调用关系怎么变了	选中函数的 k 跳邻域，新增和删除的调用边，从攻击面入口到该函数的路径高亮
假设卡片	我的结论是什么	命中模式、疑似 CWE、可选的 LLM 解释、人工结论（确认、否定、待定）与备注
报告	怎么分享给别人	单文件 HTML（离线可开，保留交互）、Markdown、PDF
并排 CFG 的布局算法
两张图各自布局时，同一个块在左右两边的位置会完全不同，肉眼无法对应。PatchLens 的做法：

构造“并集图”：配对的块合成一个节点，新增和删除的块各自保留。
对并集图只做一次分层布局（Sugiyama 方法，即 ELK.js 的 layered 算法）。
左视图隐藏新增块，右视图隐藏删除块，两边共享坐标。未变部分因此完全对齐，变化处在对侧留出空位，一眼就能看出“这里多了一块”。
大函数折叠没有变化的长直链，只保留变化块周围几层上下文；节点上千时切换到 WebGL 渲染。
交互细节
左右视图共享缩放和平移。点击一个块，同时高亮对侧的配对块、下方的指令差异和对应的伪代码行。
颜色约定：绿色为新增，红色为删除，黄色为修改，灰色为不变。颜色之外再用图标和线型区分，照顾色弱用户；支持明暗两种主题。
键盘导航：n 和 p 在变化块之间跳转，j 和 k 在候选函数之间切换。
研判结论和备注写回会话库，导出报告时一并带上。
接口设计
同一套能力提供四种入口：命令行用于自动化，Python API 用于脚本和研究，Web 界面用于人工研判，反汇编器插件和 MCP 服务用于接入现有工作台与 AI 智能体。

命令行
# 获取：按 CVE 拉取 Windows 组件补丁前后的版本和 PDB
patchlens fetch windows --cve CVE-2026-XXXXX --file clfs.sys --arch x64 -o work/

# 对比：默认用 Ghidra 无头分析，结果写入单文件会话库
patchlens diff work/clfs.sys.old work/clfs.sys.new -o clfs.pldb --backend ghidra

# 研判：结合公告排序，输出 Top-10 候选
patchlens triage clfs.pldb --advisory CVE-2026-XXXXX --top 10

# 查看与分享
patchlens serve clfs.pldb                       # 本地 Web 界面
patchlens report clfs.pldb -f html -o clfs.html
patchlens report clfs.pldb -f sarif -o clfs.sarif     # 代码扫描平台

# 批量：两个固件目录整体对比，先找出变化的文件再逐个对比
patchlens diff-tree fw_v1.2.3/ fw_v1.2.4/ -o fw.pldb
退出码和 JSON 输出都是稳定接口，适合放进 CI。

Python API
import patchlens as pl

session = pl.diff("old.sys", "new.sys", backend="ghidra", symbols="auto")
for c in session.candidates(top=10):
    print(f"{c.score:.2f}", c.old.name, c.rules, c.cwe)

top1 = session.candidates(top=1)[0]
fd = session.function_diff(top1)      # 基本块、指令、伪代码三层差异
print(fd.blocks.added, fd.pseudocode.unified())
fd.to_html("top1.html")
插件接口
扩展点	作用	形式
后端	把某个反汇编器的分析结果导出为 PLX	Python 入口点
匹配阶段	新增一种匹配策略，插入流水线的任意阶段	Python 或 Rust
规则	新增一种安全补丁模式	YAML，复杂情况用 Python
获取源	新增一种补丁或固件来源	Python 入口点
报告模板	新增报告格式	Jinja 模板
LLM 提供方	接入不同模型	OpenAI 兼容接口配置
规则格式示例
id: generic.added-length-check
title: 新增长度检查
cwe: [CWE-787, CWE-125]
weight: 0.6
when:
  added_block:
    compares_with: [const, field]   # 与常量或结构体字段比较
    branches_to: error_return       # 返回错误码，或调用 __fastfail
unless:
  noise: [stack_cookie, cfg_check]
evidence: [added_block, compare_operands]
tests:
  positive: tests/rules/added-length-check/pos/
  negative: tests/rules/added-length-check/neg/
反汇编器插件与 MCP 服务
反汇编器插件：Ghidra、IDA、Binary Ninja 插件连接打开 .pldb 的本地服务（patchlens serve）后，在反汇编器里给函数和块着色，并与 Web 界面双向同步光标，点哪里跳哪里。
MCP 服务：patchlens mcp 把 list_candidates、get_function_diff、get_pseudocode_diff、explain_candidate 等能力暴露给 AI 智能体。反汇编器自带的 MCP 服务（例如 Binary Ninja 6.0 附带的那一个）提供“读一个程序”的能力，PatchLens 提供“读一次差异”的能力，两者互补。
性能目标与评估方案
性能以“补丁日当天能跑完”为准：分析结果已缓存时，中型驱动两分钟内出结果。准确性用公开的补丁基准集衡量，每次发布都跑回归。

性能预算
假设目标是约 3 万个函数的二进制，机器为 8 核、32 GB 内存的笔记本。以下是设计目标，第一阶段会用真实样本测出基线后修正。

阶段	目标耗时	主要手段
获取（下载与符号）	≤ 1 分钟	并发下载，本地符号缓存
首次分析导出（两个版本并行）	≤ 10 分钟	关闭无关分析器；按哈希缓存，团队可共享缓存
特征提取	≤ 20 秒	Rust 加数据并行
函数匹配	≤ 30 秒	局部敏感哈希召回，传播接近线性
函数内差异	≤ 30 秒	只处理有变化的函数，伪代码差异按需计算
推断与报告（不含 LLM）	≤ 20 秒	规则预编译
峰值内存	≤ 8 GB	流式读取，zstd 压缩
浏览器主程序、dyld 共享缓存这类超大目标，按模块或地址区间分片对比。

基准数据集
匹配准确性
Windows 连续两个月的系统二进制：公共 PDB 提供真值，去符号后测试。
BinKit：24 万多个二进制、1,352 种编译选项组合、8 种架构，用来测跨编译选项的鲁棒性（来源）。
Debian、Ubuntu 连续版本的调试符号包。
修复定位（自建 PatchBench）
收集有公开分析文章的 CVE，标注真实修复函数。Windows 部分参考公开的补丁分析报告和研究博客。
开源部分用修复提交自动生成：编译修复前后两个版本，经 DWARF 把改动的源码函数映射到二进制函数，可以大规模扩充。
加入负对照：没有安全修复的普通更新，用来测误报。Patch2Vuln 也采用了这种设计。
1.0 前达到 150 个以上 CVE。只发布文件哈希和下载脚本，不分发二进制本身。
指标与基线
函数匹配：精确率、召回率、F1。
变化检测：函数级的精确率与召回率。
修复定位：真实修复函数的 Top-1、Top-5、Top-25 命中率与 MRR。
误报：负对照样本被报出高分候选的比例。
性能：各阶段耗时与峰值内存。
对照基线：BinDiff、Diaphora、ghidriff、QBinDiff；LLM 部分对照 raink 式排序。
持续回归
每个合并请求跑 10 对样本的小基准，每晚跑全量。结果发布在文档站，任何指标下降超过 2 个百分点就阻止合并。

开源策略与合规
项目以 Apache-2.0 开源，核心路径只依赖免费组件，商业反汇编器作为可选后端；仓库只发布工具和数据描述，不分发任何厂商的二进制。

许可证
选 Apache-2.0：与 Ghidra、BinDiff、BinExport、QBinDiff、Quokka 一致，对企业友好，带专利授权条款。
Diaphora（AGPL-3.0）和 ghidriff（GPL-3.0）只借鉴公开的思路，不复制代码。需要把 ghidriff 当对照基线时，以独立进程调用。
发布形态
PyPI 轮子：内含编译好的 Rust 核心，覆盖 Linux、macOS、Windows。
Docker 镜像：内置 Ghidra 和 JDK，开箱即用，适合 CI 和隔离分析。

M1-16 镜像先提供 `linux/amd64`。基础镜像按摘要固定，Python 项目依赖使用 `uv.lock`，Ghidra 归档按 `scripts/ghidra-version.env` 核对 SHA-256。镜像以非特权身份运行，工作目录和缓存位于 `/work`。CI 用固定版本 BuildKit、固定 `SOURCE_DATE_EPOCH` 和导出层时间戳归一化做两次无缓存构建，再比较镜像 ID、根文件系统层和清单摘要。冒烟测试挂载只读合成样本，断开网络后执行 `diff` 与 `triage`。

镜像构建移除 uv 为本地安装保存的临时缓存及其安装清单条目。Maturin 生成的 SBOM 使用同一构建时间基准，随安装包保留。

反汇编器插件：Ghidra 扩展、IDA 插件、Binary Ninja 插件。
GitHub Action：在 CI 里对比两次构建产物，例如发版前检查有没有意外的代码变化。
文档站：中英双语文档与教程。
社区运营
补丁画廊：用项目自建的合成样本讲解如何核对本地二进制变化，包含普通功能变更与负对照。PatchBench 的语料和真值通过独立的人工审核维护。
规则贡献：安全补丁模式规则是门槛最低的贡献方式，规则需附带测试样例。
渠道：GitHub Discussions、Discord 和微信群；在 Black Hat Arsenal、DEF CON Demo Labs、看雪 SDC、KCon 等会议上展示。
治理：2 到 3 名维护者起步，提供贡献指南和行为准则，每 6 到 8 周发布一个小版本。
法律与伦理边界
各地法律和软件许可协议对逆向分析的限制不同，文档提示用户自行确认；工具只处理用户合法取得的文件。
定位是分析工具：输出修复点和根因假设，不提供自动生成利用代码的功能。
默认离线：LLM 和遥测都默认关闭，开启 LLM 时明示将发送的内容。
解析不可信二进制有风险：后端在容器或沙箱里运行；Web 界面只监听本机地址，并使用随机访问令牌。
路线图
按 2 到 3 名核心开发者估算，约 14 周交付 MVP（跑通 Windows 补丁日场景），约 40 周发布 1.0。每个阶段都有可度量的验收门槛，达到门槛后确认里程碑完成。验收待办时，可按任务清单推进后续里程碑中依赖已满足的实现任务。下表按周列出各里程碑的交付物和门槛，周数从立项当周起算。

阶段	周次	交付	验收门槛
M0 预研	第 1–2 周	后端选型对比、PLX 格式草案、30 个 CVE 的基准集、ghidriff 与 BinDiff 基线	选定默认后端，基准集上的基线结果可复现
M1 MVP	第 3–14 周	Ghidra 导出器、Rust 匹配引擎、块与指令差异、命令行、HTML 报告、Windows 补丁获取	匹配 F1 ≥ 0.9；10 个 Windows CVE 中 6 个排进前五；单次对比 ≤ 15 分钟
M2 Alpha	第 15–24 周	Web 界面、伪代码 AST 差异、噪声过滤、规则库 v1、公告关联、BinDiff 结果互通	100 个 CVE 的前五命中率 ≥ 50%；发布公开 Alpha 版
M3 Beta	第 25–34 周	IDA 与 Binary Ninja 后端、批量与目录树对比、Linux 与固件获取、LLM 解释、MCP 服务、反汇编器插件	前五命中率不开 LLM ≥ 60%、开 LLM ≥ 75%；20 名外部测试者试用
1.0 正式版	第 35–40 周	性能优化、完整文档、20 篇补丁分析案例、正式发布	成功指标全部达标
1.0 之后：函数嵌入、跨架构匹配、补丁存在性检测、协作服务器、Apple 平台。

MVP 只打通 Windows 补丁日这一条主路径，多后端、LLM 和 MCP 都排在 MVP 之后：先把匹配与差异的准确度做扎实，再扩大覆盖面。

风险与对策
最大的风险不在算法，而在噪声和维护精力：前者决定排序是否可信，后者决定项目能否持续。

风险	影响	可能性	对策
编译器或工具链升级造成大面积噪声	高	中	归一化、IR 层比较和噪声过滤；在报告里展示本次对比的噪声比例，提醒用户排序可信度下降
反汇编错误（边界、跳转表）导致误配	高	中	符号优先；CFG 不完整时降低置信度并在界面标示；用第二个后端抽查
维护者精力不足	高	中	后端、规则、获取源都插件化，降低贡献门槛；寻求企业赞助；小步发布
LLM 幻觉与数据外泄	高	中	默认关闭；证据校验；支持本地模型；发送前预览
成熟工具的竞争与用户迁移成本	中	高	兼容 BinExport 和 BinDiff 格式；专注“漏洞推断、自动化、可分享报告”这一空白
超大二进制的性能	中	中	分片对比、流式处理、分析缓存
商业后端的许可限制	低	高	默认走 Ghidra 全免费路径；CI 不依赖任何商业软件
厂商改变分发方式（符号服务器、补丁格式）	中	低	获取层插件化，保留多个来源
被滥用的舆论风险	中	低	明确定位为分析工具，不提供利用生成；发布负责任使用声明
已定决策
2026-12-04 确认：原来的 7 个待决问题全部按建议定案。下表是最终决定和它们对实现的具体影响，后面的“实现规格”和“任务清单”都以此为准。

事项	决定	对实现的影响
项目名	采用 PatchLens，代码仓库为 github.com/FLAMINGOFF/PatchLens	首个公开版本前查 PyPI、npm、crates.io 和商标占用（任务 M0-02）；万一改名，只改包名和文档，PLX、.pldb 等内部格式名不变
首发平台	先做 Windows 补丁日	MVP 只支持 x64 PE 加公共 PDB；获取源是 MSRC 安全更新 API、Winbindex 和微软符号服务器；Linux 与固件放到 M3
人力	按 2 到 3 名核心开发者的节奏排期，编码主要交给 AI 编码智能体（Codex）	一个任务一个 PR；验收和 CI 均通过的非人工任务由编码智能体 squash 合并；人负责人工任务、PatchBench 真值标注和里程碑验收；路线图周数不变
核心语言	从第一天起就是 Rust 核心加 Python 外壳，不做纯 Python 原型	Rust 与 Python 之间只留一个很窄的接口（见“Rust 核心接口”）；每个 crate 都能脱离 Python 单独测试
LLM 策略	只内置 OpenAI 兼容接口和本地模型（Ollama、vLLM、llama.cpp）的推荐配置，不绑定任何云服务，默认关闭	测试一律用录制的响应回放，CI 从不调用在线模型；没配置模型时，相关命令给出明确提示
语言	文档和界面从第一天起中英双语	界面文案走 i18n 资源文件（zh-CN、en），命令行用 --lang 切换；代码、注释、日志和提交信息用英文，方便国际贡献者
发布节点	1.0 按验收门槛发布，不对着会议日期倒排	从 M2 公开 Alpha 起，就近投 Black Hat Arsenal、看雪 SDC 等会议的展示；会议截止日期只影响演示材料，不改里程碑门槛
实现规格
这一节把前文的设计落到可以直接编码的粒度：版本、目录、表结构、接口签名和测试数据，供编码智能体（例如 Codex）和人工开发者共同使用。与前文冲突时以本节为准；本节没写到的细节，由实现者按前文的设计意图决定，并在 PR 里说明理由。

交给编码智能体
把本文导出为 Markdown，提交到仓库的 docs/design/patchlens-design.md，作为唯一的设计依据；以后改设计，先改这份文件。
仓库根目录放 AGENTS.md（模板见本节末尾）。Codex 开工前会自动读取它；项目里的这类文件合计默认最多读 32 KiB，所以它只写约定，细节指向本文（来源）。
依赖安装写进 Codex 环境的设置脚本：设置脚本阶段可以联网，智能体执行阶段默认断网（来源）。需要网络的测试必须能跳过。
一个任务一个分支、一个 PR。分支名和 PR 标题以任务编号开头，例如 m1-04-features；PR 描述逐条写出验收标准的验证结果。
所有提交的作者都是 FLAMINGOFF，提交信息和 PR 描述里不加 Co-authored-by 或任何工具署名。任务 M0-01 会加一个 CI 提交检查，自动拦截不合规的提交。
技术栈与版本
版本核对于 2026-12-04。表里没列的依赖用当时的最新稳定版，由 Cargo.lock、uv.lock、pnpm-lock.yaml 锁定。

类别	选择与版本	说明
Rust	1.100，edition 2024，用 rust-toolchain.toml 固定	1.100 于 2026 年 11 月发布；之后每季度升级一次
Python	开发默认 3.12，支持 3.11 到 3.13；用 uv 管理环境和锁文件	PyGhidra 支持 Python 3.9 到 3.14
Rust 与 Python 绑定	PyO3 0.28，maturin 1.16 以上，abi3-py311	一个轮子覆盖所有支持的 Python 版本
反汇编后端	Ghidra 12.1 系列（取最新补丁版），JDK 21（Temurin）；PyGhidra 用 Ghidra 自带的版本	Ghidra 12.2 起最低要求 JDK 25，升级 Ghidra 时一起升级 JDK
Rust 依赖	rusqlite（bundled）、zstd、rayon、serde、serde_json、thiserror、xxhash-rust、petgraph、pathfinding（匈牙利算法）、similar（Myers 差异）	不引入需要系统库的依赖，三个平台都能直接构建
Python 依赖	Typer、Pydantic v2、httpx、FastAPI 与 Uvicorn、Jinja2、PyYAML、zstandard、mcp（官方 SDK 2.x）、openai（只用 base_url 指向兼容服务）	LLM 相关依赖放在可选组 patchlens[llm]
前端	React 19、TypeScript（strict）、Vite、elkjs、PixiJS、CodeMirror 6 与 @codemirror/merge、react-i18next、TanStack Query；Node.js 26 LTS，pnpm（通过 corepack）	Node.js 26 于 2026 年 10 月进入 LTS
测试	cargo test、proptest、insta；pytest、hypothesis、respx；Vitest、Testing Library、Playwright	Playwright 用于 Web 界面和 HTML 报告
代码质量	rustfmt、clippy（-D warnings）、ruff、mypy（strict）、ESLint、Prettier	全部接入 just lint
构建与 CI	just 统一命令入口；GitHub Actions 在 Linux、macOS、Windows 上跑	需要 Ghidra 的测试放在单独的 job
发布物	PyPI 轮子（Linux x86_64 与 aarch64、macOS arm64、Windows x64）；Docker 镜像（含 JDK 与 Ghidra）	见“发布形态”
仓库结构
PatchLens/
├── AGENTS.md                 # 给编码智能体的工作约定
├── README.md                 # 英文
├── README.zh-CN.md           # 中文
├── LICENSE                   # Apache-2.0
├── justfile                  # just setup / lint / test / synth / fixtures / bench
├── Cargo.toml                # Rust workspace
├── rust-toolchain.toml
├── pyproject.toml            # maturin 构建，Python 包名 patchlens
├── crates/
│   ├── plx/                  # PLX 读取与校验
│   ├── pldb/                 # 会话库读写
│   ├── features/             # 函数与基本块特征
│   ├── matcher/              # 四阶段函数匹配
│   ├── differ/               # 块、指令、伪代码语法树差异
│   ├── score/                # 可疑度评分
│   └── pyo3-core/            # 编译成 patchlens._core
├── python/patchlens/
│   ├── __init__.py           # 公开 API：diff、open、report
│   ├── _core.pyi             # Rust 扩展的类型声明
│   ├── cli/                  # Typer 命令
│   ├── config.py             # 配置加载与优先级
│   ├── fetch/                # windows.py、linux.py、firmware.py
│   ├── backends/             # base.py、ghidra/、ida/、binja/、binexport/
│   ├── plx/                  # 各后端共用的 PLX 写入器、归一化辅助、噪声标注
│   ├── session/              # Session、Candidate、FunctionDiff
│   ├── rules/                # 规则加载与谓词求值
│   ├── advisory/             # MSRC、NVD
│   ├── report/               # html/、markdown.py、json.py、sarif.py、bindiff.py
│   ├── server/               # FastAPI，给 Web 界面和插件用
│   ├── mcp/
│   ├── llm/
│   ├── i18n/                 # zh-CN、en 文案
│   └── bench/                # PatchBench 下载与运行
├── web/                      # React 前端
├── plugins/                  # 反汇编器插件：common/ 共用客户端，ida/、binja/、ghidra/
├── rules/                    # 内置规则 YAML
├── schemas/                  # plx-v1.sql、pldb-v1.sql、JSON Schema
├── scripts/                  # install-ghidra.sh、check_commits.py 等
├── tests/                    # pytest；规则正反例在 tests/rules/<规则 id>/pos 与 neg
├── testdata/
│   ├── synth/                # 合成样本的源码与构建脚本
│   └── fixtures/             # 小型 PLX、.pldb、录制的 HTTP 响应（入库）
├── bench/manifests/          # PatchBench 清单，只含哈希与下载方式
├── docs/
│   ├── design/patchlens-design.md
│   ├── decisions/            # 架构决策记录
│   └── bench/                # 基准结果
└── .github/workflows/
PLX v1 表结构
一个二进制一份 PLX，SQLite 单文件。缓存路径为 <缓存目录>/plx/<sha256 前两位>/<sha256>.plx，旁边同名的 .json 记录后端名称、后端版本和分析选项，三者任一变化缓存就失效。结构部分一次导出；伪代码和语法树按需追加（见“Ghidra 导出器约定”）。

-- schemas/plx-v1.sql
PRAGMA user_version = 1;

CREATE TABLE meta (              -- schema_version、backend、backend_version、analysis_options、patchlens_version、created_at、structural_export_revision（Ghidra）
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE program (           -- 恰好一行
  sha256        TEXT NOT NULL,
  file_name     TEXT NOT NULL,
  file_size     INTEGER NOT NULL,
  format        TEXT NOT NULL,   -- pe、elf、macho、raw
  arch          TEXT NOT NULL,   -- x86_64、x86、aarch64、arm、mips……
  bits          INTEGER NOT NULL,
  endian        TEXT NOT NULL,   -- le、be
  image_base    INTEGER NOT NULL,
  compiler      TEXT,            -- 编译器指纹
  symbol_source TEXT NOT NULL,   -- pdb、dwarf、exports、none
  debug_id      TEXT,            -- PDB 的 GUID 加 Age，或 ELF 的 build-id
  version_info  TEXT             -- PE 版本资源或包版本
);

CREATE TABLE function (
  id          INTEGER PRIMARY KEY,      -- 按 entry_rva 升序从 1 连续编号
  entry_rva   INTEGER NOT NULL UNIQUE,
  name        TEXT,
  name_source TEXT NOT NULL,            -- pdb、dwarf、export、import、fid、inferred
  demangled   TEXT,
  size        INTEGER NOT NULL,         -- 各分块字节数之和
  n_blocks    INTEGER NOT NULL,
  n_insns     INTEGER NOT NULL,
  flags       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE function_chunk (           -- 冷热分离后的各段
  function_id INTEGER NOT NULL REFERENCES function(id),
  start_rva   INTEGER NOT NULL,
  end_rva     INTEGER NOT NULL,         -- 不含
  PRIMARY KEY (function_id, start_rva)
);

CREATE TABLE block (
  id          INTEGER PRIMARY KEY,
  function_id INTEGER NOT NULL REFERENCES function(id),
  start_rva   INTEGER NOT NULL,
  end_rva     INTEGER NOT NULL,         -- 不含
  n_insns     INTEGER NOT NULL,
  flags       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE insn (
  block_id INTEGER NOT NULL REFERENCES block(id),
  idx      INTEGER NOT NULL,            -- 块内序号，从 0 开始
  rva      INTEGER NOT NULL,
  bytes    BLOB NOT NULL,
  mnemonic TEXT NOT NULL,
  operands TEXT NOT NULL,               -- 反汇编器原样输出
  norm     TEXT NOT NULL,               -- 归一化 token，空格分隔
  PRIMARY KEY (block_id, idx)
) WITHOUT ROWID;

CREATE TABLE edge (
  src_block INTEGER NOT NULL REFERENCES block(id),
  dst_block INTEGER NOT NULL REFERENCES block(id),
  kind      TEXT NOT NULL,              -- fallthrough、true、false、jump、switch
  case_idx  INTEGER NOT NULL DEFAULT -1,-- 跳转表第 k 项，其余为 -1
  PRIMARY KEY (src_block, dst_block, kind, case_idx)
) WITHOUT ROWID;

CREATE TABLE call (
  caller_id  INTEGER NOT NULL REFERENCES function(id),
  site_index INTEGER NOT NULL,          -- 调用点在调用者内按地址的序号
  site_rva   INTEGER NOT NULL,
  callee_id  INTEGER REFERENCES function(id),  -- 内部函数
  callee_ext TEXT,                      -- 导入函数，例如 ntoskrnl.exe!ProbeForRead
  kind       TEXT NOT NULL,             -- direct、indirect、tail、import
  PRIMARY KEY (caller_id, site_index)
);

CREATE TABLE ref (
  function_id INTEGER NOT NULL REFERENCES function(id),
  block_id    INTEGER NOT NULL REFERENCES block(id),
  insn_rva    INTEGER NOT NULL,
  kind        TEXT NOT NULL,            -- string、const、global、import、func_ptr
  value       TEXT NOT NULL             -- 字符串内容、十六进制常量、全局变量名或 RVA
);

CREATE TABLE pseudocode (               -- 按需追加
  function_id INTEGER PRIMARY KEY REFERENCES function(id),
  status      TEXT NOT NULL,            -- ok、timeout、error
  text_zst    BLOB                      -- zstd 压缩的 C 伪代码
);

CREATE TABLE ast_node (                 -- 伪代码语法树，按需追加
  function_id INTEGER NOT NULL REFERENCES function(id),
  id          INTEGER NOT NULL,         -- 函数内先序编号，根为 0
  parent      INTEGER,                  -- 根为 NULL
  kind        TEXT NOT NULL,            -- if、while、call、assign、binop、var、const……
  label       TEXT,                     -- 运算符、常量值、调用目标
  line        INTEGER,                  -- 伪代码行号
  min_rva     INTEGER,                  -- 对应机器码的地址范围
  max_rva     INTEGER,
  PRIMARY KEY (function_id, id)
) WITHOUT ROWID;

CREATE TABLE ir_summary (
  function_id INTEGER PRIMARY KEY REFERENCES function(id),
  ir_kind     TEXT NOT NULL,            -- pcode、microcode、mlil
  op_hist     TEXT NOT NULL             -- JSON：操作码到次数
);

CREATE TABLE tag (                      -- 噪声与特殊标注，由 plx/tagger.py 统一写入
  function_id INTEGER NOT NULL REFERENCES function(id),
  block_id    INTEGER,                  -- 为空表示整个函数
  tag         TEXT NOT NULL,            -- stack_cookie、cfg_check、spectre_fence、wil_telemetry、feature_flag、thunk、cfg_incomplete
  detail      TEXT
);

CREATE INDEX block_by_function ON block(function_id, start_rva);
CREATE INDEX call_by_callee    ON call(callee_id);
CREATE INDEX ref_by_function   ON ref(function_id);
CREATE INDEX ref_by_value      ON ref(kind, value);
CREATE INDEX tag_by_function   ON tag(function_id);
约定：

地址一律存 RVA，即虚拟地址减去 program.image_base，显示时再加回基址。
function.flags 的位：1 thunk，2 库函数（FID 或签名识别），4 导入桩，8 不返回，16 CFG 不完整（跳转表解析失败），32 有多个分块，64 导出函数，128 程序入口。block.flags 的位：1 函数入口块，2 返回块，4 跳转表目标，8 以不返回调用结束。
insn.norm 的写法：调用和跳转目标写成 fn:<function.id> 或 imp:<模块!名称>；字符串引用写成 str:<内容的 xxh3 哈希>；全局变量写成 g:<名称>，没有名称时写 g；栈上局部变量按偏移排序写成 var0、var1……；寄存器保留原名；绝对值小于 0x10000 的立即数保留，其余写 imm。
函数内分支使用 bb:<函数内基本块序号>。无法解析的直接目标写成 target。内存操作数保留可区分寻址方式的寄存器、索引与结构，已解析的地址使用上述引用 token。导入名和全局变量名中的空白与百分号按 UTF-8 字节转义为 %XX。
计算归一化哈希时，fn:<function.id> 换成被调函数的符号名（有符号时）或 fn，这样哈希不受函数编号变化影响；差异层比较指令时，再按匹配结果判断两侧的 fn:<function.id> 是否对应同一个函数。
大文本和二进制大字段用 zstd 压缩，列名以 _zst 结尾。
读到不认识的大版本（user_version）直接报错，退出码 2。
Python 写入入口为 patchlens.plx.create_plx(path)。上下文启动事务并返回启用外键检查的 sqlite3.Connection，供调用方写入分析数据。上下文成功退出后原子发布 SQLite 文件，路径已有文件时将其替换。
.pldb v1 表结构
一次对比一份会话库。单文件对比只有一对文件（pair.id = 1）；目录树对比（M3）把多对文件放进同一个库，所以 side 和 function_match 带 pair_id，其余表都挂在 match_id 上。

-- schemas/pldb-v1.sql
PRAGMA user_version = 1;

CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
  -- schema_version、patchlens_version、created_at、config_json、matcher_version

CREATE TABLE pair (
  id     INTEGER PRIMARY KEY,
  path   TEXT,                          -- 目录树对比时的相对路径
  status TEXT NOT NULL                  -- changed、same、added、removed
);

CREATE TABLE side (
  pair_id      INTEGER NOT NULL REFERENCES pair(id),
  side         TEXT NOT NULL CHECK (side IN ('old', 'new')),
  sha256       TEXT NOT NULL,
  file_name    TEXT NOT NULL,
  plx_path     TEXT,                    -- 相对缓存目录
  program_json TEXT NOT NULL,           -- PLX program 行的副本
  PRIMARY KEY (pair_id, side)
);

CREATE TABLE function_match (
  id         INTEGER PRIMARY KEY,
  pair_id    INTEGER NOT NULL REFERENCES pair(id),
  old_fid    INTEGER,                   -- 旧版 function.id；新增函数为空
  new_fid    INTEGER,                   -- 新版 function.id；删除函数为空
  old_rva    INTEGER,
  new_rva    INTEGER,
  old_name   TEXT,
  new_name   TEXT,
  kind       TEXT NOT NULL,             -- matched、added、removed、inlined、extracted、merged
  stage      TEXT,                      -- anchor_name、anchor_hash、anchor_ref、propagation、assignment、plugin
  similarity REAL,
  confidence REAL,
  changed    INTEGER NOT NULL,          -- 归一化后是否有差异，0 或 1
  evidence   TEXT NOT NULL              -- JSON：匹配依据
);

CREATE TABLE block_match (
  match_id  INTEGER NOT NULL REFERENCES function_match(id),
  old_block INTEGER,                    -- 旧版 block.id
  new_block INTEGER,                    -- 新版 block.id
  status    TEXT NOT NULL,              -- same、modified、added、removed
  cost      REAL
);

CREATE TABLE edge_change (
  match_id  INTEGER NOT NULL REFERENCES function_match(id),
  side      TEXT NOT NULL,              -- old、new
  src_block INTEGER NOT NULL,
  dst_block INTEGER NOT NULL,
  change    TEXT NOT NULL               -- added、removed、retargeted、inverted
);

CREATE TABLE insn_edit (
  match_id  INTEGER NOT NULL REFERENCES function_match(id),
  old_block INTEGER,
  new_block INTEGER,
  op        TEXT NOT NULL,              -- insert、delete、replace
  old_rva   INTEGER,
  new_rva   INTEGER,
  old_text  TEXT,
  new_text  TEXT
);

CREATE TABLE ast_edit (                 -- 按需计算
  match_id INTEGER NOT NULL REFERENCES function_match(id),
  op       TEXT NOT NULL,               -- insert、delete、update、move
  old_node INTEGER,
  new_node INTEGER,
  old_line INTEGER,
  new_line INTEGER,
  detail   TEXT
);

CREATE TABLE diff_summary (             -- 每个有变化的函数对一行
  match_id        INTEGER PRIMARY KEY REFERENCES function_match(id),
  blocks_added    INTEGER NOT NULL,
  blocks_removed  INTEGER NOT NULL,
  blocks_modified INTEGER NOT NULL,
  edges_changed   INTEGER NOT NULL,
  insns_changed   INTEGER NOT NULL,
  calls_added     TEXT NOT NULL,        -- JSON 数组：新增的调用目标名
  calls_removed   TEXT NOT NULL,
  noise_tags      TEXT NOT NULL,        -- JSON 数组
  noise_ratio     REAL NOT NULL         -- 变化里可归为噪声的比例
);

CREATE TABLE function_view (            -- 有变化的函数对的自包含视图数据
  match_id INTEGER PRIMARY KEY REFERENCES function_match(id),
  view_zst BLOB NOT NULL                -- zstd 压缩的 JSON：两侧的块、边、指令和伪代码
);

CREATE TABLE advisory (
  id        TEXT PRIMARY KEY,           -- CVE 编号
  source    TEXT NOT NULL,              -- msrc、nvd
  title     TEXT,
  impact    TEXT,                       -- rce、eop、info_disclosure、dos、bypass、spoofing
  cwe       TEXT,                       -- JSON 数组
  component TEXT,
  raw_json  TEXT NOT NULL
);

CREATE TABLE finding (                  -- 推断层输出，一个候选一行
  id        INTEGER PRIMARY KEY,
  match_id  INTEGER NOT NULL REFERENCES function_match(id),
  score     REAL NOT NULL,
  rank      INTEGER NOT NULL,           -- 从 1 起
  llm_rank  INTEGER,                    -- LLM 重排后的名次（M3）
  breakdown TEXT NOT NULL,              -- JSON：rules、magnitude、reach、advisory、noise 各项贡献
  cwe       TEXT                        -- JSON 数组
);

CREATE TABLE rule_hit (
  finding_id INTEGER NOT NULL REFERENCES finding(id),
  rule_id    TEXT NOT NULL,
  strength   REAL NOT NULL,             -- 0 到 1
  evidence   TEXT NOT NULL              -- JSON：块、地址、操作数
);

CREATE TABLE hypothesis (               -- LLM 假设卡片（M3）
  id         INTEGER PRIMARY KEY,
  finding_id INTEGER NOT NULL REFERENCES finding(id),
  model      TEXT NOT NULL,
  card_json  TEXT NOT NULL,
  validated  INTEGER NOT NULL,          -- 证据校验是否通过
  created_at TEXT NOT NULL
);

CREATE TABLE annotation (
  id         INTEGER PRIMARY KEY,
  target     TEXT NOT NULL,             -- match:<id>、block:old:<id>、block:new:<id>
  kind       TEXT NOT NULL,             -- note、rename、verdict
  value      TEXT NOT NULL,             -- 备注、新名称，或 confirmed、rejected、undecided
  author     TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX fm_by_pair   ON function_match(pair_id, kind);
CREATE INDEX fm_by_old    ON function_match(old_fid);
CREATE INDEX fm_by_new    ON function_match(new_fid);
CREATE INDEX bm_by_match  ON block_match(match_id);
CREATE INDEX ie_by_match  ON insn_edit(match_id);
CREATE INDEX finding_rank ON finding(rank);
约定：

会话库自包含：有变化的函数对在 function_view 里存一份两侧的块、边、指令和伪代码，发给同事时不需要附带 PLX。
确定性：同样的输入和配置，除 meta.created_at 外，每张表按主键（没有主键的按全部列）排序后逐行一致。回归测试以此为准。
所有 JSON 字段在 schemas/ 下都有对应的 JSON Schema。

M1-09 会话写入约定

- Rust `pldb::match_and_diff` 和 Python `_core.match_and_diff` 校验两个本地 PLX，在两侧各自的只读快照中计算特征、函数配对和结构差异。批量比较复用同一份被调函数反向索引。会话按稳定配对顺序分配行号，并在同目录事务文件中完整写入后原子发布。输出路径必须与两个输入不同，父目录须已存在。
- `config_json` 接收带可选 `features`、`matcher`、`differ` 三节的 JSON 对象，`{}` 采用 Rust 各模块默认值。`schemas/pldb-v1.schema.json` 描述本阶段写入的配置、程序元数据、匹配证据、摘要数组及函数视图。阶段耗时通过返回值报告，写入会话库的是配置、版本及分析数据。
- 变化函数及仅发生布局变化的函数在 `function_view` 中保存 `patchlens.function_view/v1`，使用 zstd level 3 压缩 UTF-8 JSON。视图保存两侧函数、块、边、指令、调用、引用及标签，同时保存结构差异和已有伪代码。新增及删除函数使用单侧视图，非一对一关系保留真实端点。输入未提供伪代码时以空值表达。按需反编译由 M1-14 提供。
- `diff_summary` 的调用数组存目标名并保留出现次数。仅布局变化通过视图标识，`function_match.changed` 记录归一化后的变化。已知噪声标签在摘要中排序保存，噪声比例由后续噪声过滤任务计算。未提供缓存根目录的核心调用将 `side.plx_path` 留空。
Rust 核心接口
crate 之间只能单向依赖：plx 在最底层；features、differ 依赖 plx；matcher 依赖 features；pldb 依赖 plx、matcher、differ；score 依赖 pldb；pyo3-core 依赖全部。下面是各 crate 的公开接口，结构体可以加字段，签名改动要同步改本文。

// crates/plx
pub struct FuncId(pub i64);
pub struct Plx { /* rusqlite::Connection */ }
impl Plx {
    pub fn open(path: &Path) -> Result<Plx, PlxError>;
    pub fn validate(&self) -> Vec<Issue>;  // 外键、地址范围、块覆盖、计数一致
    pub fn program(&self) -> Result<Program, PlxError>;
    pub fn functions(&self) -> Result<Vec<FunctionInfo>, PlxError>;
    pub fn call_graph(&self) -> Result<CallGraph, PlxError>;
    pub fn detail(&self, f: FuncId) -> Result<FunctionDetail, PlxError>;  // 块、指令、边、调用、引用
    pub fn all_details(&self) -> Result<Vec<FunctionDetail>, PlxError>;
    pub fn with_snapshot<T>(&self, read: impl FnOnce(&Plx) -> Result<T, PlxError>) -> Result<T, PlxError>;
}

// crates/features
pub fn compute(plx: &Plx, cfg: &FeatureConfig) -> Result<FeatureSet, FeatureError>;
// FeatureSet 按 FuncId 保存：字节哈希、归一化哈希、助记符直方图与 n-gram、素数乘积、
// CFG 规模、MD-index、WL 哈希、引用集合、MinHash 签名

// crates/matcher
pub struct Side<'a> { pub plx: &'a Plx, pub features: &'a FeatureSet }
pub fn match_anchors(old: Side, new: Side) -> Result<Vec<Anchor>, PlxError>;  // M1-05
pub struct Anchor { pub old: FuncId, pub new: FuncId, pub stage: Stage, pub evidence: Vec<Evidence> }
pub struct MatchConfig {
    pub min_similarity: f64,
    pub top_k: usize,                       // 每个函数保留的候选数
    pub seed_pairs: Vec<(FuncId, FuncId)>,  // 插件给出的锚点
    pub weights: MatchWeights,
}
pub enum MatchKind { Matched, Added, Removed, Inlined, Extracted, Merged }
pub enum Stage { AnchorName, AnchorHash, AnchorRef, Propagation, Assignment, Plugin }
pub struct FunctionMatch {
    pub old: Option<FuncId>,
    pub new: Option<FuncId>,
    pub kind: MatchKind,
    pub stage: Option<Stage>,
    pub similarity: f64,
    pub confidence: f64,
    pub evidence: Vec<Evidence>,
}
pub struct MatchResult { pub matches: Vec<FunctionMatch>, pub stats: MatchStats }
pub fn match_functions(old: Side, new: Side, cfg: &MatchConfig) -> Result<MatchResult, PlxError>;

// crates/differ
pub fn diff_function(old: &FunctionDetail, new: &FunctionDetail,
                     callees: &CalleeMap, cfg: &DiffConfig) -> FunctionDiff;
pub fn diff_ast(old: &[AstNode], new: &[AstNode]) -> Vec<AstEdit>;  // GumTree 风格

// crates/pldb
pub fn write_session(path: &Path, pair: &PairInput, result: &MatchResult,
                     diffs: &[FunctionDiff], config_json: &str) -> Result<(), PldbError>;
pub fn match_and_diff(old: &Path, new: &Path, out: &Path,
                      config_json: &str) -> Result<RunSummary, PldbError>;

// crates/score
pub fn score(session: &SessionView, hits: &[RuleHit], weights: &ScoreWeights) -> Vec<Finding>;
匹配和差异必须是确定的：不依赖 HashMap 的遍历顺序（用 BTreeMap，或排序后再遍历）；并行只用在与顺序无关的计算上，结果按 FuncId 排序后输出。

PLX 读取连接采用只读模式。程序、函数、调用图和函数详情返回独立数据，函数详情按数据库地址与记录编号稳定遍历。`with_snapshot` 将多次读操作放在同一个 SQLite 快照内。`all_details` 在整库遍历时对结构表执行批量读取，结果与按函数顺序逐个调用 `detail` 一致。校验覆盖程序行数、外键、半开区间与重叠、声明计数、记录编号、调用和引用位置、边与标签的函数归属。合成导出库通过生成语料测试覆盖全部读取接口。3 万函数读取基准用 `cargo bench --locked -p plx --bench read_30k` 运行，计时从打开生成的库开始，并在单个快照中读取程序、函数、调用图和全部函数详情。

特征计算约定

- 函数和基本块的字节与归一化哈希使用 XXH3。助记符转为 ASCII 小写后计数。默认统计逐块的三元指令组，函数级直方图和 n-gram 合并各块计数。素数乘积将助记符的 XXH3 映射到前 1024 个奇素数，并对 $2^{64}-59$ 取模。
- CFG 规模使用块数、边数、`E − V + 2P`（`P` 为弱连通分量数）和含环强连通分量数。MD-index 按边计算源节点入出度、目标入出度和两端深度的加权和的倒数，再按贡献值排序求和。依次使用 `sqrt(2)`、`sqrt(3)`、`sqrt(5)`、`sqrt(7)`、`sqrt(11)`、`sqrt(13)` 作为权重。深度取强连通分量缩点图上距任一源分量的最短距离。调用图只计有已知内部目标的调用点。[BinDiff 的 MD-index 定义](https://github.com/google/bindiff/blob/1f0db7e6ed3087de66f327cd21c0c59d72f7fd05/graph_util.h#L63-L85)
- WL 默认迭代三轮，初始标签来自块的归一化指令。初始标签把 `bb:<序号>` 归一为 `bb`，迭代纳入有向边的类型与 case 编号。MinHash 默认 64 项，使用固定种子对助记符集合、逐块 n-gram 集合、字符串、常量和导入集合计算分量最小值。空集合的分量为 `u64::MAX`。
- `compute` 从同一个 PLX 快照取得函数详情及调用图，并行计算各函数，输出按 FuncId 排序。Criterion 基准使用生成的 3 万函数 PLX，计时包含特征所需的 PLX 读取。

匹配锚点约定

- M1-05 的 `match_anchors` 按名称、精确哈希、唯一引用顺序选择一对一锚点，输出按旧版和新版 FuncId 排序。每对包含产生该锚点的 `Stage` 和证据。M1-06 的完整匹配流程以这些锚点为起点。
- 名称锚点来自有明确来源的函数名。还原 Itanium 与 MSVC C++ 名称，保留作用域和参数签名，并清理已知的编译器克隆后缀。哈希和引用键的唯一性在每侧完整函数集合内计算。相同阶段得出的矛盾配对交给后续匹配阶段，两侧存在冲突的可信名称时保留两侧未配对状态。
- 仅有字面常量的引用键还需要指令助记符计数佐证。匹配需要两侧都有指令且计数相同。对于两侧均为单基本块的函数，也允许单侧各多出一条 `push`、`mov` 和 `pop`，以兼容简单的栈帧建立与恢复。

完整函数匹配约定

- `match_functions` 从只读 PLX 快照读取两侧函数及调用图，读取失败时返回 `PlxError`。合法且一对一的外部种子先于自动锚点。缺失端点或与另一有效种子冲突的外部种子被忽略。一对一阶段先生成 `Matched`，关系分析随后使用剩余函数并保留已有配对。结果按旧版、新版 FuncId 排序，仅新版存在的记录排在末尾。
- 调用图传播沿实际解析的内部调用向调用者和被调用者扩展。相同调用点次序单独记为证据。每侧待配邻域最多 32 个函数时才交叉组合候选，较大的邻域仍利用次序证据。传播在候选较少时允许较低的相似度，并优先接受置信度较高且两端仍可用的候选。每次指派的新配对回到传播，直到无法新增配对。
- 默认 `top_k` 为 16。候选召回使用 MinHash 的四项分桶并以精确指令签名和结构规模补充。每个旧函数最多召回 `4 × top_k` 个初选候选，随后按分数保留 `top_k` 个。全局指派默认相似度阈值为 0.56。权重为助记符直方图 0.25、n-gram 0.24、CFG 0.24、引用集合 0.17、MinHash 0.07、归一化哈希 0.03。按有观测值的权重归一化。
- 置信度使用带阶段先验的 logistic 公式。差距项比较两端可用的最佳替代候选，一致度计算已配对邻居的有向关系交并比。候选图按连通分量指派。最多 48 个端点的分量用有虚拟未匹配节点的浮点匈牙利算法最大化总置信度，其余分量按置信度贪心处理，并要求两端的次佳置信度均不超过首选的 90%。小分量上限限制计算量，浮点代价保留置信度差异。

非一对一关系约定

- 内联以已配对的调用者为接收候选，要求调用消失并出现被内联函数的有效指令及引用或相邻助记符证据。剔除调用与函数边界的通用指令后比较新增代码，以覆盖编译器同时移除栈帧的情况。反向使用同一条件识别提取。对有独立证据的多个宿主分别记录关系。
- 合并以原始字节或归一化指令哈希一致的非空函数为候选，要求已配对的调用者转向新版中已有配对的接收函数。相同证据支持多个接收函数时保留待定。合并证据充分时优先记录合并关系。
- `Inlined` 的两端分别是旧版独立函数和新版接收函数。`Extracted` 的两端分别是旧版宿主和新版独立函数。`Merged` 的两端分别是旧版被合并函数和新版接收函数。已有 `Matched` 记录保留，所以宿主可同时出现在多条关系中。其余未配对函数单列 `Added` 或 `Removed`，只填写存在的一端。`MatchStats` 各字段统计关系条数。

函数内差异约定

- `diff_function` 先对齐入口和唯一内容或引用的块，再沿方向、边类型与跳转表分支编号传播。剩余候选使用到入口与出口的距离、入出度、是否在环内，以及配对邻居的一致度。代价分别按 0.80、0.12、0.08 加权归一化指令编辑距离、结构位置差距和邻居差距。
- 默认每个旧基本块保留 8 个候选。内容签名、少见的共同指令、首助记符和结构位置补充召回，布局只用于候选排序的同分情况。稀疏匈牙利指派使用虚拟新增、删除节点，单块未匹配的默认代价为 0.38。候选代价达到两端均未配对的代价时可以各自留空。
- `CalleeMap` 提供两侧名称和一对一目标配对，用于规范化内部调用。不同的已知名称仍保留各自身份，递归调用使用当前函数对的身份。独立函数间的直接跳转在没有对应调用记录时计入尾调用。指令用 Myers 对齐规范化序列，显示值保留原始 PLX 文本，操作数索引按助记符后的令牌计数。调用先通过指令对齐消去保留的调用点，再按目标计数计算新增或删除。
- 摘要分别记录块、边、指令及调用变化。块对齐保留未变块供界面联动。边标签互换且末尾条件指令正好互补时，若没有其他修改，该函数只标记布局变化。IR 摘要差异单独记录。用 `cargo bench --locked -p differ --bench diff_2000` 验证 2,000 个块的端到端差异耗时。

Python 与 Rust 的接口
Rust 扩展 patchlens._core 的管线接口如下。参数和返回值使用基本类型、容器或 JSON 字符串。耗时调用在执行期间释放 GIL。

# python/patchlens/_core.pyi
def version() -> str: ...

# 校验 PLX，返回问题列表；空列表表示通过
def validate_plx(path: str) -> list[str]: ...

# 特征、匹配、块与指令差异一次完成并写入会话库；返回各阶段配对数和耗时
def match_and_diff(old_plx: str, new_plx: str, out_pldb: str, config_json: str) -> dict[str, object]: ...

# 对指定函数对做伪代码语法树差异，写入 ast_edit；返回处理的函数对数
def diff_pseudocode(old_plx: str, new_plx: str, pldb: str, match_ids: list[int]) -> int: ...

# 读入规则命中，计算分数与名次，写入 finding 和 rule_hit
def score_session(pldb: str, rule_hits_json: str, weights_json: str) -> None: ...

M2-05 伪代码语法树差异约定

- Ghidra 反编译按函数导出 Clang 标记树，保留先序节点编号、标签、行号及指令地址。已知全局变量的节点类型为 `global`，保留其名称。局部变量和参数使用 `var`。旧树可能把全局变量记作 `var`，比较全局引用时可重新导出两侧语法树以统一分类。
- 结构匹配忽略换行及无标签的排版节点。变量对应关系保持一对一，以识别多个使用点是否仍引用同一局部变量。运算符、常量和调用目标参与内容比较。旧树中以 `operator` 标记的关键字与新树中的对应关键字一并识别。
- `diff_pseudocode` 从两份本机 PLX 读取已保存的语法树，核对其对应的会话输入和函数身份。每个匹配编号只处理一次。单侧关系或缺少任一语法树时跳过。两棵树相同的函数对仍计入已处理数量。
- 一个事务替换本次已处理函数对的 `ast_edit` 行。计算失败时保留原记录。保存原节点编号和行号，供审阅时定位两侧伪代码。

Python API 规格
名称	签名	说明
patchlens.diff	diff(old, new, *, backend='ghidra', symbols='auto', out=None, config=None) -> Session	分析（命中缓存就跳过）、匹配、差异，返回会话；out 为空时写到缓存目录
patchlens.open	open(path) -> Session	打开已有的会话库
patchlens.report	report(session, fmt='html', out=None) -> Path	fmt 取 html、md、json、sarif、bindiff
Session.triage	triage(*, advisory=None, rules=None, llm=False) -> list[Candidate]	跑规则、评分和可选的 LLM（重排后写卡片），结果写回会话库；llm=True 时按模型名次返回
Session.explain	explain(top=None, *, config=None) -> Explanation	请配置的模型为 Top-N 候选写假设卡片，校验证据后存入会话库；Session.llm_requests() 返回将要发送的请求供预览，Session.hypotheses() 读取已存的卡片
Session.rerank	rerank(*, config=None, provider=None) -> Reranking	请配置的模型分批多轮重排前 rerank_top 个候选，结果写入 finding.llm_rank，原名次不变
Session.candidates	candidates(top=10) -> list[Candidate]	按名次读取候选；还没研判过就先用默认参数跑一次 triage
Session.function_diff	function_diff(c) -> FunctionDiff	参数是 Candidate 或 match_id；伪代码差异按需计算
Session.annotate	annotate(target, kind, value) -> None	写入备注、重命名或人工结论
Candidate	字段 rank、score、old、new、rules、cwe、breakdown	old 和 new 带 name 与 rva
FunctionDiff	字段 blocks（含 added、removed、modified）、edges、insns、pseudocode	pseudocode.unified() 返回统一差异文本；to_html(path) 输出单函数报告
前文“接口设计”一节的 Python 示例是验收用例，M1 结束时必须能原样跑通。

命令行规格
全局选项：--json（结果以 JSON 写到标准输出）、--lang zh-CN 或 --lang en、--cache-dir、--config、-v、-q。配置的优先级从高到低依次是：命令行参数、环境变量（PATCHLENS_ 前缀，例如 PATCHLENS_CACHE_DIR；Ghidra 路径沿用 GHIDRA_INSTALL_DIR）、配置文件（默认 ~/.config/patchlens/config.toml）、内置默认值。

M1-10 入口约定

- 全局选项写在命令名前，`--json` 和 `--no-json` 也可写在 `analyze`、`diff` 或 `bench run` 后。`analyze` 和 `diff` 默认将结果路径写到标准输出。`-v` 将额外说明写到标准错误，`-q` 保留结果路径和错误提示。
- TOML 使用 `cache_dir`、`lang`、`json`、`verbosity`、`backend`、`symbols`、`ghidra_install_dir`、`analysis_timeout_s`，并可设置 `features`、`matcher` 和 `differ` 三节，以及模型设置 `[llm]` 表（见“M3-06 LLM 约定”和“M3-07 LLM 重排约定”）。全局字段可用同名大写的 `PATCHLENS_` 环境变量覆盖，Ghidra 路径使用 `GHIDRA_INSTALL_DIR`，配置文件路径使用 `PATCHLENS_CONFIG`。TOML 路径值相对于该文件所在目录，显式参数、环境变量和 Python 配置映射中的相对路径按工作目录解释。默认缓存目录为 `~/.cache/patchlens`，存在绝对 `XDG_CACHE_HOME` 时使用其 `patchlens` 子目录。
- CLI `diff` 使用 `-o` 指定会话库。Python `diff` 省略 `out` 时，以两个分析产物、核心配置和 PatchLens 版本生成缓存会话路径。已有的本地 PLX 可直接输入。二进制的对比输入在分析缓存锁内固定为独立快照，避免并发分析或不同符号配置改写正在比较的内容。Python `open` 以只读方式校验 v1 会话库，返回的 `Session` 提供路径和 `summary()`。`analyze` 与 `diff` 的 JSON 输出分别使用 `schemas/analyze-v1.schema.json` 和 `schemas/diff-v1.schema.json`。

M1-11 获取约定

- `patchlens fetch windows` 先用 MSRC CVRF 3.0 的 `updates('<CVE>')` 找到月度文档，CVE 出现在多个月份时取最早的一份。从文档读取标题、影响类型（威胁类型 0）、CWE、组件（备注类型 7）和修复更新（补救类型 2 的 KB 与产品）。产品名 `Windows 10/11 [Version <版本>] for x64|ARM64|32-bit-based Systems` 解析为 `11-24H2`、`22H2` 这样的版本键，没有版本号的 Windows 10 记为 `1507`。`--os` 省略时取受影响的最新 Windows 11 版本，其次是 Windows 10。
- Winbindex 先读 `winbindex.m417z.com` 的按文件名索引，失败时改读 GitHub `gh-pages` 分支的同一文件。新版取修复更新中最早发布的构建，旧版取发布日期更早且哈希不同的最近一个构建。同一更新覆盖多个版本时按 `otherWindowsVersions` 归入各版本。
- 文件按 `<时间戳八位十六进制><映像大小十六进制>` 从微软符号服务器下载，核对 Winbindex 记录的 SHA-256 以及 PE 头的时间戳和映像大小。PDB 按 CodeView 记录的名称、GUID 和 age 下载，须为 MSF 7.0 格式，以文件名主干命名后放在同侧目录，`diff --symbols auto` 可直接找到。清单的 `pdb.name` 保留原始名称。
- HTTP 使用标准库 `urllib` 和可注入的传输层，不引入 httpx 或 respx；单元测试回放录制或合成的响应。响应按 URL 的 SHA-256 缓存在 `<缓存目录>/fetch/http`，带期望哈希的下载先校验再写缓存。任一来源已有缓存时不访问网络，`--refresh` 忽略缓存。网络或来源错误退出码 4，参数错误退出码 1。
- 文件先写到输出目录旁的临时目录，完成后替换 `old/`、`new/` 和 `fetch.json`。输出目录中已有不是由 fetch 写入的 `old/` 或 `new/` 时拒绝覆盖。`fetch.json` 使用 `schemas/fetch-v1.schema.json`，`--json` 额外输出清单的绝对路径。

M1-13 研判约定

- `triage` 使用会话库里保存的结构数据，把候选和规则证据一次提交到 `finding` 和 `rule_hit`。`--top` 仅限制输出条数。`Session.candidates()` 按保存的名次读取，首次调用时按需研判。普通候选由有变化且具备差异摘要的函数关系组成。候选同分时，按文件对、RVA 和关系 ID 排序。
- `side.program_json.export_distances` 可选，按函数 ID 记录从最近已导出函数出发的本地已解析调用距离。M1 用 (1/(1+d)) 计算此项，优先使用新版，删除函数使用旧版。对没有距离记录的旧会话，函数视图里明确标记为导出的函数使用距离 0，其余贡献为 0。公告贡献在 M1 固定为 0。
- M1 的噪声估计用实际编辑的指令位置计算，统计落在编译器缓解措施或遥测标签块中的比例，并与已有 `diff_summary.noise_ratio` 取较大值。评分分解的噪声项保存为负贡献，五项相加为总分。JSON 报告使用 `schemas/triage-v1.schema.json`。
- 默认变化幅度、导出距离和噪声权重分别为 0.35、0.12 和 0.30，规则项累加各规则的权重乘命中强度。变化幅度对新增 1 至 5 个块的局部编辑给足新增块系数，按编辑宽度和相对变化比例折减大范围变动，单侧关系的幅度系数为 0.25。

M2-09 权重拟合约定

- 置信度系数和评分权重随包发布在 `python/patchlens/data/weights.json`（`patchlens.weights/v1`，格式见 `schemas/weights-v1.schema.json`）。`confidence` 包含六个阶段先验（plugin、anchor_name、anchor_hash、anchor_ref、propagation、assignment）和 similarity、margin、neighbor_agreement 三个系数。`scoring` 包含 magnitude、reach、advisory、noise 四个 0 到 1 的权重，规则权重仍写在规则文件中。`source` 取 `manual` 或 `fit`，`fit` 保存拟合记录。diff 把文件中的系数放在配置项 `matcher.confidence` 之下，配置可以逐项覆盖。Rust 默认值与该文件相同，由测试核对。
- 一对一配对的证据追加 `confidence_inputs`，记录 margin 和 neighbor_agreement，可据此复算置信度。
- `bench run --tool patchlens --features <路径>` 另外写出 JSON Lines 特征。标注范围内的每个候选写一行，包含规则得分、四个未加权评分项，以及是否为修复函数。带 `confidence_inputs` 的每个配对写一行，包含阶段、相似度、差距、邻居一致度，以及是否与真值一致。
- `scripts/fit_weights.py <特征...> -o <权重文件>` 按样本划分训练集和测试集，PatchBench 中每个 CVE 为一个样本。默认种子为 20251204，测试比例为 0.3。训练集上做 5 折交叉验证，为两组权重分别从 1、0.1、0.01 中选择向手工权重收缩的 L2 强度。置信度使用带阶段截距的逻辑回归，以带回溯的牛顿法求解，没有样本的阶段保持手工先验。评分使用同一样本对内修复函数与其他候选的成对逻辑损失，规则系数固定为 1，四个权重限制在 0 到 1 之间，以坐标下降求解，每步最小化损失的二次上界，因此损失不会上升。结果保留 6 位小数，不含时间戳，相同输入得到逐字节相同的文件。
- 输出的 `fit` 记录输入的 SHA-256、训练和测试样本、交叉验证结果，以及手工权重和拟合权重在测试集上的 Top-1、Top-5、MRR、对数损失和 Brier 分数。拟合权重的测试集 Top-5 高于手工权重时 `accepted` 为真，只有这时才替换随包的权重文件。合成样本上手工权重已全部首位命中，拟合结果不被接受，随包权重仍为手工值。PatchBench 上的拟合等 M0-06 的清单齐备后由维护者运行。

M2-08 公告关联与可达性约定

- 会话的 `side.program_json.entry_distances` 按函数 ID 记录到最近攻击面入口的距离，`entry_kinds` 记录入口函数的类型。入口类型为 `export`（导出函数）、`program_entry`（程序入口）、`ioctl`（名称含 DeviceControl、ioctl 或 fsctl）、`rpc`（`s_` 或 `Rpc` 加大写字母开头）、`syscall`（`__x64_sys_`、`sys_` 等前缀）和 `parser`（名称含 parse、recv、receive、decode、deserializ 或 unmarshal）。按名称判断时跳过 Ghidra 推断的名称和导入桩。距离沿本地已解析调用和函数指针引用做广度优先搜索，因此 DriverEntry 登记的分发函数与它相距一步。reach 项仍为 `w_e/(1+d)`。旧会话没有 `entry_distances` 时使用 `export_distances`，再没有时沿用 M1 的导出标志规则。
- `--advisory` 和 `Session.triage(advisory=...)` 接受 CVE 编号、`patchlens.advisory/v1` 文件（`schemas/advisory-v1.schema.json`）、`fetch.json` 或 `Advisory` 对象。CVE 编号先查 MSRC CVRF，MSRC 不认识时再查 NVD CVE API 2.0，响应缓存在 `<缓存目录>/fetch/http`。NVD 的影响类型按描述措辞推断，组件取 Linux 内核记录开头的子系统名，否则取 CPE 产品名。网络失败退出码 4，无法识别的参数退出码 1，文件内容无效退出码 2。
- adv(f) 为四部分的加权和：`0.40·cwe + 0.20·impact + 0.25·name + 0.15·component`，每部分取 0 到 1，默认权重 `w_a=0.30`。cwe：命中规则的 CWE 与公告相同为 1，属于同一弱点类别（越界、整数、生命周期、并发、空指针、初始化、信息暴露、访问控制、路径、不可信指针、类型混淆、资源、认证）为 0.6，公告只给出 CWE-20 这类笼统弱点时为 0.3。impact：任一命中规则的弱点类别覆盖公告影响类型为 1，规则没有 CWE（如功能开关）为 0.5。name：函数名与公告中的标识符（含下划线、`::`、驼峰或带 `()` 的词）完全相同为 1；与首字母缩写（如 Common Log File System 对应 CLFS）、全大写词、组件词或关键词相同为 0.7；只与标题中的普通词相同为 0.3。component：文件名主干与 `files`、缩写或组件词相同为 1，前缀相符为 0.7。没有规则命中时 cwe 与 impact 为 0。
- 研判把所用公告写入会话的 `advisory` 表，`raw_json` 保存 `patchlens.advisory/v1` 形式。之后不带公告的研判沿用会话中唯一的公告。合成基准没有公告，adv 项为 0，用来确认入口距离不降低 Top-5。PatchBench 上的对比等 M0-06 的清单齐备后由维护者复跑。

M2-06 噪声归因约定

- 会话为每个变化函数写入 `diff_summary.noise_ratio` 和噪声标签。编译器缓解措施及遥测使用可定位到指令的证据。功能开关保留在补丁规则中。旧会话沿用 M1 的估计。
- 版本、构建日期及构建号字符串只有在可核对同一字段、替换的操作数和其余指令内容时才计为噪声。PE 中由 Ghidra 加载的文件与产品版本资源也可独立计入比较。未知的元数据样式仍作为普通变化。
- 对有匹配依据的内联关系，从可解析的旧调用或新调用展开本地函数，再比较两侧。保留原始结构差异供审阅。综合噪声比例和候选噪声比例可从报告和本地工作台读取。
- 比例以两侧去重的编辑位置为主要单位。未被这些位置解释的结构变化增加未归因的计数。已确认的纯布局调整及版本资源变化也使用独立计数。新会话以 `meta.noise_version=1` 标记计算结果，并在 `meta.noise_summary` 保存已归因和总计数及标签。
- 六组噪声对照使用默认权重和 0.50 的高分阈值。无规则命中时，变化幅度和入口距离合计最多为 0.47。有规则命中的样本仍可能超过阈值。

M1-15 报告约定

- `patchlens report` 用 `-f html|json` 选择文件格式，`-o` 指定路径。默认在标准输出打印生成的文件路径，`--json` 用 `schemas/report-v1.schema.json` 输出路径和格式。Python `patchlens.report(session)` 默认在会话旁生成同名 `.html`。`FunctionDiff.to_html(path)` 输出单个函数的离线视图。
- HTML 包含会话概要、排序候选、逐函数的块与指令编辑、伪代码统一差异及已保存的备注。样式和数据全部内嵌。报告复用会话里保存的排序，按本地工程批量补齐可用的伪代码。
- `triage --json` 保持原有字段。JSON 报告沿用 `patchlens.triage/v1` 的排序、规则证据和分数分解，另带会话概要与候选块数。会话中有备注或唯一公告时一并写入。文件只写会话名，命令行研判输出使用会话路径。

M2-10 报告格式约定

- `patchlens report` 另支持 `-f md`（也接受 `markdown`）、`-f sarif` 和 `-f bindiff`。省略 `-o` 时分别写到会话旁的 `.md`、`.sarif` 和 `.BinDiff`。`--json` 的 `format` 字段使用规范名 `md`、`sarif`、`bindiff`。`--lang` 决定 Markdown 和 SARIF 的说明文字。三种格式都不含当前时间，同一会话重复导出内容相同。
- Markdown 采用 GitHub 风格表格，包含与 HTML 报告相同的会话概要、候选表、逐函数的评分分解、规则、块与边变化、指令差异、伪代码统一差异和人工标注。函数名等外部文本放在行内代码中，表格内转义竖线；代码块的围栏比正文中最长的反引号串更长。
- SARIF 2.1.0 每次运行对应一个会话，结果按保存的排序排列。有规则命中时 `ruleId` 取强度最高的规则，级别为 `warning`；否则使用 `patchlens.changed-function`，级别为 `note`。规则描述带 CWE 标签（如 `external/cwe/cwe-787`）。位置给出所在文件、函数名和 `absoluteAddress`（映像基址加 RVA），一对一配对另在 `relatedLocations` 给出旧版函数。`rank` 为分数乘以 100 后截到 0 至 100，完整分数、分解和规则强度写在 `properties`。测试用 OASIS 官方 Schema（`testdata/fixtures/sarif`）校验。
- BinDiff 结果库使用 BinDiff 8 写出的七张表和列顺序。函数表只含一对一配对，地址为映像基址加 RVA，算法按匹配阶段命名。基本块表取两侧都存在的块配对，算法区分未变化和已修改；指令表在块内按顺序配对，跳过已删除和新增的指令。两张算法表的最后一项分别为 BinDiff 保留的手工匹配。`file` 表记录 BinExport 文件名（两侧文件名主干相同时加 `_old`、`_new`）、原文件名和 SHA-256。整体相似度按函数指令数加权，置信度取已配对函数的加权平均。导出需要缓存目录中与会话一致的两份 PLX，缺失或已变化时退出码 2。BinDiff 打开结果时需要同目录下由 BinExport 生成的 `<文件名>.BinExport`，这一步由维护者人工验证。

M1-17 基准约定

- `bench run --tool patchlens` 使用常规分析、差异和研判流程。三种工具对同组标注函数计算一对一匹配 F1；PatchLens 使用原始研判次序（加 `--llm` 时使用模型次序，见“M3-07 LLM 重排约定”），基线使用相似度升序。两种次序都只保留至少一端在标注范围内的关系。没有修复标签的对照样本只计入 F1，不计入定位指标。
- `bench compare <报告...> -o <路径>` 接收三种工具各一份 `patchlens.bench/v1` JSON。样本、构建目标、符号类型和有无修复标签须一致。命令写出 Markdown 汇总和逐样本指标，`--json` 使用 `schemas/bench-compare-v1.schema.json` 输出生成的文件路径。复测时需使用相同的样本文件和真值，耗时单独记录。
- 先在合成清单上交付运行器和对比表。真实 PatchBench 表等 M0-06 的清单与真值齐备后，由维护者在本机复跑验收。

M2-12 回归门禁约定

- 每个 PR 在 CI 的 “Benchmark gate” 作业中运行 `bench/suites/pr.toml` 的 10 对合成样本（GCC x86-64 去符号 4 对、PE x64 去符号 3 对、AArch64 带符号 3 对，其中 3 对为噪声对照）。样本和真值取自 PR 本身；基线提交与 PR 各装一份 PatchLens，各用新的缓存目录。PLX 缓存键只含后端名称、Ghidra 版本、分析选项和输入哈希，不含导出器代码，所以两边不共享缓存。
- `scripts/bench_suite.py` 只用标准库，读取基准组 TOML（`name` 加若干 `[[groups]]`，每组 `target`、`symbols` 和可选的 `cases`；不写 `cases` 表示该组全部样本），按组调用 `patchlens bench run --tool patchlens --json`，写出 `patchlens.bench-suite/v1`（`schemas/bench-suite-v1.schema.json`）。它由 PR 的副本驱动基线提交的 `patchlens` 命令，因此不能依赖新代码。
- `patchlens bench gate <结果...> --baseline <结果...> [--threshold 0.02] [--markdown <路径>]` 接收 `bench run` 报告或基准组文件，按（构建目标、符号配置、样本）合并，只接受 PatchLens 的报告。两边的样本集合和有无修复标签必须一致，否则退出码 2。Match F1、Top-1、Top-5、Top-25、MRR 五项汇总指标中任一项降幅超过阈值（严格大于，留 1e-9 的浮点余量）时退出码 5。耗时只报告不判断。`--json` 输出 `patchlens.bench-gate/v1`（`schemas/bench-gate-v1.schema.json`），列出各指标的基线值、当前值、差值和是否下降，以及指标有变化的样本。Markdown 摘要中英对照，CI 写入作业摘要。
- 夜间工作流 `.github/workflows/nightly.yml` 在带 `self-hosted, linux, x64, patchlens-bench` 标签的机器上运行 `bench/suites/nightly.toml`（四个目标、两种符号配置的全部合成样本），只由定时任务和手动触发启动，仓库变量 `PATCHLENS_NIGHTLY_BENCH` 为 `true` 时才执行。结果与 `bench-results` 分支上的 `baseline.json` 比较；通过时成为新基线，未通过时基线不变、发布后作业失败。手动触发可勾选 `baseline` 接受有意的下降或样本变化。
- `scripts/bench_publish.py` 向 `bench-results` 分支写入 `nightly/<日期>-<提交前 12 位>.json`、`latest.json`、`baseline.json`、`history.json`（`patchlens.bench-history/v1`，按日期和提交倒序，同一日期和提交重跑时替换）、中英文 `index.html` 和 `.nojekyll`。分支上的提交与仓库其余提交一样署名 FLAMINGOFF。M2-13 的文档站在构建时取出这个分支，放在 `/bench-results/` 下，不在主分支保存结果。
- 目前夜间全量只含合成样本。M0-06 的 PatchBench 清单、`bench fetch` 和真实输入的 `bench run` 适配合入后，再把真实 CVE 加入夜间组；清单扩到 100 个 CVE（至少 10 个负对照）由人工完成。

M2-13 发布与文档站约定

- 版本：`pyproject.toml` 用 PEP 440，`Cargo.toml` 工作区用 SemVer，两者须对应，例如 `0.1.0a1` 对 `0.1.0-alpha.1`；标签为 `v` 加 Python 版本。`scripts/check_release.py` 核对三者，并输出是否为预发布。
- `.github/workflows/release.yml`：推送 `v*` 标签时，先在 Ubuntu 构建 Web 界面和报告资源，再用 maturin-action 1.16.0 按 `rust-toolchain.toml` 的工具链构建四个平台的 abi3 轮子（Linux x86_64 与 aarch64 在 manylinux_2_28 容器中构建，aarch64 使用原生 ARM 运行器；macOS arm64；Windows x64）和源码包。每个轮子在干净虚拟环境中安装，运行 `patchlens --version`，并检查包内的 Web 资源。随后经可信发布（`pypi` 环境，OIDC，不存令牌）上传 PyPI，再建立 GitHub Release，预发布版本标为预发布。手动触发只构建和检查，用于发布演练。
- 文档站：`site/` 用 VitePress 1.6.4 直接渲染仓库中的 README（英文为根路径，中文在 `/zh/`）、`docs/bench/` 和后端决策记录，`site/pages.mjs` 列出发布的文件。指向这些文件的相对链接改写为站内路径，其余相对链接改写为 GitHub 上的文件，构建时检查死链。设计文档含大量非 Markdown 排版，只在导航中链接到 GitHub。
- `.github/workflows/docs.yml`：PR 只构建；`main` 的推送、夜间基准完成和手动触发时构建并部署到 GitHub Pages，同时把 `bench-results` 分支放在 `/bench-results/` 下（分支不存在时放占位页）。仓库变量 `PATCHLENS_DOCS_SITE` 为 `true` 时才上传和部署，避免 Pages 未启用时 `main` 出现失败。
- PyPI 名称、可信发布者、`pypi` 环境、Pages 来源、100 个 CVE 的 Top-5 验收和打标签发布由人工完成，步骤见 `docs/human-todo.md`。

V1-04 发布约定

- Release 继承四平台 wheel、源码包和 PyPI 可信发布。每个平台在独立环境安装 wheel，并用自建 PLX 运行对比与报告。工作流同时打包三种插件、验证 `linux/amd64` 镜像和 CI 对比 Action，并产出 wheel 的 Rust CycloneDX、生产 Python 依赖 CycloneDX 及容器 SPDX。
- 仅标签推送事件发布。手动运行时即使选择标签也只构建和验证。镜像发布到 GHCR 的版本标签，GitHub Release 附 Python 发行包、插件、SBOM 和镜像标识。CI 对比 Action 使用同一运行器的预载镜像，在断网容器内对比工作区已有的两个构建产物。

M3-03 Linux 获取约定

- `patchlens fetch linux --package <二进制包> --old <版本> --new <版本> -o <目录>` 按二进制包名（例如 `libcurl4`，不是源码包名 `curl`）和完整版本号取两版软件包。Debian 走 snapshot.debian.org 的 `/mr/binary/<包>/<版本>/binfiles?fileinfo=1`，再按 SHA-1 从 `/file/<哈希>` 下载并校验，所请求的架构没有构建时退回 `all`。Ubuntu（`--distro ubuntu`）走 Launchpad devel 接口的 `getPublishedBinaries`，精确匹配包名和版本，取该架构最新且仍有文件的发布记录，再用 `binaryFileUrls(include_meta=true)` 取下载地址并按 SHA-256 校验。架构默认 `amd64`。
- 读取 .deb 或 .ddeb 的 ar 成员 `data.tar`（未压缩、gz、bz2、xz 或 zst），只取以 ELF 魔数开头的普通文件。链接、设备、绝对路径、含 `..` 的路径和 `usr/lib/debug/` 下的文件都跳过。文件按包内路径写到 `old/` 和 `new/`，不设可执行权限。`--file` 按包内路径或文件名选取，可重复；选中一侧的文件时，同时保留与它配对的另一侧文件。
- 两版文件先按包内路径配对。剩下的共享库在同一目录、去掉 `.so` 后的版本号相同且两侧都唯一时配对（例如 `libfoo.so.1.0.0` 与 `libfoo.so.1.0.1`），其余文件只出现在一侧。
- 自带 DWARF 的文件不再找调试文件。其余带 GNU Build ID 的文件先查 debuginfod 的 `/buildid/<ID>/debuginfo`（Debian 默认 `https://debuginfod.debian.net`，Ubuntu 默认 `https://debuginfod.ubuntu.com`；`--debuginfod` 可重复，替换默认服务器；`--no-debuginfod` 跳过），回应须是同一 Build ID 的 ELF。剩下的再查同版本 `<包名>-dbgsym` 包里的 `usr/lib/debug/.build-id/<前两位>/<其余>.debug`，Debian 的调试包同样来自 snapshot.debian.org，Ubuntu 的 .ddeb 来自 Launchpad。调试文件写到该 ELF 同目录的 `.build-id/<前两位>/<其余>.debug`，`diff --symbols auto` 可直接找到。哪里都没有调试文件时，清单记为 `none`，命令在标准错误提示，不算失败。
- 查找调试文件时先只用缓存依次查各来源，任一来源已有缓存时不访问网络，缓存不全时再联网。`--cve` 从 NVD 读取描述、影响类型、CWE 和组件写进清单，清单可直接作为 `triage --advisory` 的输入，公告的文件名取清单里全部 ELF 的文件名。
- `fetch.json` 仍为 `patchlens.fetch/v1`，`source` 为 `linux`，记录发行版、包名、架构、CVE 与公告、两版的软件包和调试包（名称、SHA-256、地址），以及逐对文件的路径、SHA-256、Build ID、DWARF 来源（`embedded`、`separate` 或 `none`）和调试文件。输出目录的写入与替换规则与 Windows 获取相同。网络或来源错误退出码 4；参数错误、两版都没有 ELF 文件或 `--file` 找不到文件时退出码 1。

M3-04 固件获取约定

- `patchlens fetch firmware --old <镜像> --new <镜像> -o <目录>` 接受本地文件或 https 地址。地址经获取缓存下载，`--old-sha256` 和 `--new-sha256` 可校验镜像。命令调用外部的 unblob，按顺序取 `--unblob`、环境变量 `PATCHLENS_UNBLOB`（可带参数）和 PATH 上的 `unblob`，不把 unblob 作为 Python 依赖。unblob 自己需要 sasquatch、7z 等解包工具，按它的文档安装。
- 找不到或无法运行 unblob、unblob 超时（默认 1 小时）或异常退出时退出码 3。unblob 以 1 退出但有解包结果时继续，清单把该侧记为不完整，命令在标准错误提示。unblob 什么都没解出时退出码 2。
- unblob 按字节范围命名切出的碎片和它们的解包目录（例如 `1024-5120.squashfs_v4_le_extract`），而同一文件系统在两版镜像中的偏移常常不同。复制时去掉字节范围（得到 `squashfs_v4_le_extract`），同一目录中同类碎片按偏移依次加 `~2`、`~3`；顶层的 `<镜像名>_extract` 也去掉。这样两版的同一文件得到同一路径。
- 只复制普通文件。链接、设备、无法读取的文件和名字含反斜杠的文件跳过并计数，不跟随链接，不读写解包目录以外的内容。复制时同时计算 SHA-256。
- 两版的全部普通文件按路径和 SHA-256 比较，清单的 `summary` 统计未变、修改、新增和删除的文件数。`files` 只列内容变化或只在一侧出现的 ELF 文件（按 ELF 魔数判断），给出两侧路径和 SHA-256，供 `diff` 和 M3-05 的目录对比使用。命令在标准错误列出这些文件。
- `fetch.json` 的 `source` 为 `firmware`，记录 unblob 版本，两版镜像的名称、SHA-256、大小和地址，以及是否完整、复制的文件数和跳过数。输出目录的写入与替换规则与其他获取命令相同。镜像不存在或与给定哈希不符时退出码 2，下载失败退出码 4，参数错误退出码 1。
- 测试镜像由 `testdata/firmware/build.py` 用 mksquashfs 生成并入库：厂商头加 SquashFS 4 文件系统，两版的头长度不同，其中的 ELF 文件只有文件头和元数据节。CI 的 Linux 作业安装固定版本的 unblob 和核对过哈希的 sasquatch，运行 `pytest -m unblob`；其余测试用模拟 unblob 目录结构的替身。

M3-05 目录树对比约定

- `patchlens diff-tree <目录A> <目录B> -o <会话库>` 按相对路径配对两侧的普通文件，不跟随链接。链接、设备等特殊文件和不是 UTF-8 的文件名不参与配对，只计入 `ignored`。路径统一用 `/` 分隔，按字符串排序后依次编号为 `pair.id`。
- 两侧内容相同的文件记为 `same`，只在一侧出现的记为 `added` 或 `removed`，这三类都不分析。内容不同的记为 `changed`；两侧都是 ELF 或 PE 时才分析并对比，其余变化文件（如文本配置）只记录状态。会话库的 `pair` 表保存全部文件，只有对比过的文件对有 `side` 行和函数关系。
- 变化的文件对用线程池并行对比，`-j/--jobs` 设定并发数，默认取 CPU 数与 4 的较小值。每对与单文件 `diff` 一样分析、固定 PLX 快照并写一个临时会话库，最后按 `pair.id` 顺序把各库的行并入一个会话库：`pair_id` 换成该文件的编号，函数关系 ID 依次顺延，`noise_summary` 求和合并，`pseudocode_projects` 改用该文件的编号。每对的结果与并发数和完成顺序无关。
- 任一文件对失败时停止其余对比，不写会话库，按路径顺序报告第一个失败的文件，退出码沿用该失败的退出码。目录不存在或不是目录时退出码 2；会话库位于任一输入目录内、是已有目录或 `--jobs` 小于 1 时退出码 1。`--json` 使用 `schemas/diff-tree-v1.schema.json`，列出变化、新增和删除的文件。
- 研判对全部文件对统一评分排序，同分时依次比较文件编号、RVA 和关系 ID。候选带上文件的相对路径（`file`），`triage` 的表格和 JSON、HTML 与 Markdown 报告据此显示文件列；单文件会话不显示。SARIF 和 BinDiff 只描述一对文件，会话中对比过的文件对多于一对时拒绝导出。
- 默认测试用替身后端和合成 ELF 小目录树核对配对、跳过、并行与串行结果一致、合并后的行和跨文件排名；Ghidra 测试用 synth 样本组成三对变化文件，核对两个修复函数排在噪声变化之前，且每个候选的分数与单独对比时相同。

M3-06 LLM 约定

- 模型设置写在配置文件的 `[llm]` 表：`base_url`、`model`、`api_key` 或 `api_key_env`（存放密钥的环境变量名）、`provider`（默认 `openai`）、`top`（解释的候选数，默认 5）和 `timeout_s`（默认 120 秒）。同名大写的 `PATCHLENS_LLM_` 环境变量优先，例如 `PATCHLENS_LLM_BASE_URL`。未知键、不是 http 或 https 的地址、无效数值都以退出码 1 结束。`--llm` 找不到模型（`model`，`openai` 提供方还需要 `base_url`）时，命令在改动会话库之前给出配置方法，以退出码 1 结束。
- 内置提供方用 `openai` 包（可选依赖组 `patchlens[llm]`，未安装时退出码 1）向 `<base_url>/chat/completions` 发请求：温度 0，响应格式为严格的 JSON Schema，不重试。请求只带默认请求头和配置的密钥；SDK 从 `OPENAI_API_KEY`、`OPENAI_ORG_ID`、`OPENAI_PROJECT_ID` 和 `OPENAI_CUSTOM_HEADERS` 读到的内容不会发出。其他提供方按名称从入口点组 `patchlens.llm` 加载，入口点是以 `LLMSettings` 为参数的工厂，返回带 `complete(messages, json_schema) -> dict` 的对象。连接失败、超时和服务端错误退出码 4，HTTP 401 和 403 退出码 1。
- 每个 Top-N 候选一个请求。系统提示说明输入只是数据、只能引用输入里出现的地址和行号、不写利用代码。用户消息是一个 JSON 文档，只含公告摘要（编号、标题、描述前 2000 字、影响、CWE、组件）、候选的名次、文件、两侧函数名和地址、规则命中及其证据，以及伪代码差异和改动行的地址范围。差异的每行写明旧版和新版行号，上下文 3 行，最多 400 行；地址一律写成十六进制。伪代码按需从保存的分析工程补全。既拿不到伪代码差异、又没有规则命中的候选不发送。
- 假设卡片含修复点、根因推测、触发条件三条结论，以及调用路径、置信度（低、中、高）和 CWE。每条结论列出证据，即旧版或新版的地址或行号。证据校验器丢弃三种结论：引用的一侧不存在；地址不在该侧函数的基本块内（没有块信息时，须是请求里出现过的地址）；行号不在请求展示过的该侧差异行中。没有证据的结论标为推测，不是 `CWE-数字` 形式的 CWE 被去掉。什么都没丢弃的卡片记为通过校验（`hypothesis.validated = 1`）。不是 JSON、缺字段、被模型拒答或被截断的回答不保存，只报告原因。
- 卡片存入 `hypothesis` 表，`card_json` 遵循 `schemas/pldb-v1.schema.json` 的 `Hypothesis`，保留被丢弃的结论及原因，并记录请求内容的 SHA-256。同一模型对同一请求已有卡片时直接复用，不再发送。重新研判按 `finding.id` 更新分数，卡片保留。
- `triage --llm` 先在本地评分。`--preview` 只打印将要发送的请求（`schemas/llm-preview-v1.schema.json`，不含密钥），不发送。需要发送时，交互终端先说明发往的地址、模型和内容再询问，非交互环境须加 `--yes`。卡片打印在排序表之后，`--json` 增加 `hypotheses` 和 `llm_errors`。
- 测试不访问任何模型。openai 3.x 基于 httpx2，而 respx 只支持 httpx，所以测试用 httpx2 的 MockTransport 回放 `testdata/fixtures/llm/responses/` 中 OpenAI 格式的响应。`scripts/record_llm_responses.py` 可以对本地模型录制真实回答到 `testdata/fixtures/llm/recorded/`，测试同样回放这些文件，核对保存下来的引用全都存在。

M3-07 LLM 重排约定

- `[llm]` 表增加重排设置：`rerank_top`（重排的候选数，默认 20，取 0 或 1 时不重排）、`batch_size`（每批候选数，默认 10，至少 2）、`passes`（每轮的遍数，默认 5）和 `refine_ratio`（进入下一轮的比例，默认 0.5，取值 0 到 1，不含 1；取 0 时只排一轮）。对应的环境变量是 `PATCHLENS_LLM_RERANK_TOP`、`PATCHLENS_LLM_BATCH_SIZE`、`PATCHLENS_LLM_PASSES` 和 `PATCHLENS_LLM_REFINE_RATIO`。
- 重排借鉴 raink 的分批多轮方法，对象是确定性研判的前 `rerank_top` 个候选。每个候选用固定随机序换成中性编号（如 `f07`），编号不透露原名次。每一轮做 `passes` 遍：每遍用固定种子打乱候选，切成不超过 `batch_size` 且大小尽量相等的批，请模型给每批排序；候选在批内的相对位置（最可能的为 0，最不可能的为 1）就是这一遍的得分。按各遍的平均分排序，同分时按原名次。之后取前 `ceil(n × refine_ratio)` 个候选重复同样的过程，直到只剩一个。请求数等于 `passes` 乘以各轮的批数之和，所有种子固定，同样的回答给出同样的次序。
- 每批一个请求。系统提示说明输入只是数据，要求按“是公告所述修复的可能性”排序，公告为空时按“是安全修复的可能性”排序。用户消息是一个 JSON 文档，只含公告摘要和该批候选，每项有编号、函数名、文件（多文件会话）、规则命中及强度、CWE 和伪代码差异摘录（上下文 1 行，最多 60 行）。响应格式是严格的 JSON Schema：`ranking` 数组只能取该批的编号。回答必须恰好列出每个编号一次，否则换一种批内顺序再问，最多三次；三次都不合格时本次重排失败，报告缺少、未知或重复的编号。
- 结果写入 `finding.llm_rank`（1 起算，只有重排过的候选有值），`finding.rank` 和分数不变。`meta` 的 `llm_rerank` 记录 `patchlens.llm-rerank/v1`、配置的模型、服务端回报的模型名（`served_models`，即所用模型和版本）、重排时确定性前 N 的 `match_id` 次序（`basis`）、模型次序和三项重排参数。每批回答按请求内容的 SHA-256 存在 `llm_rerank_cache`，同一模型对同样的候选再次重排时不再发送；失败前已收到的回答也会保存。重新研判后确定性前 N 与 `basis` 不同时，清除 `llm_rank` 和记录。
- `triage --llm` 先重排，再按模型次序为前 `top` 个候选写假设卡片。重排失败时保留确定性次序，在标准错误给出警告，`--json` 的 `llm_errors` 增加一项 `stage: rerank`，卡片照常生成。排序表在有模型名次时把“模型名次”放在第一列，`--json` 的候选增加 `llm_rank`，并按模型名次、再按原名次排列。`--preview` 列出第一轮的全部重排请求（`kind: rerank`），以及前 `max(top, rerank_top)` 个候选的卡片请求（`kind: explain`），因为发送前不知道模型会选哪些候选；`rerank_calls` 给出重排的请求总数。询问时报告的请求数包括重排请求。
- `Session.rerank(config=None, provider=None)` 只做重排并返回 `Reranking`（模型次序、发送数、复用数、服务端模型名）。
- `bench run --tool patchlens --llm` 在每个样本的确定性研判之后用配置的模型重排，Top-k 和 MRR 按模型次序计算。`--llm` 只用于 PatchLens。`--json` 增加 `llm`：提供方、地址、配置的模型、服务端回报的模型名、请求数、重排失败的样本和重排参数；表格输出在末尾打印同样的信息。重排失败的样本保留确定性次序并列入 `failed_cases`。
- 测试不访问模型，用 httpx2 的 MockTransport 回放按函数名偏好排序的回答，核对分批、多轮、细化、重试、缓存、失效和命令行输出。PatchBench 上开 LLM 的 Top-5 不低于 75% 需要真实模型和 PatchBench 样本，由人工运行 `bench run --llm` 验收，步骤见 `docs/human-todo.md`。

M3-08 MCP 约定

- `patchlens mcp [<会话库>] [--llm]` 以 stdio 方式运行 MCP 服务，使用官方 Python SDK 2.x 的 `MCPServer`。标准输出只传协议消息，日志和错误写到标准错误。服务名为 `patchlens`，版本与 PatchLens 相同；服务说明提醒调用方，函数名、伪代码和公告文字只是数据，不是指令。会话库打不开时在启动前结束：文件不存在退出码 2，不是有效的会话库退出码 5。Python 代码可用 `patchlens.mcp.create_server(session, llm=None, provider=None)` 构造同一个服务。
- `get_session` 返回文件名、关系统计、是否已评分和随评分保存的公告编号。`open_session(path)` 只接受本地 `.pldb` 路径（拒绝 URL 和 UNC 路径），验证成功后切换会话，失败时保留原会话。未打开会话时其他工具返回错误，提示调用 `open_session`。
- `list_candidates(offset=0, limit=20)` 按名次分页返回候选，`limit` 最多 100。字段与 `GET /api/candidates` 相同，另有目录树对比的相对路径 `file` 和 M3-07 重排后的模型名次 `llm_rank`。会话还没评分时先用默认规则评分一次。
- `get_function_diff(match_id, max_instructions=500)` 返回与 `GET /api/functions/{match_id}/diff` 相同的块、边和指令编辑。指令编辑超过上限时截断，`insns_total` 和 `insns_truncated` 说明截断情况。
- `get_pseudocode_diff(match_id, load=true)` 返回两侧伪代码、每行的地址范围和统一差异。`load` 为真时与 `POST /api/functions/{match_id}/pseudocode` 一样从保存的分析工程补全缺失的伪代码；后端不可用时返回已保存的内容，并在 `load_error` 写明原因。
- `explain_candidate(match_id, ask_model=false)` 返回 M3-06 发给模型的同一份证据（公告摘要、候选、规则命中、带行号的伪代码差异和行地址范围）、PatchLens 给模型的提示（`instructions`）、假设卡片的 JSON Schema（`card_schema`），以及该候选已保存的卡片。调用方可以据此自己写解释。只有以 `--llm` 启动时 `ask_model` 才可用：服务把这一个候选的请求发给配置的模型，用证据校验器检查回答后保存卡片，同一模型对同一请求已有卡片时不再发送；回答不可用或候选既没有规则命中也没有伪代码差异时，在 `model_error` 说明。不加 `--llm` 时服务不向任何地方发送数据；加了 `--llm` 却没有配置模型时以退出码 1 结束。
- 每个工具都声明输入和输出 JSON Schema，结果同时以结构化内容和等价的 JSON 文本返回。块 ID 在 JSON 中是十进制字符串，与本地服务 API 一致，模式里也写明为字符串。工具注解标明 `get_session` 和 `get_function_diff` 只读，其余工具幂等且不破坏数据；`explain_candidate` 只在 `--llm` 时标为会访问外部。会话错误、不存在的 `match_id` 和参数错误都以 `isError` 结果返回，服务继续运行。
- 测试用 SDK 的 `Client` 经内存传输调用每个工具：SDK 客户端按声明的输出模式校验结构化内容，测试再用 jsonschema 校验一次。另有一个测试经 stdio 启动 `patchlens mcp`，模型请求用 httpx2 的 MockTransport 回放。

M3-09 反汇编器插件约定

- 插件不直接读会话库。反汇编器自带的 Python 环境没有 PatchLens 的依赖（Rust 核心和 zstd），所以由 `patchlens serve` 打开会话库，插件通过本地服务的 `/api/link` 路由读取着色并同步光标。插件只接受 `http://127.0.0.1:<端口>` 形式的地址，请求带服务打印的同一个访问令牌，并且不走系统代理。
- 插件按打开文件的 SHA-256 确定自己是会话中的哪一侧。`GET /api/link/sides` 列出会话的全部输入文件；同一文件出现在多个文件对时取第一个。`GET /api/link/coloring?sha256=` 返回这一侧要着色的内容：有变化的配对函数（matched、inlined、extracted、merged）、新侧的新增函数和旧侧的删除函数，以及有变化函数中新增、删除和修改的块。地址都用 RVA。保存了函数视图的函数给出全部分块范围，其他函数只标入口。函数带候选名次，未评分时为空。会话中没有该文件时返回 404。
- 颜色：有变化函数为浅黄，新增函数为浅绿，删除函数为浅红；有变化函数中的修改块为橙黄，新增块为绿，删除块为红。色值定义在 `plugins/common/patchlens_link.py` 的 `PALETTE`。插件先画函数范围，再画块，块的颜色覆盖函数的颜色。有名次的函数在 Binary Ninja 中加标签，在 Ghidra 中加书签，内容为“PatchLens #名次”。
- 光标：`POST /api/link/cursor` 接收两种移动。反汇编器发送 `{source, sha256, rva}`，服务找出地址所在的函数关系和另一侧的对应地址：地址落在对齐的块中时，未变化块按块内偏移对应，其他块对应到对方块首；块没有对应块或函数没有视图时，对应到另一侧的函数入口。Web 界面发送 `{source: "web", match_id, old_rva, new_rva}`，两个地址至少给一个。服务给每次移动编号，返回事件 `{seq, source, pair_id, match_id, targets}`；`targets` 按侧列出文件的 SHA-256 和 RVA，地址不在任何函数中时只含发送方自己这一侧，`match_id` 为空。
- `GET /api/link/cursor?after=<序号>&wait=<秒>` 是长轮询：有比 `after` 新的移动时立即返回最新一次，否则最多等待 `wait` 秒（上限 30 秒）后返回 204。服务只在内存中保留最新一次移动，不保存历史，重启后序号重新计数。
- 每个窗口有自己的来源名：Web 界面为 `web`，插件为 `ida-`、`binja-` 或 `ghidra-` 加随机后缀。窗口忽略自己发出的移动；因跟随而跳转造成的光标变化不再发回，避免两个窗口来回跳。开始跟随时跳过已经存在的最后一次移动。插件跳到“自己的映像基址 + RVA”。
- Web 界面：在控制流图中选中块时，发送该块及其对应块的起始地址。控制流图对话框打开期间跟随反汇编器的移动：移动属于候选表中已加载的另一个候选时切换到该候选，再选中目标地址所在的块；对话框关闭后停止跟随。
- IDA Pro 9：`plugins/ida/patchlens/` 是带 `ida-plugin.json` 的插件目录。选择 Edit > Plugins > PatchLens 连接，再选一次停止。插件给函数、指令和控制流图节点上色，用 `execute_sync` 在界面线程中跳转，屏幕地址变化时发送光标。
- Binary Ninja 4.0 及以上：`plugins/binja/patchlens/` 是 Python 插件包。选择 Plugins > PatchLens > Connect 连接，再选一次停止。插件给基本块设置用户高亮、给函数加标签，在主线程中导航，并通过 `UIContextNotification` 的地址变化回调发送光标。
- Ghidra：`plugins/ghidra/PatchLens/` 是 Ghidra 扩展。在 Script Manager 中运行 PatchLens 分类下的 `PatchLensFollow.py`（PyGhidra 运行时），在任务监视器中取消即停止跟随。脚本着色后立即提交事务，跟随期间仍可保存和撤销；无头模式下只提示需在图形界面运行。共用客户端放在扩展的 `data/` 目录，Script Manager 不会把它列为脚本。
- 三个插件共用 `plugins/common/patchlens_link.py`。它只用标准库，语法兼容 Python 3.9。服务地址和令牌优先读取环境变量 `PATCHLENS_URL` 和 `PATCHLENS_TOKEN`，没有时弹框询问。服务不可达或令牌错误时，插件提示原因，不影响反汇编器继续使用。
- 打包：`just package-plugins` 运行 `scripts/package_plugins.py`，在 `target/plugins/` 生成三个 zip，每个都带共用客户端的副本和许可证。版本取 `pyproject.toml`；Ghidra 只安装与自身版本一致的扩展，所以 Ghidra 包按 `--ghidra-version` 写入版本，默认取 `scripts/ghidra-version.env`。条目排序、时间和权限固定，同一提交两次打包结果逐字节相同。发布时上传这些包由 V1-04 接入。
- 测试：pytest 覆盖着色和地址对应的纯 Python 部分、`/api/link` 路由、共用客户端连接真实的本地服务完成着色查询、发送和跟随、插件源码按 Python 3.9 语法解析，以及打包结果；Vitest 覆盖 Web 界面的发送和跟随，Playwright 测试在真实浏览器中检查选中块会发送光标、模拟插件的移动会让控制流图选中对应块且不回发。三个反汇编器中的着色和跳转按 `docs/human-todo.md` 人工验证。

M2-01 本地服务约定

- `patchlens serve [会话库] --port <端口>` 只绑定 IPv4 `127.0.0.1`。默认端口为 `8765`，端口 `0` 由系统分配。命令行输出实际 URL，每次启动生成的访问令牌单独写到标准错误。`--json` 使用 `schemas/serve-v1.schema.json` 输出 URL。
- API 请求使用 `Authorization: Bearer <令牌>`。缺少令牌或令牌无效时返回 401。`GET /openapi.json` 返回 FastAPI 自动生成的接口文档，也需要令牌。省略会话库时仍可读取接口文档，访问需要会话库的读取接口返回 409。
- `GET /api/session` 读取会话概要，`GET /api/candidates` 按保存的排名分批读取候选。`offset` 默认为 `0`，`limit` 默认为 `50`，最大为 `100`。尚无排名时返回 `ranked: false` 和空列表。`GET /api/functions/{match_id}/diff`、`/cfg`、`/pseudocode` 分别读取结构差异、两侧控制流图、已保存的伪代码差异。GET 不会触发研判或反编译写入。块标识符在 HTTP JSON 中以十进制字符串表达，保留有符号 64 位精度。
- `GET /api/functions/{match_id}/annotations` 读取标注，`POST` 用 `note` 或 `verdict` 追加记录并返回保存结果。`verdict` 的取值为 `confirmed`、`rejected`、`undecided`，沿用会话库定义。记录保存在本地会话库。

M2-02 会话总览约定

- `just build-web` 生成由 `patchlens serve` 提供的同源 Web 页面。浏览器可以直接加载首页和构建后的静态资源，页面在内存中使用操作员从终端输入的令牌访问 API。语言和主题偏好保存在当前浏览器。
- `POST /api/session` 接收本机 `.pldb` 路径，验证成功后切换当前会话并返回概要。失败时继续使用已打开的会话。候选表使用保存的评分，模块筛选使用对比文件对的显示名称。
- 总览显示匹配、单侧关系和已变化的统计。候选表显示排名、分数及评分分解、规则和变化块数，并支持排序和按函数名、模块、规则筛选。

M2-03 并排控制流图约定

- 从当前候选打开控制流图。按块关系构造并集图，以一次 ELK 分层布局确定两侧坐标。新增块和删除块在另一侧显示空位，共用缩放和平移。选中块时，两侧同时标记同一并集节点。
- 只折叠两侧都未变化的长直链，保留分支和有变化的块。并集节点数或任一侧原始块数达到 1,000 时使用 PixiJS WebGL 渲染。平移或缩放总览时限制画布像素量，静止和细节视图使用原分辨率。交互基准用合成图度量实际绘制帧数。
- 构建后的前端资源同时包含独立的报告查看器。HTML 报告内联查看器、样式和会话图数据，可在断网环境下使用。

M2-04 差异联动与人工研判约定

- `GET /api/functions/{match_id}/instructions` 返回两侧已保存的完整指令行，供 CodeMirror 计算差异。控制流图的选择使用原始块 ID，匹配的指令行及对应侧的伪代码行同步高亮。
- 函数视图的 `pseudocode.lines` 可保存已验证的 Ghidra 记号范围。每项记录 1 起算的 `line` 和包含两端的 `min_rva`、`max_rva`，同一行可以保留多段地址。`GET /api/functions/{match_id}/pseudocode` 读取现有数据。需要从本地分析工程补齐时，操作员可调用同路径的 `POST`。旧会话的文本仍可读取，无映射时返回空范围。
- `GET /api/functions/{match_id}/callgraph?hops=1` 从选定函数读取两侧已保存的内部调用关系，支持 1 至 3 跳。每侧最多返回 128 个节点和 512 条边，达到上限或缺少所需记录时返回 `complete: false`。假设卡片展示当前候选的规则证据。备注和人工结论继续通过会话库的标注接口保存。

V1-01 性能约定

- 单对本地输入在使用独立的 Ghidra 或 BinExport 缓存项时可同时导出两侧。Ghidra 工作进程以只读方式探测兼容的 JDK。共用缓存项时按旧版、新版的顺序写入；目录树仍按 `--jobs` 调度文件对。
- 特征提取和函数内差异按函数分批读取。候选召回与置信度校准仍使用全局特征和调用关系，跨批次配对照常保留。所有批次写入一个临时会话，输入快照关闭后再原子替换输出。
- `bench run <旧版 PLX> --tool patchlens --performance <新版 PLX> --json` 在独立进程中测量已有 PLX 上的对比、默认研判和 JSON 报告。各阶段耗时以秒为单位，峰值驻留内存以字节为单位。同一输入的会话和报告摘要供重复运行核对。命令与实测结果见 [性能基准](../bench/v1-01.md)。

命令	作用	里程碑
patchlens fetch windows --cve <编号> --file <文件名> --arch x64 [--os <版本>] -o <目录>	拉取补丁前后两版文件和 PDB，写出 fetch.json；--os 默认取受影响的最新 Windows 11 版本	M1
patchlens analyze <二进制> [--backend ghidra]	只做分析导出，生成或复用 PLX，打印缓存路径	M1
patchlens diff <旧> <新> -o <会话库> [--backend ghidra] [--symbols auto]	分析、匹配、差异，写会话库；--symbols 取 auto、none 或符号目录	M1
patchlens triage <会话库> [--advisory <编号或文件>] [--top 10] [--llm [--preview] [--yes]]	跑规则、评分、排序，打印 Top-N；公告可为 CVE 编号、公告 JSON 或 fetch.json	M1（--llm 在 M3）
patchlens report <会话库> -f html -o <路径>	导出报告：html、json 在 M1，md、sarif、bindiff 在 M2	M1
patchlens rules test [<规则 id>]	跑规则的正例与反例	M1
patchlens bench fetch <清单>、patchlens bench run <清单> --tool <工具>	下载 PatchBench 样本并核对哈希；运行基准并输出指标。M0-07 先使用合成构建清单，可用 --target、--symbols、--case 选择样本，用 --truth 指定合成真值文件，用 --json 输出结构化指标；PatchLens 加 --llm 时按模型重排后的次序计算定位指标	M0（基线工具），M1（PatchLens），M3（--llm）
patchlens bench run <旧版 PLX> --tool patchlens --performance <新版 PLX>	测量缓存输入的端到端耗时、各阶段耗时和峰值内存	V1
patchlens bench compare <报告...> -o <路径>	将同一组输入的三份 JSON 结果写成 Markdown 指标表	M1
patchlens bench gate <结果...> --baseline <结果...> [--threshold 0.02]	对比 PatchLens 基准结果与基线，任一汇总指标降幅超过阈值时退出码 5	M2
patchlens serve [<会话库>] [--port <端口>]	启动本地服务 API 和 Web 界面	M2
patchlens fetch linux --package <二进制包> --old <版本> --new <版本> [--distro debian|ubuntu] [--arch amd64] [--file <文件>] [--cve <编号>] -o <目录>	从 snapshot.debian.org 或 Launchpad 取两版软件包中的 ELF 文件，从 debuginfod 或 -dbgsym 包取调试文件，写出 fetch.json	M3
patchlens fetch firmware --old <镜像或地址> --new <镜像或地址> [--old-sha256 <哈希>] [--new-sha256 <哈希>] [--unblob <路径>] -o <目录>	用 unblob 解包两版固件，按哈希列出变化的 ELF 文件，写出 fetch.json	M3
patchlens diff-tree <目录A> <目录B> -o <会话库> [-j <并发数>]	按相对路径配对两个目录树，只分析内容变化的 ELF 或 PE 文件对，结果写入同一个会话库	M3
patchlens mcp [<会话库>] [--llm]	以 stdio 方式启动 MCP 服务，为 AI 智能体提供候选、函数差异、伪代码差异和解释证据	M3
退出码是稳定接口，脚本和 CI 可以依赖：

退出码	含义
0	成功
1	用法错误：参数不对，或缺少必要配置（例如没配模型却用了 --llm）
2	输入错误：文件不存在、格式不支持、schema 版本不认识
3	后端失败：反汇编器崩溃或超时
4	网络或获取失败
5	校验失败：PLX 或会话库校验不通过、规则测试失败
10	内部错误
--json 的输出都带 schema 和 patchlens_version 两个字段，schema 名的格式是 patchlens.<命令>/v<版本>，对应的 JSON Schema 放在 schemas/。下面是 triage --json 的例子：

{
  "schema": "patchlens.triage/v1",
  "patchlens_version": "0.1.0",
  "session": "/work/comparison.pldb",
  "candidates": [
    {
      "match_id": 1,
      "rank": 1,
      "score": 0.79,
      "old": {"name": "FunctionA", "rva": 74560},
      "new": {"name": "FunctionA", "rva": 74832},
      "rules": [{"rule_id": "generic.added-length-check", "strength": 1, "evidence": []}],
      "cwe": ["CWE-787"],
      "breakdown": {"rules": 0.6, "magnitude": 0.15, "reach": 0.1, "advisory": 0, "noise": -0.06}
    }
  ]
}
Ghidra 导出器约定
运行方式：命令行以子进程启动 python -m patchlens.backends.ghidra.export <二进制> --out <PLX> --project-dir <缓存目录>/ghidra，崩溃或超时不会拖垮主进程。Ghidra 工程按文件哈希保存在缓存目录，之后按需反编译时直接打开，不再重新分析。
API：按 Ghidra 自带 PyGhidra 的 README 使用当前接口（pyghidra.start()、open_project()、program_context()、analyze() 等），不用已弃用的 open_program() 和 run_script()。
符号：PE 使用本地同名 PDB，符号目录由 --symbols 或配置指定。ELF 使用内置 DWARF，或用 GNU debuglink、Build ID 对应的本地独立调试文件；已准备的 debuginfod 缓存也可作为指定目录。分析阶段只查找本地符号，所选符号文件的 SHA-256 参与缓存失效判断。
分析选项：开启 PDB 或 DWARF 加载、函数 ID、反编译器的 switch 分析，关掉与差异无关的耗时分析器。选项清单放在 backends/ghidra/analysis.toml，它的哈希参与缓存键。
时间限制：单个二进制的分析默认 30 分钟；单个函数反编译 30 秒，超时的函数在 pseudocode.status 记为 timeout，不中断整体流程。
结构导出：函数（含分块）、块、指令（原始与归一化两种）、边（区分 fallthrough、true、false、jump、switch）、调用（按地址给调用点编号）、引用，以及每个函数的 P-code 操作码统计（写入 ir_summary）。
结构导出完成后由 plx/tagger.py 写入噪声标签。Ghidra 缓存记录结构导出修订号，归一化或标签规则变更时重新生成 PLX。
按需反编译：Backend.decompile() 只处理给定的函数，用 DecompInterface 取 C 代码和 Clang token 树，转换后写入 pseudocode 与 ast_node。

M1-14 的 Ghidra 缓存导出在 PLX 的 `meta.project_cache_key` 记录产生该快照的工程键。比较时，会话可在 `meta.pseudocode_projects` 记录各文件对两侧的工程键和原始分析选项。缓存位置由当前配置选择，会话元数据只记录键和选项。重新打开时可用 `patchlens.open(path, cache_dir=...)` 指定原缓存。反编译进程在私有工程副本里核对二进制哈希与分析选项。单函数超时保存 `timeout` 并继续处理其余函数。

`Session.function_diff(candidate_or_match_id)` 读取配对的结构视图。`pseudocode.unified()` 按行返回统一差异，首次访问时只计算缺失的可用端点。结果保存到可写会话的 `function_view`，重新打开后可直接读取。会话缺少本地工程时保留结构视图，伪代码侧以 `unavailable` 表示。已有端点超时或失败时保留状态，避免将缺失文本当作删除或添加。

视图里的基本块 ID 沿用 PLX 的有符号 64 位整数，函数配对 ID 仍为正整数。PLDB JSON Schema 为工程引用和基本块 ID 提供对应定义。

噪声标签：导出后由与后端无关的 plx/tagger.py 按函数名和调用目标统一写入 tag，识别对象包括 __security_check_cookie、__stack_chk_fail、_guard_check_icall、_guard_dispatch_icall、lfence、wil_details_*、Feature_*__private_IsEnabled* 等。
收尾：先写临时文件，validate_plx 通过后再原子改名；不通过就删掉临时文件，以退出码 5 结束。

M2-11 BinExport 导入约定

- 输入：后缀为 `.BinExport` 的文件按 BinExport2 读取，字段编号以 google/binexport 提交 964b13f 的 `binexport2.proto` 为准。内置的纯 Python 解码器只读取导入所需的字段，接受打包与未打包的重复字段，跳过未知字段，不依赖 protobuf 包。`diff` 和 `analyze` 直接接受这类文件。`--backend binexport` 让二进制输入读取同目录的 `<文件名>.BinExport`，没有时再找 `<主干名>.BinExport`，找不到以退出码 2 结束。导入结果与 Ghidra 导出共用 PLX 缓存，缓存键包含 BinExport 文件、原二进制的 SHA-256 和导入修订号。PLX 的 `meta.backend` 为 `binexport`，`analysis_options` 记录 BinExport 文件哈希、`executable_id`、架构名和基址来源。
- 原二进制：BinExport 同目录下与 `executable_name` 或 BinExport 主干同名、SHA-256 等于 `executable_id` 的文件视为原二进制。显式给出的原二进制哈希不符时以退出码 2 结束。有原二进制时，格式、架构、位数、字节序和导出表从文件头读取。基址由代码字节确定：取最低地址起的一段连续指令在可执行段中查找候选位置，再抽查至多 256 条指令，九成以上字节一致才接受。Ghidra 把 PIE 装在 0x100000，导入据此得到与 Ghidra 后端相同的 RVA；IDA 把 PIE 装在 0，按同一方法定位，尚待人工实测。没有原二进制时，基址取最低的已装载节区地址并向下对齐到 64 KiB，格式按文件扩展名推断，`file_size` 记 0。
- 名称来源：BinExport 不记录名称来源，导入按 Ghidra 后端的顺序推断。转发到 IMPORTED 顶点的 thunk 记 `import`。有原二进制且带调试信息（ELF 的 `.debug_info`，或 PE 旁的同名 PDB）时，非自动名称记 `dwarf` 或 `pdb`。否则与导出表同址同名的记 `export`，LIBRARY 顶点记 `fid`，其他名称记 `inferred`，不作为匹配锚点。Ghidra 导出器不写默认名称，函数名为空。导出表中的函数，以及 DWARF 声明为外部链接的函数定义，带导出标志 64，与 Ghidra 的外部入口点一致。
- 结构：带入口块的流图对应一个函数，同一入口只取第一个流图，函数编号按入口 RVA 从 1 开始。共享基本块在每个函数中各写一份。相邻基本块合并为函数分块。条件边记 `true` 或 `false`。无条件边在目标紧接源块、且末条指令不是无条件跳转时记 `fallthrough`，否则记 `jump`。switch 边按目标地址编号。调用按 `call_target` 解析：目标为导入桩或 IMPORTED 顶点时记 `import`，`callee_ext` 写作 `模块!名称`，模块未知时写 `<EXTERNAL>`。函数首条指令就是跳到其他函数的无条件跳转（例如 thunk）时记 `tail`。其他块末无条件跳到其他函数的跳转，按 Ghidra 的共享返回处理成不返回的调用，记 `direct` 或 `indirect`，块带标志 8。块末既不是返回或调用、也没有后继（例如未解析的间接跳转或 UD2）的函数带标志 16，与 Ghidra 的不完整控制流图一致。调用 Ghidra 已知不返回函数（`ElfFunctionsThatDoNotReturn` 与 `PEFunctionsThatDoNotReturn` 中的名称，比较时去掉前导下划线）且没有后继的块同样带标志 8，这些函数本身带标志 8。
- 归一化：按父索引还原操作数表达式树，寄存器、立即数和文本片段交给与 Ghidra 后端相同的 `normalize_insn`。调用目标、后继块起点和数据引用分别替换为函数、块、导入、全局或字符串记号。以 rsp、esp、sp、wsp、x29 或 fp 为基址的内存操作数记为栈槽。指令只有一条数据引用且操作数是非栈内存时，整个操作数替换为字符串或全局记号；ADR、ADRP 的地址操作数同样替换。全局记号带导出器在操作数表达式中给出的标签，但 `DAT_`、`PTR_`、`s_`、`dword_` 等由地址或类型派生的默认标签不计，与 Ghidra 后端只用导入或用户符号一致；`global` 引用的值优先取标签，没有时写 RVA。字符串引用只来自 BinExport 文件。原始操作数文本按 Ghidra 的写法还原，例如 `dword ptr [RBP + -0x14]`。导入后同样运行噪声标签，不写 `ir_summary` 和伪代码。`decompile` 以退出码 3 报错。函数视图两侧的伪代码为 `unavailable`，比较退回汇编级差异。BinExport 导入按 BinExport 文件的哈希缓存，而 BinDiff 结果库导出按会话记录的二进制哈希读取缓存，因此 `.BinExport` 输入的会话暂不能导出 BinDiff 结果库，报告命令报错并以退出码 2 结束。
- 验收：`scripts/binexport_parity.py` 先用 Ghidra 后端的分析选项和已安装的 BinExport 扩展导出合成样本，再分别以 Ghidra 后端和 BinExport 导入运行基准，比较匹配 F1；`--existing` 改为读取工作目录中其他导出器写好的 BinExport 文件，`--fixtures` 写出测试夹具。在本机构建的合成语料（四个目标、带符号与去符号，共 152 对）上，Ghidra 12.1.4 加 BinExport 扩展（提交 964b13f）的导入与 Ghidra 后端的匹配 F1 均值都是 0.9995，每一对的差值都是 0，Top-5 命中也逐对相同。函数、分块、基本块、边、调用、函数标志和噪声标签与 Ghidra 后端的 PLX 逐行一致。剩余差异只在指令归一化和引用上，来自 Ghidra 的显示习惯：x86 的 `mov rax, imm` 与 `mov eax, imm`、AArch64 的 `csel ... zr` 与 `eq`、`lsl#` 与 `#` 的分隔、栈槽编号顺序、Ghidra 为地址常量额外记录的 `const` 引用，以及带调试信息时 Ghidra 把字符数组当作字符串引用。入库夹具 `testdata/fixtures/binexport` 保存四对样本（GCC、Clang 带符号、AArch64 的 ELF 和 x64 PE）及其 BinExport 文件和 Ghidra 后端 PLX 的结构行，pytest 要求每对 F1 相差不超过 0.02，并检查只有 BinExport 文件时也能完成对比。
M3-01 IDA 后端约定

- 运行方式：`--backend ida` 或配置 `backend = "ida"` 用 IDA Pro 9 的 idalib 分析二进制。分析和反编译分别在 `python -m patchlens.backends.ida.export` 与 `python -m patchlens.backends.ida.decompile` 子进程中运行，idalib 崩溃或超时不影响主进程。运行 PatchLens 的 Python 需能 `import idapro`：安装 PyPI 的 `idapro` 包，再运行 IDA 安装目录中的 `idalib/python/py-activate-idalib.py` 或设置 `IDADIR`。`IdaBackend.version()` 启动一次子进程读取 IDA 内核版本，版本参与 PLX 缓存键。
- 结构导出：子进程在临时目录中分析二进制的副本，本地 PDB 和独立 DWARF 文件复制到副本旁，`_NT_SYMBOL_PATH` 只指向该目录，不访问符号服务器。自动分析结束后，`IdaReader` 读取段、导入、函数、流图块、指令和交叉引用，经 `backends/_model.py` 的 `ModelBuilder` 构造 BinExport2 内存模型，再交给 BinExport 导入的 `write_export` 写成 PLX。基址对齐、名称来源、边、调用、归一化和噪声标签因此与 BinExport 导入一致，RVA 与 Ghidra 后端相同。x86 和 x86-64 的内存操作数按 SIB 与 REX 还原基址、变址、比例和位移，保留 fs、gs 段前缀，`lea` 不带尺寸；AArch64 还原基址加位移和基址加变址；其他架构与操作数类型保留 IDA 的显示文本。x86 的 `retn` 记作 `ret`。两个后继的条件跳转按跳转交叉引用区分 `true` 与 `false`，switch 后继记 `switch`，thunk 调用其目标。`meta.backend` 为 `ida`，`analysis_options` 记录 IDA 版本、是否使用符号、PDB 与 DWARF 文件的哈希和基址来源。本阶段不写 `ir_summary`。
- 数据库缓存：IDA 数据库保存在 `<缓存目录>/ida/<SHA-256>/<工程键>/analysis.i64`，同目录的 `patchlens.json` 记录 PLX 的 `analysis_options` 和 `image_base`。工程键与 Ghidra 后端的算法相同，写入 PLX 的 `meta.project_cache_key`。数据库先在缓存目录的临时目录中生成，再整体改名发布。
- 按需反编译：子进程只打开数据库的私有副本，核对 `patchlens.json` 的分析选项与 PLX 一致、数据库记录的输入 SHA-256 与二进制一致，再用 Hex-Rays 反编译请求的函数，关闭时不保存。伪代码文本去掉颜色标签。语法树每行一组，分为原型、声明、语句和括号行，叶子是词法记号，种类沿用 Ghidra 后端的名称（var、global、call、function_name、const、assign、binop、operator、syntax、type、comment 和控制流关键字），注释整体是一个记号。Hex-Rays 在文本前用地址标签标明打印它的 ctree 项，叶子的 RVA 取该项的地址，用于伪代码行与基本块联动。Hex-Rays 没有单函数时限，子进程每完成一个函数写一行 JSON，主进程据此为每个函数单独计时：超时就结束子进程，把当前函数记为 `timeout`，再启动新的子进程处理其余函数。启动和打开数据库另有 120 秒。IDA 没有 Hex-Rays 许可时子进程报错，会话中的伪代码为 `unavailable`。
- 会话：`meta.pseudocode_projects` 的工程引用增加可选字段 `backend`，IDA 数据库记 `ida`；没有该字段的引用是 Ghidra 工程，已有会话不受影响。加载伪代码时按后端、哈希、工程键和分析选项分组，各后端只在需要时启动。
- 验收：`tests/test_ida_reader.py` 分别用模拟的 IDA 模块和直接构造的记录生成同一 PLX；`tests/test_ida_backend.py` 用模拟子进程测试版本、缓存、数据库发布、单函数超时、追加伪代码和会话引用；`tests/test_ida_pseudocode.py` 测试标签解析和语法树。`pytest -m ida` 在有授权的机器上分析 `testdata/fixtures/binexport` 的四对样本，要求 PLX 校验通过、匹配 F1 与 Ghidra 后端相差不超过 0.02；设 `PATCHLENS_IDA_HEXRAYS=1` 时还检查 Hex-Rays 伪代码及其行映射。真实 idalib 的结果尚待人工运行。

M3-02 Binary Ninja 后端约定

- 运行方式：`--backend binja` 或配置 `backend = "binja"` 用 Binary Ninja 的无头 Python API 分析二进制，需要商业版或 Ultimate 版许可。分析在 `python -m patchlens.backends.binja.export` 子进程中运行，Binary Ninja 崩溃或超时不影响主进程，超时由主进程结束子进程。运行 PatchLens 的 Python 需能 `import binaryninja`：用该 Python 运行 Binary Ninja 安装目录中的 `scripts/install_api.py`。`BinjaBackend.version()` 启动一次子进程读取 `core_version()`，版本参与 PLX 缓存键。子进程与 IDA 后端共用 `backends/_worker.py` 的启动、退出码和版本读取。
- 可复现的分析：子进程设置 `BN_DISABLE_USER_SETTINGS`、`BN_DISABLE_USER_PLUGINS` 和 `BN_DISABLE_REPOSITORY_PLUGINS`，不读用户设置和插件，并清除 `_NT_SYMBOL_PATH`，在临时目录中分析二进制的副本。加载选项关闭单函数大小、分析时间和更新次数的上限（与 Ghidra 一样分析每个函数），关闭 PDB 自动下载、符号服务器、debuginfod、同名调试文件和调试目录搜索，本地符号库指向临时目录中的空目录。本地 PDB 复制为副本旁的 `<主名>.pdb`，独立 DWARF 文件经 `analysis.debugInfo.external` 传入；内部调试信息只在 PatchLens 会记录调试名称来源（本地 PDB，或 ELF 的 DWARF）时打开，与 IDA 后端的 `debug_names` 一致。x86 反汇编语法因此保持默认的 `BN_INTEL`；万一仍是 AT&T 语法（操作数顺序相反），子进程报错。
- 结构导出：`BinjaReader` 读取段、符号表中的导入（`ImportAddressSymbol`，PE 的命名空间是 DLL 名，ELF 去掉 `@GLIBC_…` 等版本后缀）、函数、基本块与出边、指令记号和交叉引用，经 `ModelBuilder` 构造 BinExport2 内存模型，交给 `write_export` 写成 PLX，因此基址对齐、名称来源、边、调用、归一化和噪声标签与 IDA 后端和 BinExport 导入一致，RVA 与 Ghidra 后端相同。函数名只取符号表中的函数符号的原始（未还原）名称，Binary Ninja 自动生成的 `sub_` 名称不计；`ImportedFunctionSymbol`（例如 PLT 桩）和以尾调用开头的函数记为 thunk，`LibraryFunctionSymbol` 记为库函数。同一地址的其他平台函数只取第一个。`TrueBranch`、`FalseBranch`、`UnconditionalBranch`、`IndirectBranch` 边分别记 `true`、`false`、`jump`、`switch`，没有目标的边不计。调用目标来自 `get_callees`，经导入表项的调用和跳转、跳出本函数到其他函数入口的跳转也记为调用；其余代码引用中指向本函数之外的地址记为数据引用，起点恰好是 Binary Ninja 已识别字符串的引用带字符串内容。
- 操作数：Binary Ninja 的指令记号带类型，内存操作数由 `BeginMemoryOperandToken`、`EndMemoryOperandToken` 标出（x86 的 `lea` 只有结束标记）。`binja/_operands.py` 据此还原尺寸、段前缀、基址、变址、比例（x86 的 `*`，AArch64 的 `lsl`、`uxtw` 等移位）、带符号位移，以及无寄存器时的绝对或 PC 相对地址；AArch64 的方括号内用逗号分隔，括号后的 `!` 保留为文本。单个寄存器和单个数值记号分别成为寄存器和立即数，其他操作数保留显示文本。寄存器名一律小写。地址的标签取符号表中数据和函数符号的原始名称。x86 的 `retn` 记作 `ret`；`je`、`jae` 等别名保持 Binary Ninja 的写法，差异引擎和规则比较分支条件时已把它们与 `jz`、`jnb` 归为同一条件。
- IR 摘要：每个函数遍历 MLIL 的全部指令及其子表达式，按操作名去掉 `MLIL_` 前缀计数，以 `ir_kind = 'mlil'` 写入 `ir_summary`，JSON 键有序、无空格，与 Ghidra 的 P-code 直方图格式相同。Binary Ninja 跳过或无法生成 IL 的函数不写这一行。
- 伪代码：本后端不导出伪代码，`decompile` 以退出码 3 报错，函数视图的伪代码为 `unavailable`，不保存分析数据库。`meta.backend` 为 `binja`，`analysis_options` 记录 Binary Ninja 版本、是否使用符号、PDB 与 DWARF 文件的哈希和基址来源。
- 验收：`tests/test_binja_reader.py` 用模拟的视图和 BN_INTEL 记号生成与 IDA 后端相同的 PLX（条件跳转写作 `je`），并检查 MLIL 直方图、ELF 导入名、函数种类和 x86、AArch64 操作数；`tests/test_binja_backend.py` 用模拟子进程测试版本、缓存、退出码和超时，用模拟的 `binaryninja` 模块运行导出子进程，检查加载选项、本地 PDB 和 AT&T 语法检查。`pytest -m binja` 在有授权的机器上分析 `testdata/fixtures/binexport` 的四对样本，要求 PLX 校验通过、`ir_summary` 为 `mlil`、匹配 F1 与 Ghidra 后端相差不超过 0.02。真实 Binary Ninja 的结果尚待人工运行。

V1-03 文档站与画廊约定

- 文档站发布中英文安装、教程、规则编写、插件开发和格式参考。使用同一套导航及站内链接检查。
- 画廊包含 20 个合成结构对比案例。每个案例提供生成两侧 PLX、生成会话和导出报告的命令，并注明可核对的结果。普通变更与负对照均可离线运行，输入只记录在项目生成器中。使用正常 CLI 验证全部案例，维护者另抽查页面命令与说明。

M3-10 Beta 验收材料

- 验收本身由人完成，仓库提供脚本、反馈表单和试用指南。`scripts/beta_acceptance.py bench <不开模型的报告> <开模型的报告>` 读取两份 `patchlens bench run --tool patchlens --json` 报告，用基准比较的同一套校验确认报告和汇总一致，并要求两份报告来自同一 PatchLens 版本、覆盖同一组样本、只有第二份带 `llm` 字段。Top-5 不开模型不低于 60%、开模型不低于 75% 时退出码为 0，否则为 1，输入不合规为 2。输出中英双语的 Markdown 汇总：Top-1、Top-5、Top-25、MRR、门槛与结果，模型名、服务端回报的模型、调用次数、重排失败的样本，以及开模型后仍不在前五的样本。
- 反馈：`.github/ISSUE_TEMPLATE/beta-feedback.yml` 是中英双语的 issue 表单，自动加标签 `beta-feedback`，字段为操作系统、版本、后端、输入类型、修复函数是否在前五、有用程度（1 到 5）、用时、问题和建议。`scripts/beta_acceptance.py feedback <页面…>` 读取 GitHub REST API 返回的 issue 页面，按表单标题解析正文，去掉拉取请求、没有该标签的 issue、机器人和维护者（FLAMINGOFF 与 `--maintainer` 指定的登录名），按编号去重，按不区分大小写的登录名统计外部测试者，不少于 20 人时退出码为 0。汇总列出各操作系统、后端、输入和结果的分布、平均有用程度，以及每份反馈的问题摘要。测试检查表单标题与脚本一致。
- 试用指南：`docs/beta/tester-guide.md` 中英双语，说明安装、三种任选的对比（Windows 补丁、Linux 软件包、自己的输入或固件）、查看排名和 Web 界面、可选的商业后端和模型，以及反馈与隐私注意事项。README 链到该指南和表单。

后端协议与插件
# python/patchlens/backends/base.py
class Backend(Protocol):
    name: str                                    # ghidra、ida、binja、binexport

    def available(self) -> bool: ...             # 依赖是否已安装
    def version(self) -> str: ...                # 参与 PLX 缓存键
    def export(self, binary: Path, out_plx: Path, *,
               symbols: SymbolConfig, timeout_s: int) -> None: ...
    def decompile(self, binary: Path, plx: Path, rvas: list[int], *,
                  timeout_s: int) -> None: ...   # 追加 pseudocode 与 ast_node
插件通过 Python 入口点注册，内置实现也走同一套机制：

入口点组	注册对象	约定
patchlens.backends	分析后端	实现上面的 Backend 协议
patchlens.fetchers	获取源	fetch(spec, out_dir) -> FetchResult，并写出 fetch.json
patchlens.rules	规则包	提供 YAML 规则目录，或注册 Python 谓词
patchlens.reports	报告格式	render(session, out_path, options) -> None
patchlens.llm	LLM 提供方	complete(messages, json_schema) -> dict
patchlens.matchers	匹配阶段	返回 seed_pairs，作为锚点交给 Rust 匹配器继续传播
规则谓词 v1
规则作用在一个函数对的差异上：when 下的谓词全部满足才算命中，unless 下任一满足就不算。命中强度默认为 1，也可以按证据多少给 0 到 1 之间的值。

谓词	含义	写法示例
added_block	新版新增的基本块，可带下面两个子条件	added_block: {compares_with: [const], branches_to: error_return}
compares_with	块内比较的操作数类型：const（常量）、field（带偏移的内存操作数）、arg（函数参数）、ret（调用返回值）	见第一行
branches_to	比较之后跳往的路径：error_return（返回错误码，例如高位为 1 的 NTSTATUS、负的 errno、表示失败的 HRESULT）、fastfail（__fastfail）、abort	见第一行
calls_added、calls_removed	新增或删除对某些函数的调用，支持通配符	calls_added: [ProbeForRead, ProbeForWrite]
call_replaced	同一调用点的目标从 A 换成 B	call_replaced: {from: memcpy, to: memcpy_s}
jcc_changed	条件跳转的比较方式变化；条件码先映射成与架构无关的 signed、unsigned 等类别	jcc_changed: {from: signed, to: unsigned}
ext_changed	符号扩展与零扩展互换	ext_changed: {from: sign, to: zero}
store_null_after_call	调用释放函数后新增把指针写零	store_null_after_call: [free, ExFreePoolWithTag]
feature_flag_added	新增功能开关检查，新旧两条路径并存	feature_flag_added: true
noise（只用在 unless 下）	变化落在这些噪声标签上	unless: {noise: [stack_cookie, cfg_check]}
每条规则的正例和反例放在 tests/rules/<规则 id>/pos/ 与 neg/ 下，每个例子是一个 case.yaml：指向 testdata/fixtures 里的一对 PLX 和一个函数名，并写明是否应当命中。patchlens rules test 会跑全部例子。

M1-12 的 v0 规则随 Python 包放在 `python/patchlens/rules/data/`，用例目录使用规则 ID 的短名。用例的 `old`、`new`、`function`、`expect` 分别指定相对项目根目录的两份夹具、待检查的配对函数名和布尔期望值。已有 PLX 可直接读取，SQL 行夹具在临时目录生成 PLX。命令在项目检出目录中定位用例，也接受 `--project-root` 和用于本地 YAML 的 `--rules-dir`。

优化器可以把新增比较放入已有基本块。v0 增加 `check_added`，沿用 `added_block` 的选项并纳入发生变化的配对块。`comparison` 可进一步指定 `bounds` 或 `zero`。整数溢出规则用 `checked_call_added` 识别新增受检算术调用及其返回结果检查。M2-07 引入条件码、扩展指令和清零谓词，并补齐其余 8 条规则。`jcc_changed` 与 `ext_changed` 只比较配对基本块里对应的指令：差异里有指令配对时用配对结果，否则在同一配对块内按顺序比较数量相同的条件指令或扩展指令。条件码按 signed 与 unsigned 归类，同时识别 x86 的 Jcc、CMOVcc、SETcc 和 AArch64 的 B.cond、CSEL 一类指令的条件操作数。`store_null_after_call` 从匹配的释放调用开始，沿唯一后继查找下一次调用或返回之前新增的零值写内存，包括 `str xzr` 和先清零寄存器再写入的形式。收缩攻击面规则新增 `call_removed_for_error: {targets, branches_to}`：删除了匹配的调用，同时新版新增一条把错误状态（与 `branches_to: error_return` 的判定相同）直接返回或经条件选择送入返回寄存器的路径。为了让规则识别未变化的调用点，函数视图的差异摘要新增 `old_calls` 与 `new_calls`，按 RVA 列出两侧全部已解析的调用目标；旧会话没有这两项时，规则只能识别增删的调用。AArch64 的 ADD、SUB、AND 等不带 S 后缀的指令不改写标志位，查找比较的消费者时不再把它们当作标志写入。规则定义、用例和 JSON 测试报告分别遵循 `schemas/rule-v0.schema.json`、`schemas/rule-case-v0.schema.json` 和 `schemas/rules-test-v1.schema.json`。

测试数据与样本获取
测试数据分三层，越往下越真实，也越慢。仓库里只放自己生成的样本；厂商的二进制一律只记录哈希和下载方式，下载到本地缓存使用，不入库，也不分发。

层	内容	用途	获取方式
合成样本 testdata/synth	13 种补丁模式各一对，外加 6 个纯噪声对照；每对 20 到 50 个函数，夹带无关改动；truth.json 写明改动函数和修复函数	单元测试、集成测试、每个 PR 的小基准	just synth 在 Docker 里构建，两次构建的哈希一致
夹具 testdata/fixtures	由合成样本导出的小型 PLX、会话库、BinExport 文件，以及录制的 HTTP 响应	不需要 Ghidra 的 Rust 与 Python 测试	just fixtures 重新生成；Ghidra 版本变化时更新
PatchBench bench/manifests	真实 CVE 的补丁前后版本，覆盖 Windows、Linux、固件，外加负对照	里程碑验收、夜间回归	patchlens bench fetch 从官方来源下载并核对哈希，只存在本地缓存
合成样本怎么造：

13 种补丁模式对应“安全补丁模式库”一节的表；6 个噪声对照分别是只改编译选项、函数重排、新增遥测调用、开启栈 cookie、只改版本号、改变内联决策。
构建目标：ELF x86_64（gcc 与 clang，-O2）、PE x64 加 PDB、ELF aarch64，每个目标都出带符号和去符号两版。
未被调用的公共辅助函数仍有可供去符号分析使用的原生展开条目。ELF 显式开启异步展开表。PE 仅对公共辅助函数的编译单元保留帧指针并开启展开表，原补丁用例的编译选项保持一致。测试以同侧带符号版的 RVA 核对去符号版的函数边界和推断来源。
PE 在 Linux 上生成：样本写成不依赖 Windows SDK 的独立 C 代码，用 clang --target=x86_64-pc-windows-msvc 编译、lld-link /DEBUG 链接出 PDB；用到的 Windows API（例如 ProbeForRead、memcpy_s）在样本里写同名桩函数。
可复现：固定 SOURCE_DATE_EPOCH，加 -ffile-prefix-map，PE 加 /Brepro；manifest.json 记录每个产物的 SHA-256。
just synth 默认输出到 testdata/synth/out/。每个产物按 <样本>/<目标>/<old 或 new>/<debug 或 stripped>/ 组织；manifest.json 按相对路径记录目标、版本、符号状态与 SHA-256。源目录中的 truth.json 用 schemas/synth-truth-v1.schema.json 校验。
M0-07 的基线使用带符号的同构建产物作为地址真值。按唯一符号名建立配对，去符号版先验证可执行段与带符号版的布局一致。匹配 F1 统计至少一端属于已标记函数的预测；修复定位按相似度升序取首个命中，以旧版和新版 RVA 打破同分。噪声对照的 Top-1/5/25 与 MRR 留空。重复一致性逐项比较匹配 F1、Top-1/5/25 与 MRR，墙钟耗时单列。JSON 输出见 schemas/bench-v1.schema.json。
PatchBench 清单每个 CVE 一项：

id: CVE-2025-29824
platform: windows             # windows、linux、firmware
component: clfs.sys
arch: x64
os: Windows 11 24H2
old: {kb: KB…, version: 10.0.…, sha256: …}
new: {kb: KB…, version: 10.0.…, sha256: …}
truth:
  fixed_functions: [ … ]      # 修复函数名
  sources: [ … ]              # 公开分析文章或公告链接
  labeled_by: [ … ]           # 两名标注人
negative: false               # 负对照为 true，truth 留空
Windows 样本的获取步骤：

CVE 到 KB：调用 MSRC 安全更新 API（CVRF 3.0），先用 /updates('CVE-…') 找到所在月份的文档，再从 /cvrf/<月份> 读出受影响产品和 KB 编号。
文件版本：在 Winbindex 的按文件名数据里，找到该 KB 对应的文件版本和它前一个版本；数据里带 SHA-256、TimeDateStamp 和 SizeOfImage。
下载文件：https://msdl.microsoft.com/download/symbols/<文件名>/<TimeDateStamp 八位十六进制><SizeOfImage 十六进制>/<文件名>。
下载 PDB：读 PE 调试目录里的 PDB 文件名、GUID 和 Age，从同一台符号服务器下载。
许可：符号服务器上的文件受微软符号服务器许可条款约束，项目不再分发；清单只记哈希和下载方式。
v0 的候选 CVE（都有公开分析，真值由人核对后填写）：

Windows：CVE-2025-29824（clfs.sys，释放后使用）、CVE-2023-28252（clfs.sys，越界写）、CVE-2024-38063（tcpip.sys，IPv6 处理中的整数下溢）、CVE-2024-38193（afd.sys，释放后使用）、CVE-2024-30051（dwmcore.dll，堆溢出）。
Linux：curl 的 CVE-2023-38545（SOCKS5 堆溢出）、OpenSSL 的 CVE-2022-3602（证书邮箱地址解析中的缓冲区溢出）、sudo 的 CVE-2021-3156（堆溢出）；旧版本包从 snapshot.debian.org 取，调试符号走 debuginfod。
固件：OpenWrt 相邻版本的镜像，用 unblob 解包。
匹配鲁棒性另用 BinKit 的跨编译选项样本，只测匹配，不测修复定位。
真值标注规则：修复函数指引入安全修复逻辑的函数，可以有多个；依据公开分析、厂商公告或开源修复提交，链接写进清单；两人交叉确认后才合入。

AGENTS.md 模板
M0-01 按下面的内容创建仓库根目录的 AGENTS.md，之后随项目演进更新：

# AGENTS.md

## 项目
PatchLens：开源的二进制补丁差异分析工具。docs/design/patchlens-design.md 是唯一的设计依据，
其中“已定决策”“实现规格”“任务清单”三节优先于其他章节。

## 工作方式
- 按任务清单及维护者确认的顺序推进，一次只做一个任务：一个分支、一个 PR。
- 分支名用小写任务编号开头（例如 m1-04-features），PR 标题以任务编号开头（例如 M1-04: Feature extraction）。
- 开工前确认任务依赖列中的前置任务已合并。缺少前置任务时，记录阻塞并继续处理独立任务。
- 标“人工”的任务只准备脚本、模板和材料，在 docs/human-todo.md 记录人工步骤，再继续处理独立任务。
- 人工里程碑验收待办时，可以开发后续里程碑中依赖已满足的任务。验收通过后再确认里程碑完成。
- 非人工任务在验收和 CI 均通过后 squash 合并，再继续下一项。
- 文档没写到的细节自己做合理决定，在 PR 描述里说明；需要改设计时，在同一个 PR 里改 docs/design 并标出。
- PR 描述逐条列出验收标准和验证结果（命令与输出摘要）；做不到的如实写明。

## 命令
- just setup：安装 Rust、Python（uv）和前端依赖
- just lint：rustfmt、clippy、ruff、mypy、eslint
- just test：cargo test 与 pytest；默认跳过 ghidra、network、ida、binja 标记的测试
- just test-ghidra：需要 GHIDRA_INSTALL_DIR 和 JDK 21
- just synth、just fixtures、just bench

## 硬性规则
- 提交的作者和提交者只能是 FLAMINGOFF <117170753+FLAMINGOFF@users.noreply.github.com>。
- 提交信息、PR 标题和描述里不加 Co-authored-by、Signed-off-by、Generated with 等任何署名行。
- 提交信息用英文，格式为 <任务编号>: <简短描述>。
- 不提交任何第三方二进制、PDB，或由它们导出的 PLX 与会话库；测试只用 testdata/synth 生成的样本。
- 不为了通过而跳过、删除或放宽测试。
- 输出必须确定：同样输入两次运行，结果除时间戳外一致。
- 执行阶段可能没有网络：需要网络的测试必须标记 network 并默认跳过；HTTP 用录制的响应回放。
- 代码、注释、日志用英文；用户可见文案同时提供 zh-CN 和 en。
- 不实现自动生成利用代码的功能；LLM 默认关闭，测试不调用在线模型。
Codex 环境的设置脚本可以参考下面的写法（假设基础镜像是 Ubuntu，按实际镜像调整）。GHIDRA_INSTALL_DIR 也可以直接写进 Codex 环境变量。

#!/usr/bin/env bash
# 设置脚本阶段可以联网；智能体执行阶段默认断网，依赖必须在这里装好
set -euo pipefail
apt-get update
apt-get install -y openjdk-21-jdk clang lld gcc-aarch64-linux-gnu just unzip
curl -LsSf https://astral.sh/uv/install.sh | sh
rustup toolchain install 1.100 --component rustfmt --component clippy
corepack enable
# M1-01 合并后生效：按 scripts/ghidra-version.env 里的版本和 SHA-256 安装 Ghidra
if [ -f scripts/install-ghidra.sh ]; then
  bash scripts/install-ghidra.sh /opt/ghidra
  export GHIDRA_INSTALL_DIR=/opt/ghidra
  echo 'export GHIDRA_INSTALL_DIR=/opt/ghidra' >> ~/.bashrc
fi
just setup
if [ -n "${GHIDRA_INSTALL_DIR:-}" ]; then
  uv pip install --no-index --find-links "$GHIDRA_INSTALL_DIR/Ghidra/Features/PyGhidra/pypkg/dist" pyghidra
fi
任务清单
任务按里程碑排列，编号就是建议的实现顺序，共 54 个。每个任务对应一个 PR：能单独实现、单独测试、单独合并；“依赖”列出必须先合并的任务。标“人工”的任务需要人来做或确认，编码智能体只准备脚本、模板和材料，在 docs/human-todo.md 记录人工步骤，再继续处理依赖已满足的任务。每个里程碑的最后一项是验收，对应路线图的门槛。人工验收待办时，可以开发后续里程碑中依赖已满足的任务；验收通过后再确认里程碑完成。非人工任务在验收和 CI 均通过后 squash 合并，再继续下一项。

通用完成标准
每个任务除了自己的验收标准，还要同时满足：

just lint 和 just test 全部通过；新代码有单元测试，核心算法另有性质测试或快照测试。
默认测试不依赖网络和商业软件：需要网络、Ghidra、IDA、Binary Ninja 的测试分别标记 network、ghidra、ida、binja，默认跳过；HTTP 用录制的响应回放。
不提交第三方二进制，测试只用合成样本和夹具。
输出确定：同样的输入跑两次，结果除时间戳外一致。
公共接口、文件格式或命令行有变化时，同步更新 docs/design、schemas/ 和中英文档；用户可见文案同时提供 zh-CN 与 en。
PR 标题以任务编号开头，描述里逐条写出验收标准的验证结果。
提交作者为 FLAMINGOFF，提交信息里没有任何署名行。
M0 预研（第 1–2 周）
编号	任务	依赖	验收标准	测试方法
M0-01	仓库骨架与 CI：Cargo workspace（7 个空 crate）、pyproject（maturin，包名 patchlens）、web/ 的 Vite 空壳、justfile、按模板写 AGENTS.md、LICENSE、中英 README、最小命令行（patchlens --version）；GitHub Actions 三平台 lint 与 test，外加提交检查	—	全新克隆后 just setup 和 just test 在三个平台通过；import patchlens._core 成功；提交检查对作者不是 FLAMINGOFF、或提交信息含 Co-authored-by、Signed-off-by、Generated with 的提交报错	CI 三平台全绿；scripts/check_commits.py 的单元测试覆盖上述每种违规
M0-02	名称查重（人工）：查 PyPI、npm、crates.io 和商标数据库里 patchlens 的占用	M0-01	docs/decisions/0001-name.md 写明每个渠道的查询结果和链接，由人确认采用或改名	人工评审
M0-03	PLX v1 与会话库 v1 草案：schemas/plx-v1.sql、schemas/pldb-v1.sql 按“实现规格”建表；Python 写入器 plx/writer.py；Rust 的 Plx::open 与 validate	M0-01	手写的最小夹具（3 个函数）能建库、读回并通过校验；故意破坏的夹具（悬空外键、块越界、计数不符、未知大版本）各自报出对应问题	cargo test 与 pytest；夹具放在 testdata/fixtures/plx/
M0-04	合成样本集：13 种补丁模式加 6 个噪声对照的源码、Dockerfile、构建脚本、truth.json 与 manifest.json	M0-01	just synth 产出全部目标（ELF x86_64 的 gcc 与 clang 版、PE x64 加 PDB、ELF aarch64，各含去符号版）；两次干净构建的哈希一致；truth.json 通过 JSON Schema；干扰改动不触发任何安全模式	CI 里构建两次并比较 manifest.json
M0-05	后端选型对比：用 Ghidra（PyGhidra）和 BinExport 的 Ghidra 版对合成样本做原型导出，比较函数边界、块数、PDB 名称覆盖率、耗时和许可；IDA、Binary Ninja 在有授权的机器上补测	M0-03、M0-04	docs/decisions/0002-backend.md 含对比表和结论（预期选 Ghidra 12.1）；原型脚本放在 bench/prototypes/，能在 Docker 里复跑	人工评审结论；原型脚本在 ghidra 标记的 job 中跑通
M0-06	PatchBench v0 清单（人工标注）：清单格式与校验器、patchlens bench fetch 的 Windows 下载逻辑；人挑 30 个 CVE（其中至少 20 个 Windows，另含 5 个负对照）并标注真值	M0-01	清单通过校验器；bench fetch 能按清单下载并核对哈希，文件只进本地缓存；网络失败退出码 4	校验器单元测试；下载逻辑用录制的 HTTP 响应测试；真实下载由人在本机跑一次
M0-07	基线运行器：patchlens bench run --tool ghidriff 与 --tool bindiff 以独立进程调用基线工具，把输出换算成统一指标（匹配 F1、修复函数 Top-1/5/25 与 MRR、耗时）；基线按相似度从低到高排序	合成基线依赖 M0-04、M0-05；PatchBench 实测依赖 M0-06	合成样本上输出 ghidriff 和 BinDiff 的完整指标表；同一台机器重复运行，匹配与排序指标完全一致，另计墙钟耗时	指标函数用手算的小例子做单元测试；运行器用合成样本做集成测试
M0-08	M0 验收（人工）：在 PatchBench v0 上跑出基线，结果写入 docs/bench/baseline-v0.md，确认默认后端	M0-05、M0-07	基线结果在另一台机器上复现（指标差为 0）；两份决策记录已合并	人工复跑
M1 MVP（第 3–14 周）
编号	任务	依赖	验收标准	测试方法
M1-01	Ghidra 导出器（结构部分）：backends/base.py 的 Backend 协议；backends/ghidra/export.py 按“Ghidra 导出器约定”导出不含伪代码的 PLX；PLX 缓存与失效；scripts/install-ghidra.sh；CI 的 ghidra job	M0-03、M0-05	合成样本全部能导出且 validate_plx 无问题；带 PDB 的 PE 函数名覆盖率 100%；同一文件第二次运行命中缓存，2 秒内返回；两次导出除时间戳外一致	pytest -m ghidra；缓存逻辑用假后端做单元测试
M1-02	指令归一化与噪声标签：x86_64 与 aarch64 的 insn.norm；plx/tagger.py 写入 stack_cookie、cfg_check、spectre_fence、wil_telemetry、feature_flag、thunk 标签	M1-01	只改函数布局的噪声对照中，所有配对函数的归一化哈希相同；只开启栈 cookie 的对照中，变化全部带 stack_cookie 标签	insta 快照覆盖每种指令形态的归一化输出；噪声对照做集成测试
M1-03	PLX 读取接口（Rust）：program、functions、call_graph、detail 和完整的校验项	M0-03	M1-01 导出的全部 PLX 读取无错，detail 的块数和指令数与 function 表一致；3 万函数的合成 PLX 全量读取不超过 3 秒	cargo test；proptest 随机生成合法 PLX 做读写往返；性能测试用生成器临时造数据
M1-04	特征计算：字节哈希、归一化哈希、助记符直方图与 n-gram、素数乘积、CFG 规模、MD-index、带块标签的 WL 哈希、引用集合、MinHash 签名	M1-03	每种特征都有手算的小例子；块重排不改变素数乘积和直方图，同构图的 WL 哈希相同；3 万函数的特征计算不超过 20 秒（8 核）	cargo test 与 proptest；criterion 基准
M1-05	匹配阶段一，锚点：名称锚点（处理 C++ 修饰名和编译器后缀）、精确哈希锚点（两边唯一）、唯一引用锚点，记录阶段和证据	M1-04	合成样本带符号版中，同名函数全部由名称锚点配上，精确率 100%；去符号版中哈希与引用锚点的精确率不低于 99%	cargo test；合成样本精确率测试
M1-06	匹配阶段二到四：调用图传播（含调用点顺序证据）、MinHash 分桶召回、加权打分、匈牙利指派（小簇）或贪心加比值检验（大簇）、冲突消解、置信度（权重先用常数）；新配对回到传播，直到不再新增	M1-05	合成样本去符号版的函数匹配 F1 不低于 0.95；多线程下两次运行结果一致；打乱函数在文件中的顺序不改变结果	cargo test 与 proptest；bench run 跑合成样本
M1-07	非一对一关系：识别疑似内联、提取、合并，单列新增与删除函数	M1-06	“改变内联决策”的噪声对照中，被内联的函数标为 inlined，并指向接收它的函数	cargo test；合成样本集成测试
M1-08	函数内差异：块匹配（锚点、按出边类型传播、结构位置、带虚拟节点的匈牙利指派）、块与边的分类、块内指令的 Myers 差异、差异摘要	M1-03	13 种补丁模式中，修复函数被标为 changed，且差异包含 truth.json 写明的关键变化（新增的比较常量、新增的调用等）；未改动函数差异为空；2000 个块的函数差异不超过 1 秒	cargo test；insta 快照；合成样本集成测试
M1-09	会话库写入：crates/pldb 写全部结构表和 function_view；_core.match_and_diff 一次完成特征、匹配和差异	M1-06、M1-07、M1-08	写出的会话库通过 schema 校验；两次运行除 meta.created_at 外逐表一致；3 万函数从 PLX 到会话库不超过 90 秒	pytest 与 cargo test
M1-10	命令行与 Python 入口：Typer 命令 analyze、diff；全局选项、配置优先级、退出码、--json；patchlens.diff 与 patchlens.open	M1-01、M1-09	“命令行规格”里 M1 的 analyze、diff 和全局选项全部可用；每个退出码都有触发它的测试；--json 输出通过 JSON Schema	pytest 加 Typer 的 CliRunner，用假后端隔离 Ghidra
M1-11	Windows 补丁获取：MSRC CVRF 查 KB 与 CVE 信息、Winbindex 查文件版本、符号服务器下载文件与 PDB、fetch.json、本地缓存	M1-10	给定 CVE、文件名和架构，输出补丁前后两版文件和 PDB 的路径与哈希，并记录 CVE 标题、影响类型和 CWE；网络失败退出码 4；同一请求第二次走缓存	respx 回放的单元测试；-m network 的真实下载由人在本机跑（例如 CVE-2025-29824、clfs.sys、x64）
M1-12	规则引擎 v0 与 5 条核心规则：YAML 加载、谓词求值、rules test 命令；实现新增边界或长度检查、整数溢出检查、新增空指针检查、危险 API 替换、功能开关包裹	M1-09	5 条规则在各自的合成正例上全部命中、反例上全部不命中；规则写错时给出带行号的提示	patchlens rules test；pytest
M1-13	评分与研判：crates/score 实现评分公式（规则、变化幅度、可达性、噪声；公告项先为 0）；triage 命令写入 finding 与 rule_hit	M1-12	合成样本中，已实现规则覆盖的 5 种模式，修复函数全部排第一；13 种模式的修复函数全部进入前五；评分分解各项之和等于总分	cargo test；pytest；合成样本集成测试
M1-14	按需反编译与伪代码文本差异：Backend.decompile()、FunctionDiff.pseudocode.unified()（逐行统一差异）	M1-01、M1-09	合成样本修复函数的统一差异里出现修复对应的新增代码行；单函数反编译超时记为 timeout，不中断流程	pytest -m ghidra
M1-15	HTML 报告与 JSON 导出：单文件离线 HTML（总览统计、候选表、每个候选的块差异、指令差异和伪代码差异；并排 CFG 留到 M2）；patchlens.triage/v1 JSON；report 命令与 FunctionDiff.to_html	M1-13、M1-14	HTML 不引用任何外部资源，在 Chromium 中打开无控制台错误；JSON 通过 Schema；设计文档“接口设计”一节的 Python 示例原样跑通	pytest；Playwright 打开报告检查；示例脚本作为测试运行
M1-16	Docker 镜像：内置 JDK 21、Ghidra 12.1 与 patchlens	M1-01	镜像内对合成样本跑通 diff 和 triage；固定基础镜像摘要和 Ghidra 哈希，构建可复现	CI 构建镜像并跑冒烟测试
M1-17	基准接入 PatchLens：bench run --tool patchlens 输出与基线同口径的指标，并自动生成对比表	M0-07、M1-13	合成样本输出完整指标表，对比表写入 docs/bench/；PatchBench v0 的完整指标表待 M0-06 清单齐备后人工验收	pytest；人工在本机跑 PatchBench
M1-18	MVP 验收（人工）：在 8 核 32 GB 的机器上跑 PatchBench v0 的 Windows 部分	M1-01 到 M1-17	匹配 F1 不低于 0.9；10 个 Windows CVE 中至少 6 个的修复函数进入前五；单次对比（含首次分析）不超过 15 分钟；结果写入 docs/bench/m1.md	人工运行 bench run
M2 Alpha（第 15–24 周）
编号	任务	依赖	验收标准	测试方法
M2-01	本地服务 API：FastAPI 只读接口（会话概要、候选、函数对差异、CFG 数据、伪代码差异）与写接口（备注、结论）；只监听 127.0.0.1，启动时生成随机访问令牌	M1-15	自动生成 OpenAPI 文档；不带令牌的请求返回 401；每个接口都有测试	pytest 加 FastAPI 的 TestClient
M2-02	Web 界面：总览与候选表（分数分解、规则标签、变化块数，可排序过滤）、中英切换、明暗主题；patchlens serve	M2-01	端到端测试覆盖打开会话、排序、过滤、切换语言和主题	Vitest；Playwright
M2-03	Web 界面，并排 CFG：构造并集图，elkjs 分层布局，左右共享坐标，新增与删除处留空位，折叠未变的长链，PixiJS 渲染大图，点击块时联动对侧；HTML 报告也嵌入这个视图	M2-02	合成样本修复函数中，配对块在左右两侧的纵坐标一致；1000 个节点的函数缩放平移不低于每秒 30 帧	Vitest 测并集图与坐标；Playwright 截图快照
M2-04	Web 界面：指令与伪代码差异（CodeMirror 合并视图）、三栏联动、调用图 k 跳邻域、假设卡片与人工结论	M2-03	点击一个块，对侧配对块、指令行和伪代码行同时高亮；写下的备注存回会话库，刷新后仍在	Playwright
M2-05	伪代码语法树差异：导出 ast_node；diff_ast 实现 GumTree 风格匹配（自顶向下找同构子树、自底向上匹配容器、生成编辑脚本）；_core.diff_pseudocode	M1-14	合成样本中修复对应的语句被识别为 insert 或 update，未改动语句不产生编辑；只改变量名时不产生假编辑	cargo test（手写小语法树）；insta 快照
M2-06	噪声过滤完整版：元数据变化识别、编译器缓解措施降权、内联展开后再比较、遥测降权、noise_ratio 计算，并在报告和界面里提示噪声比例	M1-13	6 个噪声对照中没有任何候选超过高分阈值；噪声比例在报告中可见	合成噪声对照；pytest
M2-07	规则库 v1：补齐其余 8 条规则（有符号改无符号、引用计数或锁、用户态指针校验、权限检查、路径与链接、内存初始化、释放后置空、收缩攻击面），每条带正反例	M1-12	13 条规则在合成正例上全部命中、反例上全部不命中	patchlens rules test
M2-08	公告关联与可达性：adv 项（组件名、影响类型、CWE 与规则的一致性、函数名与公告关键词的相似度）；reach 项（从导出函数、IOCTL 分发、RPC 接口、系统调用等入口到该函数的调用距离）	M1-11、M1-13	评分分解里 adv 和 reach 有值；PatchBench 上的 Top-5 不低于 M1	pytest；bench run 对比
M2-09	权重拟合：用 PatchBench 训练集拟合置信度的逻辑回归权重和评分权重；训练集与测试集按 CVE 划分	M2-08	测试集 Top-5 高于手工权重；权重文件和生成脚本一起入库，固定随机种子可复现	交叉验证脚本
M2-10	更多报告格式：Markdown、SARIF 2.1、BinDiff 结果库	M1-15	SARIF 通过官方 Schema 校验；BinDiff 8 能打开导出的结果库	Schema 校验测试；BinDiff 打开由人工验证一次
M2-11	BinExport 导入后端：读取 BinExport2 文件生成 PLX，没有伪代码时降级为汇编级差异	M1-01	Ghidra 版 BinExport 导出的合成样本能完成 diff，匹配 F1 与 Ghidra 后端相差不超过 0.02	pytest，用入库的小 BinExport 夹具
M2-12	PatchBench 扩到 100 个 CVE 与回归门禁（人工标注）：每个 PR 用 10 对合成样本跑小基准，夜间在自托管机器上跑全量，任一指标下降超过 2 个百分点就阻止合并	M1-17	清单达到 100 个 CVE（含至少 10 个负对照）；回归门禁在 CI 中生效；夜间结果发布到文档站	人工；CI 配置评审
M2-13	Alpha 验收与发布（人工）	M2-01 到 M2-12	100 个 CVE 的 Top-5 命中率不低于 50%；PyPI 发布 Alpha 轮子（四个平台）；中英文档站上线	人工运行 bench run；发布流水线演练
M3 Beta（第 25–34 周）
编号	任务	依赖	验收标准	测试方法
M3-01	IDA 后端（idalib）：导出 PLX，有 Hex-Rays 时导出伪代码	M1-01	合成样本导出的 PLX 校验通过；匹配 F1 与 Ghidra 后端相差不超过 0.02	pytest -m ida，在有授权的机器上由人运行
M3-02	Binary Ninja 后端：无头 API 导出 PLX，MLIL 统计写入 ir_summary	M1-01	同 M3-01	pytest -m binja，在有授权的机器上由人运行
M3-03	Linux 包获取：snapshot.debian.org 取新旧 .deb，debuginfod 或调试符号包取 DWARF；Ubuntu 走 Launchpad	M1-10	给定包名和两个版本，输出两版 ELF 与调试文件	respx 回放；-m network 的真实下载
M3-04	固件获取与解包：调用 unblob 解包，按文件哈希找出变化的文件	M1-10	两个版本的固件镜像解包后，列出变化的 ELF 文件	用自制的小 squashfs 镜像（入库）做测试
M3-05	目录树对比 diff-tree：同路径配对、跳过未变文件、并行对比、汇总进同一个会话库，候选表跨文件排序	M3-04	未变文件不分析；变化文件逐对对比后写进同一个会话库；候选跨文件排序正确	pytest，用合成 ELF 组成的小目录树
M3-06	LLM 层：OpenAI 兼容客户端（base_url、模型、密钥从配置读取）；输入只含 Top-N 的伪代码差异、规则命中和公告摘要；输出结构化假设卡片；证据校验器丢弃引用了不存在的地址或行号的结论；发送前预览	M1-13	未配置模型时 --llm 给出明确提示并以退出码 1 结束；证据校验器能拦下伪造的地址；所有测试用录制的响应	respx 回放；pytest
M3-07	LLM 重排：借鉴 raink 的分批多轮方法重排 Top-N，结果写入 finding.llm_rank，保留原名次	M3-06	PatchBench 上开 LLM 的 Top-5 不低于 75%，并记录所用模型和版本	回放测试；人工跑一次带 --llm 的 bench run
M3-08	MCP 服务：patchlens mcp（stdio）提供 list_candidates、get_function_diff、get_pseudocode_diff、explain_candidate	M1-15	用官方 SDK 的客户端调用每个工具，返回结果符合声明的 schema	pytest，用 SDK 的内存传输
M3-09	反汇编器插件：Ghidra 扩展、IDA 插件、Binary Ninja 插件；打开会话库后给函数和块着色，并通过本地服务与 Web 界面同步光标	M2-01	三个插件都能着色；在 Web 界面点击块时，反汇编器跳到对应地址	着色逻辑的纯 Python 部分做单元测试；联动由人工验证
M3-10	Beta 验收（人工）	M3-01 到 M3-09	PatchBench 上 Top-5 命中率不开 LLM 不低于 60%、开 LLM 不低于 75%；20 名外部测试者试用并收集反馈	人工
1.0 正式版（第 35–40 周）
编号	任务	依赖	验收标准	测试方法
V1-01	性能优化：按性能预算逐项剖析，包括分析导出并行、特征与匹配的内存、流式写库，以及超大目标的分片对比	M3-10	约 3 万函数的中型驱动端到端（分析已缓存）不超过 2 分钟，峰值内存不超过 8 GB（8 核 32 GB）	bench run 的性能项，结果写入 docs/bench/
V1-02	PatchBench 扩到 150 个以上 CVE（人工标注）：补齐 Windows、Linux、固件三类和负对照	M2-12	清单通过校验，全部样本可按清单下载复现	bench fetch
V1-03	文档站与补丁画廊：中英双语的安装、教程、规则编写、插件开发和格式规范；20 篇补丁分析案例	M3-10	文档站构建无死链；每篇案例附可复现的命令	链接检查；案例由人抽查复现
V1-04	发布流水线：PyPI 轮子、Docker 镜像、三个反汇编器插件包、GitHub Action（对比两次构建产物）、SBOM	M1-16	打 tag 后自动发布全部产物；在干净机器上 pip install patchlens 后跑通合成样本	在预发布 tag 上演练
V1-05	1.0 验收（人工）：成功指标全部达标	V1-01 到 V1-04	匹配 F1 不低于 0.95；Top-5 不开 LLM 不低于 60%、开 LLM 不低于 80%；端到端不超过 2 分钟；负对照误报不超过 10%	人工运行全量 bench run
参考资料
资料检索截至 2026-12-04。

工具与文档
BinDiff（GitHub）、BinDiff 手册、BinDiff 8 开源公告、BinDiff 原始论文（SSTIC 2005）
BinExport、Quokka
Diaphora
ghidriff
QBinDiff 介绍、QBinDiff 论文、Quarkslab Diffing Portal
diffrays
Binary Ninja 6.0 发布说明、Binary Ninja 二进制相似性文档
Ghidra 12.0 变更记录、Ghidra 12.1 变更记录、Ghidra 版本追踪介绍（LRQA）
IDA idalib 文档
Winbindex、Windows 更新的正向与反向差分
LLM 与学术研究
Bishop Fox：Vulnerability Discovery with LLM-Powered Patch Diffing、raink
Akamai：Patch Wednesday: Root Cause Analysis with LLMs、PatchDiff-AI
Patch2Vuln（arXiv 2605.06601）
SigmaDiff（NDSS 2024）
BARRACUDA（NDSS 2026）
BinKit 与 TikNib（IEEE TSE）
CVE-2025-29824 clfs.sys 补丁对比（ghidriff 输出）
背景数据
Mandiant：2023 年漏洞利用时间趋势
M-Trends 2026
实现相关
Ghidra GettingStarted（JDK 与 Python 版本要求）、PyGhidra README（Ghidra 12.1）
Rust 1.100 发布（Phoronix）、Rust 1.100（InfoQ）、PyO3 0.28、maturin（PyPI）
Node.js 发布计划、Node.js 发布节奏调整公告
Codex：AGENTS.md、Codex 云端环境、Codex 智能体联网、AGENTS.md 规范
MSRC CVRF API 3.0 升级公告、MSRC 安全更新 API（GitHub）
微软符号服务器许可条款、Winbindex、BinKit
