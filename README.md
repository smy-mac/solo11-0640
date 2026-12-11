# 骨骼关键帧交换容器

使用 Python 3.11 标准库处理不可变的骨骼动画制品。整数值、四元组符号和显式通道存在位原样保留。每帧的缺席平移解释为 `(0,0,0)`，缺席旋转解释为 `(0,0,0,32767)`。旋转按 `x/y/z/w` 排列，定点比例为 32767，接受所有 i16 位模式。

```sh
python3 -B -m skeletal_keyframe_tracks encode input.skr -o clip.skt
python3 -B -m skeletal_keyframe_tracks verify clip.skt
python3 -B -m skeletal_keyframe_tracks decode clip.skt -o restored.skr
python3 -B -m skeletal_keyframe_tracks extract clip.skt --joint 1 --start -20 --end 10 -o slice.skr
python3 -B -m skeletal_keyframe_tracks diff old.skt new.skt -o revision.skd
python3 -B -m skeletal_keyframe_tracks apply-diff revision.skd old.skt --direction update -o updated.skt
python3 -B -m skeletal_keyframe_tracks apply-diff revision.skd updated.skt undo -o restored.skt
python3 -B -m skeletal_keyframe_tracks diff-info revision.skd
```

`diff`（别名 `make-diff`/`create-diff`/`generate-diff`/`mkdiff`/`delta`）读取两份均通过完整归档验收的 SKT1，生成同一份可逆差异制品 SKD1。`apply-diff`（别名 `apply`/`diff-apply`/`apply-delta`）必须显式给出方向：`update` 以旧版本 SKT1 为底得到新版本，`undo` 以新版本 SKT1（可以是刚发布的更新结果）为底恢复旧版本；方向也可作为第三个位置参数，`--direction`/`-d`/`--mode` 接受 `update|undo`（及 `forward|old2new` 与 `undo|reverse|new2old|revert` 同义词）。`diff-info`（别名 `inspect-diff`/`verify-diff`）无需基础版本即可解析并校验制品。Python 入口为 `make_diff(old, new, dest=None)`（`dest=None` 返回 SKD1 字节；路径走原子发布契约；文件对象接收字节并返回报告）、`apply_diff(diff, base, direction, dest=None)`（`dest=None` 返回标准 SKT1 字节；路径原子发布；文件对象接收 SKT1）以及 `build_diff`、`parse_diff`、`inspect_report`。

`encode`、`decode`、`verify` 的输入可用 `-` 指定 stdin，管道生产者关闭写端表示 EOF。`extract` 使用稳定的普通文件和半开区间 `[start,end)`，保留完整骨架及其他空轨。端点可取有符号 64 位整数及 `2^63`，反向区间和未知关节报错。成功 JSON 包含 `scope`、`joints`、`frames` 和规范 SKR1 的 `raw_sha256`。局部结果的 `scope` 为 `local`，另有目标 `joint` 和访问 `blocks` 数。该范围覆盖元数据、目录和实际访问块。若需检查余下正文、全包摘要和字典引用覆盖，请执行 `verify`。

## 字节格式

定宽字段采用小端，有符号整数采用二补码。ULEB128 每字节提供七位数据，以最高位表示继续，要求最短形式并受字段值域限制，最多十字节。下文的 CRC32 使用标准库 `zlib.crc32` 结果。

- **SKR1** 从 `SKR1` 和 u16 关节数开始。骨架每项为 u32 ID 及 u32 父 ID，关节按 ID 严格递增，`0xffffffff` 专用于无父。允许空骨架、多根、前向引用，所有父引用须存在，最长 32 边且无环。按骨架顺序每轨写 u32 帧数，然后每帧写 i64 tick、u8 掩码及置位通道。掩码位 0 为三个 i32 平移分量，位 1 为四个 i16 旋转分量，其余为零。轨内 tick 严格递增且相邻差不超过 `2^63-1`。轨道后精确 EOF。
- **SKT1 元数据** 从 `SKT1`、u16 关节数、u32 字典项数及 u16 扩展长度开始，接相同骨架表、共享 tick 字典、扩展字节。字典是全部轨道 tick 的排序并集，首项 i64，余项用正 ULEB128 差，差可达 `2^64-1`，累加结果须在 i64 域。空字典无字节。扩展为 u8 标签、u16 体长度及恰长体的序列。标签 1 的体不透明，标签 2 的体包含非空嵌套序列。顶层计一层，最多四层、总计 64 项及 1024 字节。编码器写空扩展。
- **块** 按轨道及块号排列，每轨连续分组为 64 帧，末块可短。头为 `B`、u32 关节 ID、u16 零基块号、u16 帧数及 u32 载荷长度。载荷后三十二位 CRC32 覆盖块头和载荷。载荷分三段，每段由 u16 长度和等长正文组成。时间段先写零基字典索引，再写正索引差。存在段每帧两位，位移为 `2*(i mod 4)`，余位必须为零。值段用最大游程表示相同掩码和姿态。每组先写正 ULEB128 长度，再按在场分量写 ZigZag 差的 ULEB128，非负差映射为 `2d`，负差映射为 `-2d-1`。预测在每块开始置为通道默认值，缺席通道保持上次预测。平移和旋转差绝对值分别至多 `2^32-1` 和 `65535`，重建仍须落在定宽域。
- **目录** 从 `D` 开始，逐轨写 u32 帧数、u16 块数。每块固定 30 字节，依次为 u64 起点、u32 含 CRC 的跨度、u16 帧数、i64 首 tick 和 i64 末 tick。跨度连续覆盖全部正文。文件固定尾长 80 字节，依次为 `SKTE`、u64 目录起点、u32 目录长度、32 字节索引 SHA-256 和 32 字节线上 SHA-256。索引摘要依次覆盖元数据、目录、尾部前 16 字节。线上摘要覆盖文件起始至索引摘要末字节。局部解码按真实文件长度定位尾部并校验索引，二分相交块后只寻址读取这些块。

## 差异制品 SKD1

SKD1 是公开、确定、可独立检验的可逆差异格式（魔数 `SKD1`，版本 1）。生成时两份输入都先经现有完整解码验收，版本内容以解码恢复的规范 SKR1 为准；容器扩展/注释（标签 1/2 扩展字节）不参与比较。两份 SKT1 的骨架表必须逐元组相同（关节 ID 严格递增、父引用与环/深度规则一致），否则 `skeleton-mismatch`。允许任意轨道为空以及关键帧的增加、删除、修改；整数 tick（i64 全值域，ZigZag ULEB 最短编码）、u8 通道存在位、i32/i16 定点分量与四元组符号原样保留。掩码位缺席的通道与显式默认值（平移 `(0,0,0)` 或旋转 `(0,0,0,32767)`）是不同内容：比较与脚本都以掩码为准，不做默认值归并。没有内容变化时仍生成合法 SKD1（每轨一条 `KEEP` 或空脚本），两个方向应用后规范 SKR1 与原版本逐字节一致。

字节布局（定宽小端；ULEB128 要求最短形式）：

- 头部：`SKD1`、u8 版本（1）、u8 标志（0）、u16 关节数（≤256）、与 SKR1 相同的骨架表（每项 u32 关节 ID + u32 父 ID）、32 字节旧版规范 SKR1 的 SHA-256、32 字节新版规范 SKR1 的 SHA-256、u32 正文长度。
- 正文按骨架顺序每轨一段：u32 旧帧数、u32 新帧数、u16 脚本步数，随后是有序步骤。标签 `1 KEEP` 跟正 ULEB 游程长度（原样复制基础轨的若干帧）；标签 `2 EDIT` 为一对对齐的旧/新帧的字段级对称修改：ZigZag ULEB 旧 tick、新 tick，u8 旧掩码、新掩码，u8 变更通道位图（位 0 平移、位 1 旋转；仅当两端存在状态或分量不同才置位），随后按通道升序写入该通道在旧端（仅旧掩码置位时）和新端（仅新掩码置位时）的定宽分量（平移 3×i32，旋转 4×i16）；未列入位图的通道在应用时从基础帧继承。标签 `3 DROP` 携带一个仅旧端存在的完整规范帧（`i64 tick + u8 mask + 置位通道定宽分量`，即 SKR1 帧字节）；标签 `4 ADD` 携带仅新端存在的完整帧。
- 尾部：正文 u32 CRC32、覆盖“头部+正文+CRC”的 32 字节 SHA-256。文件总长 ≤ 16 MiB；读取时先查长度预算，再按实际偏移报告 `diff-magic`/`diff-version`/`joint-id`/`parent-*`/`diff-truncated`/`diff-length`/`diff-crc`/`diff-sha256` 等首个错误。

应用时方向由调用方明确给出，并提供该方向对应的 SKT1（`update` 给旧版，`undo` 给新版）。基础 SKT1 先跑现有完整验收并解码为规范 SKR1；其 SHA-256 必须等于头部对应端点摘要，否则 `version-mismatch`；骨架必须与制品一致，否则 `skeleton-mismatch`。脚本按游标确定性回放：`KEEP` 复制基础帧，`EDIT` 校验锚点端 tick/掩码/已存储分量后构造目标端帧（未变更通道继承基础帧），`DROP`/`ADD` 在对应方向校验并消费或插入完整帧；静态游标走查保证声明计数与脚本一致（`diff-script`/`diff-count`），锚点内容不符表示重复或矛盾变更（`diff-conflict`）。重建出的规范 SKR1 的 SHA-256 必须等于另一端点摘要，随后由现有编码器发布标准 SKT1，并在替换前对暂存文件做全量解码回读（与 `encode` 相同的 `readback` 契约）；发布结果可用现有 `verify`、`decode`、`extract` 验收。更新再撤销得到的规范 SKR1 分别与新、旧输入逐字节相同。

生成与应用的写出均走 `publish.py` 的合作发布契约：目标派生 `.skt-<sha256(目标名)>.lock/.tmp` 保留名、非阻塞 `flock`、目标争用立即 `target-busy`；输出不得与任一输入同 inode（`st_dev+st_ino`，含硬链接别名与符号链接目标检查），否则 `same-file`/`target-type`；先写同目录私有暂存、回读校验、`fsync`，测试屏障后 `os.replace` 原子替换并 `fsync` 目录；替换前任何失败（校验/写入/争用/SIGKILL）都保留旧目标字节并回收或保留可认领暂存，排除故障后重跑即完整恢复。单次读写请求不超过 64 KiB（`CHUNK`），每操作私有暂存为有界临时文件（帧配额下单个规范 SKR1 约 3.8 MiB 以内），合计远低于 32 MiB。

固定种子 `510673` 的三类基线负载（`tools/verify_baseline.fixtures`：32 关节、24 条非空轨、每轨 193 帧）执行题目修订后，SKD1 实际文件字节数（预热一次、独立目录重复三次的最大值，2 CPU/2048 MiB cgroup 环境、每测量一个顺序 CLI 进程）为：变体 0 = 1384、变体 1 = 1492、变体 2 = 1576，均 ≤ 3072；每份制品在三次重复中均完成更新与撤销且规范 SKR1 逐字节一致。复现与证据：

```sh
python3 -B tools/verify_diff.py --report-dir /tmp/skt-diff-evidence
python3 -B -m unittest discover -s tests -v   # 含 tests/test_diff.py 与独立解析器 tests/diff_oracle.py
```

`tools/verify_diff.py` 输出末行 JSON 并在报告目录写 `diff-report.json` 与 `diff-report.sha256`，包含三次尺寸、子进程峰值 RSS、双向哈希比对、独立 oracle 交叉检查、I/O 请求边界以及两种写出的争用/SIGKILL/恢复记录。

## 流式接口与失败行为

`Session('encode'|'decode', target=None, receiver=None)` 接受任意切块的 `feed(bytes)`，以 `finish()` 确认 EOF 并返回结果，`close()` 可放弃未完成操作。接收器同步执行，`skeleton` 事件携带不可变的骨架，`block` 携带 `(joint, ordinal, frames)`。每帧为 `(tick, mask, (translation, rotation))`，缺席分量填入默认值并保留掩码。块完成 CRC、结构和算术检查才交付。整个制品的接受以 `finish()` 成功为准。编码和全解码在确认 EOF 后生成输出。回调、输入、输出、重入或预算错误使会话终止。`reset(target, receiver)` 关闭暂存并初始化新流。接收器须返回，读写端须遵守同步 I/O 契约，支持短读、短写，零进度写入立即失败。同一个会话由一个调用线程顺序驱动，独立会话可交错使用。

诊断按实际解析顺序报告首个错误。读取定宽字段前检查边界，完整字段才进行语义校验。全验优先检查头和骨架，逐块先检查块头、再完整读取载荷和 CRC、再解析段。之后检查目录、尾、摘要、覆盖、EOF。局部先定位尾，验证元数据和目录，再检查访问块。字段诊断携带零基首字节偏移，流物理截断指向实际 EOF，尾垃圾指向首个多余字节。回调错误和 I/O 异常可终止整个操作。

限额为 256 关节、每轨 8192 帧、全包 131072 帧、65536 字典项、2304 块、块载荷 4096 字节、输入输出各 16 MiB。每操作私有暂存总量至多 32 MiB，I/O 请求不超过 64 KiB。编码线性扫原始帧并暂存，然后排序词典并逐块回读，额外排序成本为 `O(U log U)`，`U` 为字典大小。全验线性处理正文，目录时间成员查找为每块 `O(log U)`。局部需读取元数据和全目录，按轨选择块的额外查找成本为 `O(log B)`，`B` 为该轨块数。工作内存随骨架、字典和目录增长，原始帧数据驻留于磁盘暂存和当前块，不需要把全部轨道载入内存。

写入需要调用方控制的本地 POSIX 父目录，合作进程共同使用目标派生的 `.skt-*.lock` 和 `.skt-*.tmp` 保留名称。锁文件持续保留以固定锁身份。目标争用立即失败。真实输出先写同目录私有文件，编码使用正式全验回读并比较原始摘要和计数，解码及提取比较暂存回读长度和摘要。文件同步后原子替换，随后同步父目录。替换前失败保留此前字节或不存在状态，持锁时才回收保留名称下符合属主、权限和身份约束的暂存。`publication-unconfirmed` 表示替换已发生而父目录同步失败，可打开已发布路径重新核对摘要并重试同步。需要支持非阻塞文件锁、原子重命名和目录同步的本地文件系统。

## 离线验收

```sh
python3 -B -m unittest discover -s tests -v
python3 -B tools/verify_baseline.py --report-dir /tmp/skt-evidence
python3 -B tools/verify_diff.py --report-dir /tmp/skt-diff-evidence
```

基线在临时源码副本编译和测试。每轮两个实际进程经共同屏障运行三个固定输入的编码、全解码和局部提取，一次预热、三次实测。首版脚本也对三个写 CLI 分别执行替换前强杀、旧文件校验和重新发布。末行 JSON 包含完整测试及子进程输出、输入摘要、执行环境和实测值。`peak_rss` 是六个实测工作进程的最大单进程生命周期峰值，Linux 原值为 KiB，Darwin 从字节换算。可选报告目录保存同一 JSON 和摘要。

`tools/verify_diff.py` 在同一固定种子负载上验证 SKD1：每类预热一次并在独立目录重复三次，以制品文件字节数最大值对照 3072 字节预算（实测最大 1576），每份制品经真实 CLI 完成更新与撤销并逐字节比对规范 SKR1，另由 `tests/diff_oracle.py` 独立解析回放；同时对 `diff` 与 `apply-diff` 两种写出执行目标争用、替换前 SIGKILL、旧目标保留和重跑恢复，并记录 ≤64 KiB I/O 请求边界。`tests/test_diff.py` 覆盖双向应用、格式边界（全截断/CRC/摘要/超 16 MiB/非法计数/矛盾变更）、存在状态与符号语义、版本与骨架不匹配、3072 预算、I/O 限额及发布恢复。
