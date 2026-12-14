# C-Cleaner 

Rust + `eframe/egui` 构建的原生 Windows 桌面 C 盘极速扫描与安全清理工具。

## 功能概览

- **智能清理**：首屏秒级展示规则命中结果，后台并行完成全盘深度扫描；按「安全 / 开发缓存 / 需确认」分级展示，支持按应用与用途分组展开明细、一键定位文件夹、一键加入保护名单。
- **存储空间排名**：快速统计 C 盘大目录占用排行，可视化进度条定位空间大户。
- **大文件**：快速检索全盘非系统 `>= 100 MB` 的单文件，支持定位与按需清理。
- **重复文件**：基于三段式 `BLAKE3` 哈希查找精确重复文件，自动排除 NTFS 硬链接，并强制每组至少保留 1 份独立副本。
- **保护名单**：内置系统红线（Windows、Program Files、桌面、文档、下载、聊天记录等）并支持用户自定义目录持久化保护。
- **安全清理机制**：支持「预演（Dry-Run）」、「移入回收站（可恢复）」与「彻底删除（需二次确认）」，并自动写入清理审计日志。

## 核心引擎架构

1. **NTFS `$MFT` 极速全盘扫描引擎**（[src/mft.rs](src/mft.rs)）
   - 管理员权限下直读 `\\.\C:` 卷 `$MFT` 主文件表（解析 0 号记录 Data Runs、16 MB 顺序块读取、USA Fixup 修复、Rayon 并行解析 `0x30`/`0x80` 属性、扁平 `Vec` 索引自底向上体积聚合）。
   - 普通权限自动平滑降级为 Rayon 并发目录遍历，侧边栏支持一键 UAC 提权激活 MFT 极速模式。

2. **通用启发式探测、结构指纹与用途归类**（[src/heuristics.rs](src/heuristics.rs)、[src/fingerprints.rs](src/fingerprints.rs)、[src/catalog.rs](src/catalog.rs)、[src/inventory.rs](src/inventory.rs)）
   - 自动识别任意应用下的 Chromium / Electron / WebView2 渲染缓存（`Cache_Data`、`Code Cache`、`GPUCache`、`DawnCache` 等）、日志与崩溃转储、更新器残留，以及常见开发工具与项目冷产物，无需硬编码全部软件名单。
   - 按应用、账号、用途与风险边界归类合并，展开后清晰展示每一条原路径及对应大小。
   - 只读检测注册表卸载信息，辅助识别长期未动的疑似卸载残留（默认仅提示，绝不自动勾选）。

3. **内容安全熔断 + 扫描-清理快照校验 + 双向红线保护**（[src/safety.rs](src/safety.rs)、[src/guard.rs](src/guard.rs)、[src/rules.rs](src/rules.rs)、[src/cleaner.rs](src/cleaner.rs)）
   - **完整核验**。可能默认勾选的目录每次都重新遍历。保护路径或读取失败的项目跳过。文档、源码、凭据、数据库、未知格式、硬链接或异常时间会阻止安全评级。仅检查文件名、目录结构和元数据，不能保证内容可恢复。
   - **安全分级**。对通过前置检查的候选目录，按结构（35）、文件类型（25）、位置（20）、可再生成程度（15）和修改时间（5）评分。分数是规则权重，不代表安全概率。95 分起有资格默认勾选，80～94 分归入安全但需单独勾选，60～79 分需确认，低于 60 分不建议清理。后两档均在「需确认」中展示。开发缓存、账号目录、离线数据等原有人工确认限制继续生效。
   - **仅选安全项**。点击后选中本次扫描中所有标为「安全」的条目，取消其他类别的勾选。近期活跃或超过 350 个文件的缓存仍不默认勾选，若评为「安全」，可通过此按钮批量选中。近期日志保留在「需确认」。脚本缓存按 js 和 wasm 分别检查索引和条目，允许有完整索引的空分支。
   - **防 TOCTOU 篡改校验**：扫描时生成目录树 `BLAKE3` 快照指纹，清理执行前再次复核目录与保护名单状态，若内容发生变化则中止操作。
   - **硬拦截红线**：内置系统红线与用户自定义保护目录（`%APPDATA%\C-Cleaner\user_protected.json`）在清理底层统一拦截，拒绝跨盘、符号链接/重解析点穿透删除。

4. **大文件雷达与三段式 `BLAKE3` 去重引擎**（[src/radar.rs](src/radar.rs)、[src/incremental.rs](src/incremental.rs)）
   - MFT 加速大文件检索，自动过滤关键系统保留目录。
   - 重复文件检测流程：文件字节大小分桶（排除 NTFS 硬链接） → 并发首尾 4 KB `BLAKE3` 局部哈希 → 全文件流式 `BLAKE3` 精确校验。

## 项目结构

```text
c-cleaner/
├── Cargo.toml          # 包配置与依赖（v0.1.0）
├── Cargo.lock          # 依赖版本锁文件
├── rules.json          # 内置规则与系统保护红线（编译期嵌入）
├── REGRESSION.md       # 算法回归与边界测试说明
└── src/
    ├── main.rs         # 应用入口（Release 隐藏控制台窗口）
    ├── gui.rs          # 原生无边框圆角桌面界面（eframe/egui）
    ├── icons.rs        # 内置 Lucide SVG 矢量图标
    ├── mft.rs          # NTFS $MFT 直读与目录聚合引擎
    ├── scanner.rs      # 规则扫描、首屏快扫与结果汇总
    ├── heuristics.rs   # 通用启发式探测与 MFT 体积预裁剪
    ├── fingerprints.rs # 目录结构指纹识别
    ├── catalog.rs      # 应用归属与用途分组归类
    ├── inventory.rs    # 软件安装状态只读分析
    ├── incremental.rs  # 增量扫描状态管理
    ├── safety.rs       # 内容安全熔断判定
    ├── guard.rs        # 重解析点防护与目录快照指纹
    ├── environment.rs  # 系统目录与卷边界解析
    ├── radar.rs        # 大文件雷达与三段式 BLAKE3 查重
    ├── rules.rs        # 规则加载、通配符匹配与保护名单管理
    ├── cleaner.rs      # 原生回收站、彻底删除与红线拦截
    ├── regression.rs   # 回归与边界单元测试
    └── scenarios.rs    # 模拟环境端到端安全场景测试
```

## 环境要求与构建

- **操作系统**：Windows 10 / 11（64 位）
- **工具链**：Rust（Edition 2021，支持 `x86_64-pc-windows-gnu` 或 `x86_64-pc-windows-msvc`）

```powershell
# 运行全部安全、边界与场景测试（不修改真实磁盘文件）
cargo test

# 编译优化后的单文件 Release 可执行程序
cargo build --release
# 输出路径：target\release\c-cleaner.exe
```

## 运行与数据位置

- 直接双击运行 `c-cleaner.exe` 即可，无需安装或额外 DLL。
- **权限说明**：普通权限即可扫描与清理用户目录；点击界面左下角「启用 MFT 极速扫描」可通过 UAC 提权以启用 NTFS `$MFT` 直读加速。
- **用户保护名单**：`%APPDATA%\C-Cleaner\user_protected.json`
- **清理审计日志**：`clean-history.log`（位于程序运行目录）

## 测试与安全声明

- 项目内置完整的单元测试与模拟场景回归套件，所有测试均在隔离临时目录中执行，并在测试配置下强制禁用真实删除动作；详见 [REGRESSION.md](REGRESSION.md)。
- 标记为「需确认」或「开发缓存」的项目不会默认勾选，请在清理前核对展开路径；首次清理建议优先使用「预演」或「移入回收站」。
