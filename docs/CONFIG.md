# MirageForge 配置与命令行技术文档 (v1.4.0)

**[English](en_CONFIG.md)** | **[返回主页](../README.md)**

本文档面向进阶用户、脚本自动化场景及排障排查，说明 MirageForge 的数据目录布局、路由与编译文件格式、底层多引擎工作模式、进程隔离策略及 `mirageforge_cli` 命令行接口。

---

## 1. 数据目录布局

所有运行时配置、守护中枢套接字与日志统一保存在 `/data/adb/mirage_forge/`（目录权限 `0700`，文件权限 `0600`）：

| 路径 | 作用 |
| :--- | :--- |
| `templates/<id>.tpl` | 单套硬件模板 JSON（由 Rust CLI 原子维护，未填项保持空或 `0`） |
| `routes.db` | 应用路由主索引表（v4 19 列管道分隔格式；变更时自动通知守护中枢热重载） |
| `apps/<pkg>.conf` | 编译后的单应用扁平 `KEY=VALUE` 配置文件，供守护中枢缓存与 Zygisk Companion 分发 |
| `config.json` | 完整状态聚合镜像（模板 + 路由 + 自动托管配置） |
| `auto_spoof.json` | 新安装应用自动托管策略配置 |
| `known_pkgs.db` | 新应用监听维护的存量用户应用基线快照 |
| `.ipc.sock` | 统一守护中枢私有 Unix Domain Socket（仅限 Root Peer 通信） |
| `daemon.pid` / `daemon.lock` | 统一守护中枢单例锁与 PID 文件 |
| `runtime_status.json` | Companion 上报的各应用最近一次真实生效状态与降级诊断 |
| `flight_log.jsonl` | 6 阶段结构化飞行记录仪日志（按会话聚合，自动滚动防膨胀） |
| `probe_events.log` | 幻境探针事件与 Native 调用栈日志 |
| `crash_events.log` | 探针开启时捕获的异步信号安全 Native 崩溃寄存器记录 |
| `launch_history.log` | 应用注入遥测记录 |

---

## 2. 核心伪装引擎与隔离说明

### 2.1 系统属性三引擎 (`propMode`)

无论选择哪种模式，Java 层 `android.os.Build` / `Build$VERSION` 反射均同步生效；底层系统属性按以下策略执行，并在环境受限时按 **`mount_ns` → `cow` → `hook`** 自动安全降级：

| 模式值 | 实现原理 | 隐蔽性与特点 |
| :--- | :--- | :--- |
| `hook` | Bionic `__system_property_*` PLT Hook + 只读匿名属性区 `[anon:SystemProperties]` | 兼容性最高，用于兜底魔改 ROM；存在 GOT/PLT 与匿名映射痕迹。 |
| `cow` | 对命中的属性区执行 `MAP_PRIVATE \| MAP_FIXED` 写时复制，原地覆写已有属性并在属性区尾部空闲空间向 `prop_trie` 原生插入跨品牌新属性，写完恢复 `r--p` | 0 属性 PLT Hook、无 `[anon:SystemProperties]`；在 `smaps` 中可见 `r--p` 与少量 `Private_Dirty`。 |
| `mount_ns` | 在 `preAppSpecialize` 由 Root Companion 复制属性区至私有 tmpfs，覆写并插入节点后克隆原 SELinux 标签，于私有挂载命名空间只读 bind-mount 覆盖，App 内以 `PROT_READ \| MAP_SHARED \| MAP_FIXED` 刷新映射 | 0 属性 PLT Hook、`maps` 保持 `r--s`、`Private_Dirty: 0 kB`，可应对直接 `svc #0` 裸读与脏页审计。 |

### 2.2 GPU 双模式 (`gpuMode`) 与独立 OpenCL

所有图形与计算层拦截严格遵循 **Default-Deny 纯白名单**（基于内核 `/proc/self/maps` 真实地址区间与目标包名校验，绝不侵入系统库、HWUI、WebView 与厂商 GPU 驱动）：

* **OpenGL ES / Vulkan / OpenCL 三段完全独立**：互不借值；任一后端若模板未填写任何字段，底层完全不注册对应钩子。
* **`safe`（安全兼容，默认）**：仅覆写 GLES 字符串与显式配置的 Vulkan/OpenCL 设备名及厂商名，保留宿主机真实 `apiVersion`、`vendorID`、`deviceID`、驱动版本与计算单元数，防止跨厂商游戏引擎闪退。
* **`full`（全量标识）**：额外覆写显式配置的 PCI ID、驱动版本与 OpenCL CU/主频（Vulkan `apiVersion` 严格向下钳位，绝不向上虚标）。

### 2.3 Per-Process 进程级隔离 (`processScope`)

在 `companion_handler` 阶段前置裁决，被跳过的进程直接触发 `DLCLOSE` 零驻留退出（0 挂载、0 改动、不覆写主进程状态），并在飞行记录仪记为 `PROCESS_SKIPPED`：

| 模式值 | 生效策略 |
| :--- | :--- |
| `smart`（默认） | 放行主进程与常规子进程，自动跳过 `isolatedProcess`（`uid % 100000` 位于 `90000..=99999`）与 WebView 沙盒进程 |
| `main_only` | 仅当进程名与包名完全一致时生效，全部 `:子进程` 保持 0 改动 |
| `all` | 全进程统一生效（含隔离与沙盒进程） |
| `custom` | 按 `processRules` 自定义规则判定（逗号分隔，`+` 放行 / `-` 排除，支持 `main` 与末尾通配符 `*`） |

### 2.4 VFS 两阶段 MountNS 与异构拓扑解耦 (`mountNs`)

* 开启 `mountNs=1` 时，Companion 在 `preAppSpecialize` 通过 `SCM_RIGHTS` 向 App 交付独立 `socketpair`，待 `postAppSpecialize` 卸载清理结束后再将伪装节点挂入私有命名空间，验证通过即**免挂 29 个文件 I/O PLT Hook**。
* 当配置了 `CPU_CLUSTERS` 时，会在私有 `tmpfs` 中按目标集群动态重建 `/sys/devices/system/cpu/cpufreq/policy*`（调速器与驱动名如实继承宿主机），并仅对符号链接错位的核心目录执行快照与独立链接覆盖，彻底解决跨拓扑宿主机共享 `policy` 串频问题。

### 2.5 零驻留自卸载 (`zeroResidence`)

当应用仅启用 `cow` 或 `mount_ns` 属性且未启用图形、高刷 / HDR、Binder 路由、系统调用级 VFS Hook 或探针时，`postAppSpecialize` 完成后直接触发 `DLCLOSE_MODULE_LIBRARY`，从 `/proc/self/maps` 彻底卸载自身 `.so`。

### 2.6 标识符层 (`ident`)

在设备面（Build / prop / GL / VFS 节点）之外，单独一层「各类标识符」，按**可见面**分派到已有引擎，全部值在 Rust 侧编译期派生后落进 `<pkg>.conf`（详见 [标识符层设计](IDENT.md)）：

| 可见面 | 承载引擎 | 典型标识符 | 脏页 |
| :--- | :--- | :--- | :--- |
| `prop` | 现有三引擎（推荐 `mount_ns`） | `ro.serialno`、`ro.boot.wifimacaddr`、`ro.ril.oem.imei` | `mount_ns` 下 0 KB |
| `vfs` | 私有 tmpfs stage + 只读 bind | `/proc/cmdline`、`/proc/sys/kernel/random/boot_id`、`/sys/class/net/*/address` | 文件页，不计 `Private_Dirty` |
| `hook` | 进程内 Java hook | `TelephonyManager`、`Settings.Secure`、`WifiInfo`、GAID/OAID | 与挂载无关 |

* 派生：`SHA-256(seed ‖ 0x00 ‖ pkg ‖ 0x00 ‖ label)`，每应用独立 seed，每标识符独立 label；同应用恒定、跨应用互异。
* 开关：`ident` 默认关闭；关闭时编译产物与 1.4.0 完全一致（零残留）。
* 轮换：`identRotate=boot` 的路由由 `service.sh` 开机执行 `mirageforge_cli ident rotate --rotate boot` 重新派生。
* `vfs` 面只需 `mount_ns=1`（不再要求开启 CPU/内存节点）；未开启时 `identSurface` 会自动剔除 `vfs`，避免在宿主留下节点。
* 只开标识符层、关掉 `build` 时，`propMode` 仍保留用户指定值（如 `mount_ns`），不会被强制降级为 `hook`。

---

## 3. 路由表格式 (`routes.db`)

标识符层启用后使用 **20 列** `|` 分隔格式（自动无损向上迁移 6 / 13 / 16 / 19 列旧表）：

```text
pkg|tplId|build|gl|vfs|probe|sdkSpoof|refreshRate|mountNs|cowProp|cpu|mem|vfsNodes|propMode|hdrSpoof|overridesB64|gpuMode|processScope|processRulesB64|identB64
```

| 列索引 | 字段 | 取值说明 |
| :--- | :--- | :--- |
| 0–1 | `pkg` / `tplId` | 目标应用包名 / 绑定的模板 ID |
| 2–5 | `build` / `gl` / `vfs` / `probe` | `0` 或 `1`（`vfs` 为 `cpu \|\| mem \|\| vfsNodes` 兼容聚合位） |
| 6–7 | `sdkSpoof` / `refreshRate` | SDK 强改开关 / 刷新率（`0` 表示原生，有效范围 `90`–`240`） |
| 8–9 | `mountNs` / `cowProp` | VFS 命名空间挂载开关 / 兼容衍生位（`build && propMode == "cow"`） |
| 10–12 | `cpu` / `mem` / `vfsNodes` | 细粒度 CPU / 内存 / 硬件文件节点独立开关 |
| 13 | `propMode` | `hook` / `cow` / `mount_ns` |
| 14 | `hdrSpoof` | `0` 或 `1`（Dolby Vision / HDR10 / HLG / HDR10+ 能力声明） |
| 15 | `overridesB64` | URL-Safe Base64 编码的单应用局部覆写 JSON |
| 16 | `gpuMode` | `safe` / `full` |
| 17 | `processScope` | `smart` / `main_only` / `all` / `custom` |
| 18 | `processRulesB64` | URL-Safe Base64 编码的自定义进程规则串（如 `+:game,-:push`） |
| 19 | `identB64` | URL-Safe Base64 的 `{"s":seed,"r":rotate,"u":surface,"e":enabled}`；为空表示标识符层关闭 |

---

## 4. 编译产物格式 (`apps/<pkg>.conf`)

每行一条 `KEY=VALUE`，严格遵循「**结构化表单留空或为 `0` 不输出，自定义属性池 `CUSTOM_PROPS` 原样保留**」的零侵入原则：

* **总控段 (`META:*`)**：`ENABLE_BUILD`、`PROP_MODE`、`ENABLE_GL`、`GPU_MODE`、`ENABLE_HDR`、`ENABLE_CPU`、`ENABLE_MEM`、`ENABLE_VFS_NODES`、`ENABLE_MOUNT_NS`、`ENABLE_PROBE`、`FORCE_SPOOF_SDK`、`PROCESS_SCOPE`、`PROCESS_RULES`、`REFRESH_RATE`。
* **图形与计算段**：独立的 `GLES:*`、`VULKAN:*` 与 `OPENCL:*`（`DEVICE_NAME`、`VENDOR`、`PLATFORM_NAME`、`VERSION`、`DRIVER_VERSION`、`VENDOR_ID`、`COMPUTE_UNITS`、`MAX_CLOCK_MHZ`）。
* **硬件拓扑段 (`VFS:*`)**：`CPU_HARDWARE`、`CPU_CORES`、`CPU_MAX_FREQ`、`CPU_CLUSTERS`、`RAM_GB`、`DDR_TYPE`、`DDR_VENDOR`、`SOC_ID`、`SOC_MACHINE`、`KERNEL_RELEASE`、`KERNEL_VERSION`。
* **Java 反射段 (`BUILD:*` / `VERSION:*`)** 与 **系统属性段（无前缀）**：仅输出模板显式填写的字段及自定义属性池内容（自动过滤 DPI 键，并在 `FORCE_SPOOF_SDK=0` 时过滤 SDK / Release 键）。
* **标识符段 (`IDENT:*`)**：`ENABLE_IDENT`（在 `META:` 段）、`SEED_HEX`、`ENABLED`、`SERIAL`、`IMEI`、`MEID`、`MAC_WLAN0/ETH0/BT`、`ANDROID_ID`、`BOOT_ID`、`GAID`、`OAID`、`SUBSCRIBER_ID`、`SIM_SERIAL`、`APPSET_ID`、`GSF_ID`、`DRM_ID`、`RANDID`，以及 `DERIVED_*` 标注（表示该值由摘要生成而非模板显式指定）。
* **标识符属性面**：`ro.serialno` / `ro.boot.serialno` / `ro.boot.wifimacaddr` / `ro.boot.btmacaddr` / `ro.ril.oem.imei*` 等无前缀属性行，插在 `CUSTOM_PROPS` **之前**，保证用户自定义属性拥有最终优先级。
* **标识符文件面**：`VFS:IDENT_FILE_<n>=<绝对路径>|<b64 原始内容>`，由 Companion 在私有命名空间用 stage 文件只读 bind 覆盖。

---

## 5. `mirageforge_cli` 命令行速查

安装后自动链接至 `/system/bin/mirageforge_cli`，需 Root 权限执行：

```bash
# 统一守护中枢状态、热重载与飞行记录仪日志
su -c "mirageforge_cli daemon status [--json]"
su -c "mirageforge_cli daemon reload"
su -c "mirageforge_cli daemon logs --pkg flar2.devcheck --limit 100 [--follow]"
su -c "mirageforge_cli probe sessions --pkg flar2.devcheck --limit 5"

# 内核级红队自检（6 项硬指标 + 活跃进程矩阵）
su -c "mirageforge_cli audit flar2.devcheck [--json]"

# 全量备份导出与一键还原（merge 合并导入 / replace 覆盖还原）
su -c "mirageforge_cli backup export /sdcard/Download/mirage_backup.json"
su -c "mirageforge_cli backup import /sdcard/Download/mirage_backup.json --mode merge"

# 配置应用路由（支持 GPU 双模式与 Per-Process 隔离）
su -c "mirageforge_cli route set flar2.devcheck vivo_x200_pro \
  --build 1 --prop-mode mount_ns --gl 1 --gpu-mode safe --hdr 1 \
  --cpu 1 --mem 1 --vfs-nodes 1 --mount-ns 1 \
  --process-scope smart --fps 120 --restart"
su -c "mirageforge_cli route remove flar2.devcheck --restart"

# 标识符层（serial / IMEI / MAC / android_id / boot_id …）
su -c "mirageforge_cli route set flar2.devcheck vivo_x200_pro \
  --build 1 --gl 0 --vfs 1 --mount-ns 1 --prop-mode mount_ns \
  --ident 1 --ident-surface prop,vfs --ident-rotate off \
  --ident-enabled serial,imei,mac_wlan0,android_id,boot_id --restart"
su -c "mirageforge_cli ident show flar2.devcheck [--json]"
su -c "mirageforge_cli ident rotate --rotate boot"

# 宿主硬件探测、一键克隆与模板分享码
su -c "mirageforge_cli device-info --json"
su -c "mirageforge_cli clone-device --id my_host --save"
su -c "mirageforge_cli template export-share vivo_x200_pro"
su -c "mirageforge_cli template import-share 'mf://...' --save"

# 探针与诊断包
su -c "mirageforge_cli probe list --pkg flar2.devcheck --unmapped --limit 30"
su -c "mirageforge_cli probe crashes --limit 10"
su -c "mirageforge_cli probe bundle /sdcard/Download/mirage_diag.txt"
```