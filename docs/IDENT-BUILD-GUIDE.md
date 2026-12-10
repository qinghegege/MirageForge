# 把 IDENT 层编进 MirageForge 并刷上机（保姆级）

> 前置：改动已经在你本地仓库里（`git status` 能看到 8 个 modified + `cli/src/identifiers.rs` 等新增）。
> 本指南从「改动躺在仓库里」走到「手机上验证通过」。

---

## 阶段 0 · 先确认改动在

```bash
cd MirageForge
git status --short          # 应该看到 4 个 cli/src/*.rs、docs/CONFIG.md、module/service.sh、2 个 zygisk/*.cpp|.hpp
git diff --stat             # 约 +405 行
ls cli/src/identifiers.rs   # 存在
```

如果不在（比如你换了台设备），先应用交付包：

```bash
git apply /sdcard/Download/DSH-Go/mirageforge-ident/patch/mirageforge-ident.diff
cp /sdcard/Download/DSH-Go/mirageforge-ident/cli/src/identifiers.rs cli/src/
```

---

## 阶段 1 · 推上去，让 GitHub 编

手机上没有 NDK 也能出包——仓库自带 CI（`.github/workflows/build-ci.yml`），**push 到 main/master 或开 PR 就自动编译并出 Canary 包**。

```bash
git checkout -b feat/ident-layer
git add -A
git commit -m "feat(ident): 标识符层（属性面 + 文件面 + CLI 派生）"
git push -u origin feat/ident-layer
```

然后到 GitHub 上**用这个分支开一个 PR**（PR 也会触发 CI，且不会直接改 main）。
不想开 PR 就合进 main 再 push，效果一样。

> 如果这仓库就是你的，直接推 main 也行，但建议先走分支/PR，出问题好回滚。

---

## 阶段 2 · 等 CI，下载 zip

1. GitHub → 仓库 → **Actions** → 找 `Build CI & Canary Pre-Release`
2. 等它变绿（约 6-10 分钟：WebUI npm build → NDK 编 4 个 ABI → Rust 交叉编译 → 打包）
3. 到 **Releases**，找 `Canary` 标记的最新那个，下 `MirageForge-Zygisk-v1.4.0-Canary-xxxxxxx.zip`

包里应该有：

```text
zygisk/arm64-v8a.so        ← 改过的引擎
bin/mirageforge_cli        ← 改过的 CLI（能生成 IDENT 段）
webroot/ module.prop service.sh ...
```

CI 报错就点开 `Compile C++ Zygisk Engine` 那一步，看是哪个文件哪一行——大概率是我改的 9 处之一，把报错发我。

---

## 阶段 3 · 刷入

1. 把 zip 传到手机（下载目录即可）
2. 打开 **KernelSU / KernelSU-Next** → 模块 → **从本地安装** → 选那个 zip
3. 装完**重启手机**

---

## 阶段 4 · 配置（关键：只开标识符，不动机型）

重启后先用 CLI 确认新版本起来了：

```bash
su -c "mirageforge_cli status"
su -c "mirageforge_cli template list"     # 记下一个模板 ID，下面用 <TPL> 代替
```

给目标应用配标识符层：

```bash
su -c "mirageforge_cli route set 目标包名 <TPL> \
  --build 0 --gl 0 \
  --vfs 0 --mount-ns 1 --prop-mode mount_ns \
  --ident 1 --ident-surface prop,vfs \
  --ident-enabled serial,mac_wlan0,mac_bt,imei,boot_id \
  --restart"
```

参数含义：

| 参数 | 作用 |
| :--- | :--- |
| `--build 0` | 不改机型（只伪标识符） |
| `--vfs 0 --mount-ns 1` | 不开 CPU/内存节点，但保留私有命名空间（标识符的面都靠它） |
| `--prop-mode mount_ns` | 属性面走零脏页引擎 |
| `--ident-surface prop,vfs` | 同时开属性面和文件面 |
| `--ident-enabled ...` | 只伪这几项，其余不动 |
| `--restart` | 配完直接 force-stop 目标应用 |

看它派生出什么了：

```bash
su -c "mirageforge_cli ident show 目标包名"
```

---

## 阶段 5 · 验证（注意一个大坑）

**坑：在 shell 里 `getprop ro.serialno` 永远是真实值。**
因为伪挂载只对**目标 App 自己的进程**生效，shell 不在那个命名空间里。这不是没生效，是你看的位置不对。

正确的三种验证方式：

### ① 用 DevCheck 当靶子（推荐）

```bash
su -c "mirageforge_cli route set flar2.devcheck <TPL> \
  --build 0 --gl 0 --vfs 0 --mount-ns 1 --prop-mode mount_ns \
  --ident 1 --ident-surface prop,vfs \
  --ident-enabled serial,mac_wlan0,boot_id --restart"
```

打开 DevCheck，看 **序列号 / MAC / Boot ID** 是否变成 `ident show` 里的值。

### ② 直接进目标 App 的命名空间看文件

```bash
PID=$(su -c "pidof 目标包名")
su -c "nsenter -t $PID -m cat /proc/sys/kernel/random/boot_id"
su -c "nsenter -t $PID -m cat /sys/class/net/wlan0/address"
su -c "nsenter -t $PID -m head -c 120 /proc/cmdline"
```

看到的应该是假的 `boot_id`（UUID）、假 MAC、`androidboot.serialno=<新序列号>`。

### ③ 看审计指标（零脏页有没有做到）

```bash
su -c "mirageforge_cli audit flar2.devcheck"
```

关注三项：

- `propDirtyKb` → 应该 `0`
- `propMounts` → 应 ≥ 1（说明走了 mount_ns 而不是退化成 COW）
- `soMaps` → 不应长期大于 0（零驻留生效）

---

## 阶段 6 · 出问题怎么查

| 现象 | 原因 | 处理 |
| :--- | :--- | :--- |
| 序列号没变 | 目标进程被 `processScope` 跳过（隔离进程/WebView） | CLI 加 `--process-scope all` |
| `propMounts=0`、`propDirtyKb>0` | 降级成了 COW | 检查 conf 里 `META:ENABLE_MOUNT_NS=1`、`META:PROP_MODE=mount_ns` |
| boot_id 没变 | 目标文件不存在（部分 ROM 无 `hci0`）或 surface 没带 vfs | `ident show` 看有没有 `surface=prop,vfs`；`nsenter` 直接看 |
| CI 编译失败 | 我改的 9 处之一名字/类型不对 | 把 Actions 报错发我，5 分钟改掉 |
| App 闪退 | 脚本类 ROM 对属性区结构敏感 | 换 `--prop-mode cow` 试，能跑再退回 mount_ns |

---

## 附 · 不想推 GitHub 的本地编法

需要自备 NDK r26d（约 1.2 GB）与四个 Rust target：

```bash
sdkmanager --install "ndk;26.3.11579264"   # 或直接下 r26d zip 解压
rustup target add aarch64-linux-android armv7-linux-androideabi
cargo install cargo-ndk

# 抓官方 zygisk.hpp（CI 也是这么做的）
curl -sSL https://raw.githubusercontent.com/topjohnwu/zygisk-module-sample/master/module/jni/zygisk.hpp \
  -o zygisk/src/main/cpp/include/zygisk.hpp

cmake -B build/z64 -DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK/build/cmake/android.toolchain.cmake \
      -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-26 -DCMAKE_BUILD_TYPE=Release \
      zygisk/src/main/cpp
cmake --build build/z64 -j             # → build/z64/libmirage_forge.so

cd cli && cargo ndk -t arm64-v8a --platform 26 build --release
```

编出来后把 `libmirage_forge.so` 改名 `arm64-v8a.so` 覆盖进已有 zip 的 `zygisk/`，
`mirageforge_cli` 覆盖进 `bin/`，重打包 zip 刷入即可。
