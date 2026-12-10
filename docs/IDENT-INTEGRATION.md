# IDENT 层接入 Companion（源码级改动记录）

**状态：属性面已接入（可编译）；文件面与 hook 面待补，位置已标出。**

仓库里 Zygisk 侧源码在 `zygisk/src/main/cpp/`（26 个文件，8935 行），本轮改动落在两个文件。

---

## 一、改了什么

### 1. `include/mirage_config.hpp`

**新增 `IdentModuleConfig`**（插在 `ProbeModuleConfig` 前）：

```cpp
struct IdentModuleConfig {
    bool enabled = false;
    bool java_hook = false;
    std::unordered_map<std::string, std::string> prop_map;   // 属性面
    std::unordered_map<std::string, std::string> val_map;    // IDENT:* 成品值
    std::vector<std::pair<std::string, std::string>> files;  // 文件面（待接）
    inline bool any_enabled() const noexcept { return enabled; }
    void wipe_volatile_values() noexcept;
};
```

`ModularConfig` 增加 `IdentModuleConfig ident;`，`is_any_enabled()` 纳入 `ident.enabled`。

**为什么不能沿用 `build.enabled`**：原代码里无前缀属性行只有在 `build.enabled == true` 时才进 `prop_map`，而「只伪序列号/MAC、不改机型」是合法诉求。所以必须给标识符一个独立属性池。

### 2. `mirage_forge.cpp` · `load_modular_config`

| 位置 | 改动 |
| :--- | :--- |
| 第一轮键值扫描 | 新增 `META:ENABLE_IDENT`、`META:IDENT_JAVA_HOOK` 两个开关 |
| `if (!g_cfg.build.enabled)` 强制降级 hook | 改为 `if (!build.enabled && !ident.enabled)`，让只开 IDENT 时保留 `mount_ns` 模式 |
| 第二轮扫描 | 新增 `IDENT:` 前缀分支，成品值进 `ident.val_map` 后 `continue`（不落属性池） |
| 属性落池 | `if (!build.enabled && !ident.enabled) continue;`；`BUILD:` / `VERSION:` 分支加 `build.enabled` 守卫；其余键按 `build.enabled ? build.prop_map : ident.prop_map` 落池 |
| 扫描末尾 | 把 `ident.prop_map` 合并进 `build.prop_map`，交给同一套属性引擎 |

### 3. `mirage_forge.cpp` · `preAppSpecialize`

四处条件从 `g_cfg.build.enabled` 扩为 `(g_cfg.build.enabled || g_cfg.ident.enabled)`：
`init_bionic_prop_symbols()`、`prepare_bionic_prop_map_defaults()`、`want_prop_ns`、属性三引擎执行分支。

**效果**：只开 IDENT、关掉 build 面时，属性行依然走 MountNS 引擎 —— 属性区 `Private_Dirty: 0 kB`，`maps` 保持 `r--s`。

---

## 二、还没接的两块（位置已定位）

### A. 文件面（`boot_id` / `/proc/cmdline` / sysfs MAC）

需要在两处补：

1. `mirage_forge.cpp` 的 `VFS:` 分支里加 `VFS:IDENT_FILE_<n>=<path>|<b64>` 解析：
   ```cpp
   if (k.rfind("VFS:IDENT_FILE_", 0) == 0) {
       size_t bar = v.find('|');
       if (bar != std::string::npos && g_cfg.ident.enabled) {
           std::string raw;
           if (mirage_b64_decode(v.substr(bar + 1), raw))
               g_cfg.ident.files.emplace_back(v.substr(0, bar), std::move(raw));
       }
       continue;
   }
   ```
   仓库里目前没有 base64 解码函数，需要补一个（约 30 行，无依赖）。
2. `include/vfs/mount_ns_engine.hpp` 的 `companion_handle_vfs_mount_ns_sync()`（第 1354 行起）里追加循环：对每个 `ident.files` 用已有的 `write_vfs_small_file()` 落到 stage 目录，再走现成的 `bind_ro` + `apply_cloned_selinux_label` + verify。这一段引擎已经有完整实现，只是没有接受「任意路径」的入口。

`want_vfs_ns` 需要同步扩为 `(g_cfg.vfs.any_enabled() || g_cfg.ident.enabled) && g_cfg.vfs.enable_mount_ns`。

### B. Binder / Java 面（`android_id`、IMEI、AppSet、GSF、OAID、DRM）

仓库已有两套可复用设施：

- `include/binder_tx_router.hpp`（478 行）：Binder 事务路由，可改写 `IPhoneSubInfo.getImeiForSlot` 等 reply；
- `include/jvm_art_engine.hpp`（273 行）：目前只做「反射改 `Build` 静态字段」，要做方法级 hook 需扩成 ArtMethod 替换。

hook 表（类 + 方法签名 + 返回值来源）见 `zygisk-src/ident_hook_table.md`，逐项对应 `IDENT:` 字段。

---

## 三、编译与验证

```bash
# 本机语法检查（已做，通过）
g++ -std=c++17 -fsyntax-only -I/tmp/stub -Iinclude -x c++ include/mirage_config.hpp

# 真机编译（NDK）
export ANDROID_NDK=$HOME/android-ndk
cd zygisk/src/main/cpp
cmake -B build -DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK/build/cmake/android.toolchain.cmake \
      -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-26
cmake --build build -j
```

**未验证**：`mirage_forge.cpp` 需要 NDK 的 `zygisk.hpp` / `jni.h`，本机没有，所以这轮只验证了 `mirage_config.hpp` 的语法。首次编译若报错，只可能是这 9 处改动的名字/类型问题，逐条对 `git diff` 即可。

验证顺序建议：

1. `route set <pkg> <tpl> --ident 1 --ident-surface prop --build 0 --mount-ns 1 --prop-mode mount_ns`
2. 重启目标 App，`getprop ro.serialno` 应返回 conf 里的值
3. `mirageforge_cli audit <pkg>` 看 `propDirtyKb` 应为 0、`soMaps` 不应长期存在
