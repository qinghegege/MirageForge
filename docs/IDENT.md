# 标识符伪装层设计（IDENT）

**[返回主页](../README.md)** | **[配置参考](CONFIG.md)**

> 目标：把 MirageForge 现有的「按应用 · 私有挂载命名空间 · 零属性脏页」机制，从**设备面**（Build / prop / GL / VFS 节点）扩展到**标识符面**（序列号、IMEI/MEID、MAC、android_id、boot_id、GAID/OAID、IMSI/ICCID），并且保持同一套「进程内私有、宿主零残留、可审计」的约束。

---

## 1. 为什么不能照抄 COPG 的做法

COPG 的标识符实现是**纯进程内 Hook**：Zygisk 注入后在 App 进程里用自有 hook 引擎改 `TelephonyManager` / `WifiInfo` / 广告 ID provider 的返回值，唯一的文件层手段是把假的 `/proc/cpuinfo` 挂到进程里。它不碰 `unshare` / `nsenter`，也不改存储层真值。这条路线的三个已知代价：

| 代价 | 具体表现 |
| :--- | :--- |
| 挂载痕迹外露 | `/proc/cpuinfo` 的 bind mount 留在进程自己的 `mountinfo` 里，没有 NoMount 类模块时应用可自见，曾被反作弊判定为篡改 |
| 属性区脏页 | `:cow` 写入进程私有 COW 属性视图，该进程属性区出现 `Private_Dirty` 页 |
| 真值不变 | `/data/system/users/*/settings_secure.xml`、`/data/misc/wifi/*`、telephony 库均未改动，只是被 hook 的进程看不到 |

MirageForge 已经解决了这三件事里最难的「脏页」：`propMode=mount_ns` 的做法是**把属性区复制到私有 tmpfs、覆写后在私有命名空间只读 bind-mount 覆盖**，实测属性区 `Private_Dirty: 0 kB`、`maps` 保持 `r--s`。标识符层要复用的是同一套机制，而不是另起一套。

---

## 2. 三类可见面模型（P / V / B）

App 拿到一个标识符，只有三种途径。**决定用什么引擎的是「谁在读」**，不是「标识符叫什么名字」。

| 面 | 读取路径 | 数据在哪里 | 可用的 MirageForge 引擎 | 零脏页 |
| :--- | :--- | :--- | :--- | :--- |
| **P 面**（Property） | `__system_property_get` / `SystemProperties.get` / `svc` 裸读 | 属性区 `[__properties__]`（进程内映射） | 现成 `propMode`：`mount_ns` / `cow` / `hook` | ✅ `mount_ns` 下 0 KB |
| **V 面**（VFS 文件） | `open`/`read`：`/proc/cmdline`、`/sys/class/net/*/address`、`/proc/sys/kernel/random/boot_id` | 内核虚拟文件系统，进程自己可读 | 现成 VFS 引擎：私有 tmpfs stage + 只读 bind | ✅ 文件页，不计 `Private_Dirty` |
| **B 面**（Binder / Java） | `TelephonyManager.getImei`、`Settings.Secure.getString(ANDROID_ID)`、`WifiInfo.getMacAddress`、`AdvertisingIdClient` | **system_server / GMS 进程的内存**，App 只拿到 IPC 结果 | 只能进程内 Java hook（Zygisk 已有 `android.os.Build` 同步能力，可复用） | ❌ 必须 hook，与 mount 无关 |

**关键结论**：`/data` 下的 `settings_secure.xml`、`WifiConfigStore.xml` 对 App 不可读（SELinux + 权限），改这些文件对 App 完全无效；而 B 面的值在 system_server 内存里，纯挂载层永远改不到。所以「全内核级伪装所有标识符」不存在，正确的目标是**P/V 面走零脏页挂载、B 面走进程内 hook**，两侧共用同一份派生值。

---

## 3. 标识符落点矩阵

| 标识符 | P 面属性 | V 面文件 | B 面 hook | 默认可见面 |
| :--- | :--- | :--- | :--- | :--- |
| `serial` | `ro.serialno`、`ro.boot.serialno`、`ro.boot.baseband.serialno`、`persist.sys.serialno` | `/proc/cmdline` 的 `androidboot.serialno=` | `Build.getSerial()`、`Build.SERIAL` | prop + vfs |
| `imei` / `meid` | `ro.ril.oem.imei*`、`persist.radio.imei` | — | `TelephonyManager.getImei/getMeid/getDeviceId` | prop + hook |
| `mac_wlan0` | `ro.boot.wifimacaddr`、`persist.vendor.wifi.mac` | `/sys/class/net/wlan0/address`、`/sys/devices/virtual/net/wlan0/address` | `WifiInfo.getMacAddress()` | prop + vfs + hook |
| `mac_eth0` / `mac_bt` | `ro.boot.btmacaddr`、`persist.vendor.bt.mac` | `/sys/class/net/eth0/address`、`/sys/class/bluetooth/hci0/address` | `BluetoothAdapter.getAddress()` | prop + vfs |
| `android_id` | 无标准属性 | App 私有 `shared_prefs` / sqlite（可选 overlay） | `Settings.Secure.getString(ANDROID_ID)` | hook |
| `boot_id` | — | `/proc/sys/kernel/random/boot_id` | — | vfs |
| `gaid` / `oaid` | — | — | `AdvertisingIdClient.getAdvertisingIdInfo`、MSA / 厂商 OAID provider | hook |
| `subscriber_id` / `sim_serial` | `gsm.sim.operator.*` 辅助 | — | `TelephonyManager.getSubscriberId/getSimSerialNumber` | hook |
| `appset_id` / `gsf_id` | — | — | `AppSetIdClient.getAppSetIdInfo`、`Gservices.getString(android_id)` | hook |
| `drm_id` | — | — | `MediaDrm.getPropertyByteArray("deviceUniqueId")`（仅 Java 层） | hook |
| `randid` | — | — | 各 SDK 的 `UUID.randomUUID()` / 自封装 deviceId（逐 SDK 定点） | hook |

移动网络侧（基站、HLR、运营商计费）永远拿真 IMEI —— 这是 modem 与网络的协议事实，任何用户态模块都改不了，文档不承诺这一层。

---

## 4. 派生与一致性

所有值在 **Rust 侧编译期**生成，`apps/<pkg>.conf` 里落的是成品值。Zygisk 侧只负责「把值放到正确可见面」，不重复实现密码学 —— 两侧不会漂移。

```text
digest(label) = SHA-256( seed || 0x00 || pkg || 0x00 || label )
```

- `seed`：32 字节，每应用独立。CLI 在首次开启标识符层时从 `/dev/urandom` 生成；`identRotate=boot` 的路由由 `service.sh` 每次开机重生成。
- `label`：每个标识符一个独立 label（`serial` / `imei` / `mac_wlan0` / …），互不可反推；三个网络接口用三个 label，所以 MAC 天然不同（与真机一致）。
- 同一 `(seed, pkg, label)` 恒定 → 同一应用多次读取、多次重启都稳定；不同应用拿到不同值。

成型规则（全部带校验，见 `cli/src/identifiers.rs` 单测）：

| 标识符 | 规则 |
| :--- | :--- |
| `serial` | 模板 `IDENT_SERIAL_PREFIX`（如 `SM`/`R5C`）+ 8 位大写 hex，总长 ≤ 16；前缀留空则纯 8 位并标 `IDENT:DERIVED_SERIAL_PREFIX=1` |
| `imei` | `IDENT_IMEI_TAC`（8 位）+ 6 位 + Luhn 校验位 = 15 位；TAC 留空时首位取 3/8 并由摘要生成余位 |
| `meid` | 14 位大写 hex |
| `mac` | 前 3 字节用模板 `IDENT_MAC_OUI`（留空则取摘要），后 3 字节取摘要；首字节清 multicast、置 locally-administered |
| `android_id` | 16 位小写 hex |
| `boot_id` / `gaid` / `oaid` | RFC 4122 v4（`version=4`、`variant=10xx`），gaid/oaid 小写 |
| `subscriber_id` | MCC（460/310/440/234 之一）+ 10 位数字 |
| `sim_serial` | `8986` + 14 位 + Luhn = 19 位 |
| `/proc/cmdline` | **保留宿主其余字段**，只替换 `androidboot.serialno=` / `wifimacaddr=` / `btmacaddr=`，避免出现「cmdline 只剩一行」这种一眼假 |

---

## 5. 运行时流程

```text
preAppSpecialize
  ├─ processScope 裁决（smart / main_only / all / custom）
  ├─ 读 apps/<pkg>.conf，解析 META:ENABLE_IDENT / IDENT:* / VFS:IDENT_FILE_*
  ├─ 若 surface 含 vfs 且 META:ENABLE_MOUNT_NS=1：
  │    1) unshare(CLONE_NEWNS) + mount("/", MS_REC|MS_PRIVATE)
  │    2) 在 /data/local/tmp/.st_ns/<pid>/ 逐个 create staging 文件（0600，renameat 原子替换）
  │    3) setfscreatecon 克隆目标节点 SELinux 上下文
  │    4) bind mount 到目标路径，再 remount 成 MS_RDONLY|MS_NOSUID|MS_NODEV
  │    5) 读 /proc/self/mountinfo 自检：每个目标点都在且 source 落在 .st_ns
  ├─ 若 surface 含 prop：属性行（ro.serialno 等）交给现有三引擎，与 BUILD 段同批处理
  └─ 若 surface 含 hook：注册 Java hook 表（见 zygisk-src/ident_hook_table.md）
postAppSpecialize
  ├─ 卸载失败/降级时按 META:IDENT_FALLBACK（hook / skip）处理并写飞行记录仪
  └─ 满足零驻留条件时 DLCLOSE_MODULE_LIBRARY
```

`unshare` / `mount` 需要 `CAP_SYS_ADMIN`：Android 的 zygote 子进程在 specialize 之后已掉权，因此**必须在 `preAppSpecialize` 的 root 窗口内完成**；窗口不可用时由 Root Companion 以 `nsenter -t <pid> -m` 代做，仍失败则按 `IDENT_FALLBACK` 降级，绝不半开。

---

## 6. 零脏页与可观测性

| 指标 | 目标 | 验证方式 |
| :--- | :--- | :--- |
| 属性区脏页 | `Private_Dirty: 0 kB` | 现有 `mirageforge_cli audit <pkg>` 的 `propDirtyKb` |
| 属性映射权限 | `r--s`（保持 shared） | `smaps` 中 `/__properties__/` 行的 perms |
| 伪挂载来源 | 全部落在 `.st_ns` | `mountinfo` 的 root 列包含 `.st_ns` |
| 宿主污染 | `/proc/1/mountinfo` 零伪节点、`.st_ns` 零残留 | `audit` 的 `hostLeakedMounts` / `stageDirResidue` |
| 模块自载 | 零驻留模式下 `maps` 无 `mirage_forge` | `audit` 的 `soMaps` |

`mountinfo` 自隐（可选强化）：V 面挂在私有命名空间后，`/proc/self/mountinfo` 仍能读到这些节点。需要更隐蔽时，可把一份过滤后的 `mountinfo` 用同样的 stage + bind 手法覆盖给本进程 —— 代价是多一次 `open` 的路径一致性问题，默认关闭，靠 `META:IDENT_HIDE_MOUNTS=1` 显式开启。

### 6.1 机制实测（Linux 沙盒复核）

用同一套 syscall 在 Linux 用户态复核「私有 ns + 只读 bind」：

```sh
unshare -m sh -c 'mount --make-rprivate /; \
  mount --bind stage/fake target; \
  mount -o remount,bind,ro target; \
  cat target'
```

实测结果：

| 观察点 | 结果 |
| :--- | :--- |
| ns 内读 `target` | `fake_content` |
| ns 内 `mountinfo` 命中 | 1 条（预期内，见 6 节自隐说明） |
| 宿主读 `target` | `real_content`（零改动） |
| 宿主 `mountinfo` 命中 | 0 条（零残留） |
| 关闭 fd 后 `smaps` | **无该文件 VMA** —— `read()` 路径根本不建立映射，天然零私有脏页 |

这也解释了为什么 P 面比 V 面难：属性区是被进程**长期 mmap** 的共享段，改写它必然产生脏页，所以必须走「tmpfs 副本 + 只读 bind + `MAP_SHARED` 刷新映射」；而 V 面的文件读取本来就不留映射，挂载即可。

---

## 7. 配置与命令行

模板级（`templates/<id>.tpl`，属于「这台假设备是谁」）：

```json
{ "IDENT_SERIAL_PREFIX": "SM", "IDENT_IMEI_TAC": "35489110", "IDENT_MAC_OUI": "a4:50:46" }
```

路由级（`routes.db` 第 20 列，属于「这个应用看到什么」）：

```bash
# 开启：prop + vfs 两面，seed 现场随机生成，开机轮换
su -c "mirageforge_cli route set com.example.app vivo_x200_pro \
  --build 1 --gl 0 --vfs 1 --mount-ns 1 --prop-mode mount_ns \
  --ident 1 --ident-surface prop,vfs --ident-rotate boot \
  --ident-enabled serial,imei,mac_wlan0,android_id,boot_id"

# 查看某应用当前派生结果（与 conf 同源，只读）
su -c "mirageforge_cli ident show com.example.app"
su -c "mirageforge_cli ident show com.example.app --json"

# 手动轮换 boot 策略的种子（service.sh 开机自动执行一次）
su -c "mirageforge_cli ident rotate --rotate boot"
```

关闭标识符层时，`<pkg>.conf` 里不出现任何 `IDENT:` / `ro.serialno` 行（已验证零残留）。

---

## 8. 迁移与兼容

- `routes.db` 由 v4 19 列升为 **v5 20 列**，第 20 列为 URL-Safe Base64 的 `{"s":seed,"r":rotate,"u":surface,"e":enabled}`。旧表缺失第 20 列时整体按「关闭」处理，不影响任何现有路由。
- `IDENT_*` 模板字段全部 `#[serde(default)]`，旧 `.tpl` 文件不需要改写。
- `ident` 默认 `false`；不显式开启时编译产物与 1.4.0 完全一致（零侵入）。

---

## 9. 边界（写清楚，不承诺做不到的事）

1. **网络侧真值**：IMEI/IMSI 由 modem 与网络协商，模块只能改「本机谁在看」，改不了基站与运营商侧记录。
2. **GAID/OAID 的服务端签名**：GMS 侧存在签名校验的设备标识，进程内 hook 只能覆盖客户端读取路径。
3. **Android 11+ 的包可见性**：部分 B 面接口本身对普通应用返回空值，hook 一个「本来就该是空」的接口反而会制造不一致，因此默认不接管，需显式 `--ident-enabled` 打开。
4. **`/proc/cmdline` 覆盖**：保守策略是保留宿主字段只换 serial/mac；若某些 ROM 的 cmdline 里带校验和（`androidboot.vbmeta.digest`），必须保持其余字段不变，否则会引入新的不一致。
5. **SELinux**：staging 文件的上下文必须逐节点克隆；`system_file` 之外的类型（如 `sysfs`、`proc_security`）克隆失败时必须跳过该节点而不是强行挂载。
