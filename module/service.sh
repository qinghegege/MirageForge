#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2025-2026 jjh138792
# MirageForge: https://github.com/jjh138792/MirageForge

MODDIR="${0%/*}"
CLI="$MODDIR/bin/mirageforge_cli"

# 1. 等待系统完全开机且 /data 解密就绪
while [ "$(getprop sys.boot_completed)" != "1" ]; do
  sleep 2
done

# 等待 /data/system/packages.list 就绪（最多 20 秒）
WAIT_TRY=0
while [ ! -f "/data/system/packages.list" ] && [ "$WAIT_TRY" -lt 10 ]; do
  sleep 2
  WAIT_TRY=$((WAIT_TRY + 1))
done

# 2. 清理上次开机遗留的临时挂载暂存目录
rm -rf /data/local/tmp/.st_ns 2>/dev/null

# 3. 初始化配置目录并拉起统一守护中枢（flock 单实例守卫 + 私有 UDS IPC + inotify 监听）
if [ -x "$CLI" ]; then
  "$CLI" init >/dev/null 2>&1

  # 3.1 标识符轮换：仅对 identRotate=boot 的路由重新派生种子并重编译 conf
  "$CLI" ident rotate --rotate boot >/dev/null 2>&1

  nohup "$CLI" daemon >/dev/null 2>&1 &
fi
