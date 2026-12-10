// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cstdint>
#include <sys/system_properties.h>

namespace mirage {

using T_PropCallback    = void (*)(void *cookie, const char *name, const char *value, uint32_t serial);
using T_ForeachCallback = void (*)(const prop_info *pi, void *cookie);

extern const prop_info *(*orig_system_property_find)(const char *name);
extern void (*orig_system_property_read_callback)(const prop_info *pi, T_PropCallback callback, void *cookie);
extern int (*orig_system_property_read)(const prop_info *pi, char *name, char *value);
extern int (*orig_system_property_get)(const char *name, char *value);
extern int (*orig_system_property_foreach)(T_ForeachCallback propfn, void *cookie);
extern const prop_info *(*orig_system_property_find_nth)(unsigned n);

void init_bionic_prop_symbols();
bool needs_prop_plt_hooks() noexcept;
void prepare_bionic_prop_map_defaults();
void freeze_bionic_prop_arena();

const prop_info *hook_system_property_find(const char *name);
void hook_system_property_read_callback(const prop_info *pi, T_PropCallback callback, void *cookie);
int hook_system_property_read(const prop_info *pi, char *name, char *value);
int hook_system_property_get(const char *name, char *value);
int hook_system_property_foreach(T_ForeachCallback propfn, void *cookie);
const prop_info *hook_system_property_find_nth(unsigned n);

} // namespace mirage
