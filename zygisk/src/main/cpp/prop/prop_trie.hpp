// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>
#include <sys/system_properties.h>

namespace mirage {

// ============================================================================
// AOSP Bionic prop_area / prop_bt / prop_info 二进制布局（Android 8 ~ 16 通用）
// ============================================================================
struct PropAreaHeaderRaw {
    uint32_t bytes_used;
    uint32_t serial;
    uint32_t magic;       // 0x504f5250 ("PROP")
    uint32_t version;     // 0xfc6ed0ab
    uint32_t reserved[28];
};
static_assert(sizeof(PropAreaHeaderRaw) == 128, "PropAreaHeaderRaw must be 128 bytes");

struct PropBtRaw {
    uint32_t namelen;
    uint32_t prop;        // 相对 data_ 的字节偏移，指向 PropInfoRaw
    uint32_t left;        // 相对 data_ 的字节偏移，指向左兄弟 PropBtRaw
    uint32_t right;       // 相对 data_ 的字节偏移，指向右兄弟 PropBtRaw
    uint32_t children;    // 相对 data_ 的字节偏移，指向子段 PropBtRaw 树根
    char name[1];         // 变长空终止段名（不含 '.'）
};
static_assert(offsetof(PropBtRaw, name) == 20, "PropBtRaw::name offset must be 20");

struct PropInfoRaw {
    uint32_t serial;
    union {
        char value[PROP_VALUE_MAX]; // PROP_VALUE_MAX == 92
        struct {
            char error_message[56];
            uint32_t offset;        // 相对本 PropInfoRaw 起始地址的长值字符串偏移
        } long_property;
    };
    char name[1];                   // 变长空终止完整属性名
};
static_assert(offsetof(PropInfoRaw, value) == 4, "PropInfoRaw::value offset mismatch");
static_assert(offsetof(PropInfoRaw, name) == 96, "PropInfoRaw::name offset mismatch");

constexpr uint32_t kPropAreaMagic   = 0x504f5250u;
constexpr uint32_t kPropAreaVersion = 0xfc6ed0abu;
constexpr uint32_t kPropLongFlag    = 1u << 16;
constexpr size_t   kPropBtHdrSize   = offsetof(PropBtRaw, name);
constexpr size_t   kPropInfoHdrSize = offsetof(PropInfoRaw, name);

struct PropAreaPatchResult {
    uint32_t patched_existing = 0;
    uint32_t inserted_new     = 0;
    uint32_t skipped          = 0;
};

bool is_valid_prop_area_header(const uint8_t *area_base, size_t area_len) noexcept;

bool write_prop_info_value(
    PropAreaHeaderRaw *hdr,
    uint8_t *data,
    size_t data_cap,
    uint32_t pi_off,
    const std::string &val,
    bool allow_alloc_long) noexcept;

PropAreaPatchResult patch_prop_area_buffer(
    uint8_t *area_base,
    size_t area_len,
    const std::vector<std::pair<std::string, std::string>> &kvs,
    bool allow_insert,
    std::vector<std::string> *out_touched_keys = nullptr);

// ============================================================================
// Android 9+ /dev/__properties__/property_info 二进制上下文解析器（带运行时自检）
// ============================================================================
class PropertyInfoContextResolver {
public:
    bool load_and_verify();
    bool is_loaded() const noexcept { return loaded_; }
    std::string resolve_context(const std::string &prop_name) const;

private:
    struct AreaHdr {
        uint32_t current_version;
        uint32_t minimum_supported_version;
        uint32_t size;
        uint32_t contexts_offset;
        uint32_t types_offset;
        uint32_t root_offset;
    };

    struct PropEntryRaw {
        uint32_t name_offset;
        uint32_t namelen;
        uint32_t context_index;
        uint32_t type_index;
    };

    struct TrieNodeRaw {
        uint32_t property_entry;
        uint32_t num_child_nodes;
        uint32_t child_nodes;
        uint32_t num_prefixes;
        uint32_t prefix_entries;
        uint32_t num_exact_matches;
        uint32_t exact_match_entries;
    };

    const TrieNodeRaw *find_child(const TrieNodeRaw *node, const char *seg, size_t seg_len, size_t limit) const;
    std::string context_by_index(uint32_t idx) const;

    bool loaded_ = false;
    std::vector<uint8_t> buf_;
};

std::string prop_path_basename(const std::string &path);
int open_prop_backing_file_ro(const std::string &vma_path) noexcept;

} // namespace mirage
