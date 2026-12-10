cmake_minimum_required(VERSION 3.18.1)
project("mirage_forge" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(MIRAGE_SOURCES
    mirage_forge.cpp

    core/config.cpp
    core/logger.cpp
    core/process_scope.cpp
    core/companion_uds.cpp

    prop/prop_trie.cpp
    prop/cow_prop.cpp
    prop/bionic_prop.cpp

    vfs/fd_cloak.cpp
    vfs/vfs_common.cpp
    vfs/cpu_topology.cpp
    vfs/mem_sysinfo.cpp
    vfs/proc_cloak.cpp
    vfs/io_hooks.cpp
    vfs/mount_ns_common.cpp
    vfs/mount_ns_prop.cpp
    vfs/mount_ns_topo.cpp
    vfs/mount_ns_vfs.cpp

    graphics/gles_hook.cpp
    graphics/vulkan_hook.cpp
    graphics/opencl_hook.cpp

    java/binder_tx_router.cpp
    java/mediadrm_hook.cpp
    java/jvm_art.cpp

    linker/elf_got_patcher.cpp
    linker/linker_plt.cpp

    companion/companion_handler.cpp
)

add_library(mirage_forge SHARED ${MIRAGE_SOURCES})

target_include_directories(mirage_forge PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

target_compile_options(mirage_forge PRIVATE
    -fno-exceptions
    -fno-rtti
    -fvisibility=hidden
    -fvisibility-inlines-hidden
    -Wall
    -Wextra
    -Wno-unused-parameter
    -Wno-invalid-offsetof
    -O3
    -flto=thin
    -ffunction-sections
    -fdata-sections
)

target_link_options(mirage_forge PRIVATE
    -flto=thin
    -Wl,--gc-sections
    -Wl,--exclude-libs,ALL
    -Wl,-s
)

target_link_libraries(mirage_forge PRIVATE
    log
    dl
)
