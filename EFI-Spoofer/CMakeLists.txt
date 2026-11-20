cmake_minimum_required(VERSION 3.16)

set(CMAKE_CXX_COMPILER /usr/bin/g++)
set(CMAKE_C_COMPILER /usr/bin/gcc)

project(hwid C)

include_directories(/usr/include/efi)
include_directories(/usr/include/efi/x86_64)
include_directories(/usr/include/efi/protocol)

link_directories(/usr/lib)

set(COMMONFLAGS "-DGNU_EFI_USE_MS_ABI -fno-stack-protector -fpic -fshort-wchar -mno-red-zone -Wall -Wextra -O2")
set(LDFLAGS "-Wl,-nostdlib -Wl,-znocombreloc -Wl,-T,/usr/lib/elf_x86_64_efi.lds -Wl,-shared -Wl,-Bsymbolic,/usr/lib/crt0-efi-x86_64.o -Wl,-lefi -Wl,-lgnuefi")

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} --std=c11 ${COMMONFLAGS}")

# ============================================================
# hwid_rt.efi — Runtime Driver (subsystem 12)
# Persists after ExitBootServices in runtime memory
# ============================================================

set(RT_SOURCES
    src/main.c
    src/runtime.c
    src/efivar.c
    src/finder.c
    src/patch.c
    src/smbios.c
    src/nic.c
    src/disk.c
    src/tpm.c
    src/wbcl.c
    src/hooks.c
    src/hob.c
    src/utils.c
)

add_library(hwid_rt SHARED ${RT_SOURCES})
target_link_libraries(hwid_rt ${LDFLAGS})

add_custom_command(
    TARGET hwid_rt POST_BUILD
    COMMAND ${CMAKE_OBJCOPY} -j .text -j .sdata -j .data -j .rodata -j .dynamic -j .dynsym -j .rel -j .rela -j .reloc --target=efi-rtdrv-x86_64 libhwid_rt.so hwid_rt.efi
)

# ============================================================
# loader.efi — Boot Application (subsystem 10)
# Loaded by PreLoader, loads hwid_rt.efi, chains bootmgfw.efi
# ============================================================

add_library(loader SHARED src/loader.c)
target_link_libraries(loader ${LDFLAGS})

add_custom_command(
    TARGET loader POST_BUILD
    COMMAND ${CMAKE_OBJCOPY} -j .text -j .sdata -j .data -j .rodata -j .dynamic -j .dynsym -j .rel -j .rela -j .reloc --target=efi-app-x86_64 libloader.so loader.efi
)

# ============================================================
# Legacy: hwid.efi — Single-file application (for compatibility)
# ============================================================

add_library(hwid SHARED ${RT_SOURCES})
target_link_libraries(hwid ${LDFLAGS})

add_custom_command(
    TARGET hwid POST_BUILD
    COMMAND ${CMAKE_OBJCOPY} -j .text -j .sdata -j .data -j .rodata -j .dynamic -j .dynsym -j .rel -j .rela -j .reloc --target=efi-app-x86_64 libhwid.so hwid.efi
)
