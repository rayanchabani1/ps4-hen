#include <ps4.h>

#include "config_struct.h"
#include "offsets.h"

#include "kpayloads.h"

#include "kpayload.inc.c"

#define KERNEL_BASE_FILE 0xFFFFFFFF82200000

#define patch_macro(x)                                                                           \
  kernel_base = &((uint8_t *)__readmsr(0xC0000082))[-K##x##_XFAST_SYSCALL];                      \
  kernel_ptr = (uint8_t *)kernel_base;                                                           \
  uart_patch = &kernel_ptr[K##x##_UART_PATCH];                                                   \
  copyin_patch_1 = &kernel_ptr[K##x##_COPYIN_PATCH_1];                                           \
  copyin_patch_2 = &kernel_ptr[K##x##_COPYIN_PATCH_2];                                           \
  copyout_patch_1 = &kernel_ptr[K##x##_COPYOUT_PATCH_1];                                         \
  copyout_patch_2 = &kernel_ptr[K##x##_COPYOUT_PATCH_2];                                         \
  copyinstr_patch_1 = &kernel_ptr[K##x##_COPYINSTR_PATCH_1];                                     \
  copyinstr_patch_2 = &kernel_ptr[K##x##_COPYINSTR_PATCH_2];                                     \
  copyinstr_patch_3 = &kernel_ptr[K##x##_COPYINSTR_PATCH_3];                                     \
  setlogin_patch = &kernel_ptr[K##x##_SETLOGIN_PATCH];                                           \
  pfs_signature_check_patch = &kernel_ptr[K##x##_PFS_SIGNATURE_CHECK_PATCH];                     \
  debug_rif_patch_1 = &kernel_ptr[K##x##_DEBUG_RIF_PATCH_1];                                     \
  debug_rif_patch_2 = &kernel_ptr[K##x##_DEBUG_RIF_PATCH_2];                                     \
  debug_settings_error_patch_1 = &kernel_ptr[K##x##_DEBUG_SETTINGS_ERROR_PATCH_1];               \
  debug_settings_error_patch_2 = &kernel_ptr[K##x##_DEBUG_SETTINGS_ERROR_PATCH_2];               \
  depth_limit_patch = &kernel_ptr[K##x##_DEPTH_LIMIT_PATCH];

#define install_macro(x)                                                    \
  kernel_base = &((uint8_t *)__readmsr(0xC0000082))[-K##x##_XFAST_SYSCALL]; \
  kernel_ptr = (uint8_t *)kernel_base;                                      \
  kernel_pmap_store = &kernel_ptr[K##x##_PMAP_STORE];                       \
  pmap_protect_p_patch = &kernel_ptr[K##x##_PMAP_PROTECT_P];                \
  pmap_protect = (void *)(kernel_base + K##x##_PMAP_PROTECT);

struct kpayload_payload_header {
  uint64_t signature;
  size_t entrypoint_offset;
};

struct kpayload_payload_info {
  uint16_t fw_version;
  struct configuration config;
  uint8_t *buffer;
  size_t size;
};

struct kpayload_install_payload_args {
  void *syscall_handler;
  struct kpayload_payload_info *kpayload_payload_info;
};

static int kpayload_patches(struct thread *td, struct kpayload_firmware_args *args) {
  UNUSED(td);
  void *kernel_base;
  uint8_t *kernel_ptr;
  uint8_t *kmem;

  uint8_t *uart_patch;
  uint8_t *copyin_patch_1;
  uint8_t *copyin_patch_2;
  uint8_t *copyout_patch_1;
  uint8_t *copyout_patch_2;
  uint8_t *copyinstr_patch_1;
  uint8_t *copyinstr_patch_2;
  uint8_t *copyinstr_patch_3;
  uint8_t *setlogin_patch;
  uint8_t *pfs_signature_check_patch;
  uint8_t *debug_rif_patch_1;
  uint8_t *debug_rif_patch_2;
  uint8_t *debug_settings_error_patch_1;
  uint8_t *debug_settings_error_patch_2;
  uint8_t *depth_limit_patch;

  uint16_t fw_version = args->kpayload_firmware_info->fw_version;

  build_kpayload(fw_version, patch_macro);

  uint64_t cr0 = readCr0();
  writeCr0(cr0 & ~X86_CR0_WP);

  kmem = (uint8_t *)uart_patch;
  kmem[0] = 0x00;

  kmem = (uint8_t *)copyin_patch_1;
  kmem[0] = 0xEB;
  kmem[1] = 0x00;

  if (fw_version >= 550) {
    kmem = (uint8_t *)copyin_patch_2;
    kmem[0] = 0xEB;
    kmem[1] = 0x01;
  }

  kmem = (uint8_t *)copyout_patch_1;
  kmem[0] = 0xEB;
  kmem[1] = 0x00;

  if (fw_version >= 550) {
    kmem = (uint8_t *)copyout_patch_2;
    kmem[0] = 0xEB;
    kmem[1] = 0x01;
  }

  kmem = (uint8_t *)copyinstr_patch_1;
  kmem[0] = 0xEB;
  kmem[1] = 0x00;

  if (fw_version >= 550) {
    kmem = (uint8_t *)copyinstr_patch_2;
    kmem[0] = 0xEB;
    kmem[1] = 0x01;
  }

  kmem = (uint8_t *)copyinstr_patch_3;
  kmem[0] = 0xEB;
  kmem[1] = 0x00;

  kmem = (uint8_t *)setlogin_patch;
  kmem[0] = 0x48;
  kmem[1] = 0x31;
  kmem[2] = 0xC0;
  kmem[3] = 0xEB;
  kmem[4] = 0x00;

  kmem = (uint8_t *)pfs_signature_check_patch;
  kmem[0] = 0x31;
  kmem[1] = 0xC0;
  kmem[2] = 0xC3;

  kmem = (uint8_t *)debug_rif_patch_1;
  kmem[0] = 0xB0;
  kmem[1] = 0x01;
  kmem[2] = 0xC3;

  kmem = (uint8_t *)debug_rif_patch_2;
  kmem[0] = 0xB0;
  kmem[1] = 0x01;
  kmem[2] = 0xC3;

  kmem = (uint8_t *)debug_settings_error_patch_1;
  kmem[0] = 0x00;
  kmem[1] = 0x00;
  kmem[2] = 0x00;
  kmem[3] = 0x00;

  kmem = (uint8_t *)debug_settings_error_patch_2;
  kmem[0] = 0x00;
  kmem[1] = 0x00;
  kmem[2] = 0x00;
  kmem[3] = 0x00;

  kmem = (uint8_t *)depth_limit_patch;
  kmem[0] = 0x40;

  writeCr0(cr0);

  return 0;
}

static void get_memory_dump2(uintptr_t addr, void *out, uint64_t outsz) {
  uint8_t *pout = (uint8_t *)out;
  uint8_t *paddr = (uint8_t *)addr;
  for (uint64_t o = 0; o < outsz; o++) {
    pout[o] = paddr[o];
  }
}

static uint64_t get_kernel_size(uint64_t kernel_base) {
  uint16_t elf_header_size;
  uint16_t elf_header_entry_size;
  uint16_t num_of_elf_entries;

  get_memory_dump2(kernel_base + 0x34, &elf_header_size, sizeof(uint16_t));
  get_memory_dump2(kernel_base + 0x34 + sizeof(uint16_t), &elf_header_entry_size, sizeof(uint16_t));
  get_memory_dump2(kernel_base + 0x34 + (sizeof(uint16_t) * 2), &num_of_elf_entries, sizeof(uint16_t));

  uint64_t max = 0;
  for (int i = 0; i < num_of_elf_entries; i++) {
    uint64_t temp_memsz;
    uint64_t temp_vaddr;
    uint64_t temp_align;
    uint64_t temp_max;

    uint64_t memsz_offset = elf_header_size + (i * elf_header_entry_size) + 0x28;
    uint64_t vaddr_offset = elf_header_size + (i * elf_header_entry_size) + 0x10;
    uint64_t align_offset = elf_header_size + (i * elf_header_entry_size) + 0x30;
    get_memory_dump2(kernel_base + memsz_offset, &temp_memsz, sizeof(uint64_t));
    get_memory_dump2(kernel_base + vaddr_offset, &temp_vaddr, sizeof(uint64_t));
    get_memory_dump2(kernel_base + align_offset, &temp_align, sizeof(uint64_t));

    temp_vaddr -= kernel_base;
    temp_vaddr += KERNEL_BASE_FILE;

    temp_max = (temp_vaddr + temp_memsz + (temp_align - 1)) & ~(temp_align - 1);

    if (temp_max > max) {
      max = temp_max;
    }
  }

  return max - KERNEL_BASE_FILE;
}

static uint64_t *u64_Scan(const void *module, uint64_t size_of_image, uint64_t value) {
  if (!module || size_of_image < sizeof(uint64_t)) {
    return 0;
  }
  const uint8_t *scanBytes = (const uint8_t *)module;
  for (uint64_t i = 0; i <= size_of_image - sizeof(uint64_t); ++i) {
    uint64_t currentValue = 0;
    memcpy(&currentValue, &scanBytes[i], sizeof(currentValue));
    if (currentValue == value) {
      return (uint64_t *)&scanBytes[i];
    }
  }
  return 0;
}

static int kpayload_install_payload(struct thread *td, struct kpayload_install_payload_args *args) {
  UNUSED(td);
  void *kernel_base;
  uint8_t *kernel_ptr;
  uint8_t *kmem;

  void *kernel_pmap_store;
  uint8_t *pmap_protect_p_patch;
  uint8_t *payload_buffer;

  void (*pmap_protect)(void *pmap, uint64_t sva, uint64_t eva, uint8_t pr);

  uint16_t fw_version = args->kpayload_payload_info->fw_version;
  struct configuration config = args->kpayload_payload_info->config;

  build_kpayload(fw_version, install_macro);

  const uint64_t kptr = (uint64_t)kernel_ptr;
  const uint64_t kernelsz = get_kernel_size(kptr);
  if (!kptr || !kernelsz) {
    return -1;
  }
  const uint64_t SCE_RELA_tag = 0x6100002F;
  const uintptr_t *sce_reloc = u64_Scan(kernel_base, kernelsz, SCE_RELA_tag);
  payload_buffer = 0;
  if (sce_reloc) {
    payload_buffer = (uint8_t *)(kptr + (sce_reloc[1] - KERNEL_BASE_FILE));
  } else {
    return -1;
  }
  if (!payload_buffer) {
    return -1;
  }

  uint8_t *payload_data = args->kpayload_payload_info->buffer;
  size_t payload_size = args->kpayload_payload_info->size;

  struct kpayload_payload_header *payload_header = (struct kpayload_payload_header *)payload_data;

  if (!payload_data || payload_size < sizeof(struct kpayload_payload_header) ||
      payload_header->signature != 0x5041594C4F414458ull) {
    return -1;
  }

  uint64_t cr0 = readCr0();
  writeCr0(cr0 & ~X86_CR0_WP);

  memset(payload_buffer, '\0', PAGE_SIZE);
  memcpy(payload_buffer, payload_data, payload_size);

  uint64_t sss = ((uint64_t)payload_buffer) & ~(uint64_t)(PAGE_SIZE - 1);
  uint64_t eee = ((uint64_t)payload_buffer + payload_size + PAGE_SIZE - 1) & ~(uint64_t)(PAGE_SIZE - 1);

  kmem = (uint8_t *)pmap_protect_p_patch;
  kmem[0] = 0xEB;
  pmap_protect(kernel_pmap_store, sss, eee, 7);
  kmem[0] = 0x75;

  writeCr0(cr0);

  int (*payload_entrypoint)(uint16_t, struct configuration);
  *((void **)&payload_entrypoint) = (void *)(&payload_buffer[payload_header->entrypoint_offset]);

  return payload_entrypoint(fw_version, config);
}

static int kpayload_exploit_fixes(struct thread *td, struct kpayload_firmware_args *args) {
  UNUSED(td);
  void *kernel_base;
  uint8_t *kernel_ptr;
  uint8_t *kmem;

  uint16_t fw_version = args->kpayload_firmware_info->fw_version;

  build_kpayload(fw_version, kernel_ptr_macro);

  uint64_t cr0 = readCr0();
  writeCr0(cr0 & ~X86_CR0_WP);

  if (fw_version == 474) {
    kmem = (uint8_t *)&kernel_ptr[0x0073A6A0]; kmem[0] = 0x55;
    kmem = (uint8_t *)&kernel_ptr[0x00149CCD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00149C0D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00149C51]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00149D4D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00149D91]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00149F2D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0014A39D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0014A45D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003DD4B3]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x003DD4E5]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003DD4DC]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x003DD4D1]; kmem[0] = 0x48; kmem[1] = 0x3B; kmem[2] = 0x90; kmem[3] = 0xE0; kmem[4] = 0x00; kmem[5] = 0x00; kmem[6] = 0x00; kmem[7] = 0xEB; kmem[8] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00113B73]; kmem[0] = 0xE8; kmem[1] = 0xB8; kmem[2] = 0x65; kmem[3] = 0x13;
    kmem = (uint8_t *)&kernel_ptr[0x00113B7E]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00397878]; kmem[0] = 0xEB; kmem[1] = 0x04; kmem[2] = 0x13; kmem[3] = 0x07; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x003D05AE]; kmem[0] = 0x90; kmem[1] = 0xE9; kmem[2] = 0x51; kmem[3] = 0x03; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000686A0]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3; kmem[4] = 0x04; kmem[5] = 0x25; kmem[6] = 0x00; kmem[7] = 0x00; kmem[8] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x001413A4]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x001413A7]; kmem[0] = 0x37;
  } else if (fw_version == 500 || fw_version == 501) {
    kmem = (uint8_t *)&kernel_ptr[0x00766FE0]; kmem[0] = 0x55;
    kmem = (uint8_t *)&kernel_ptr[0x00000ABD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EA36D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EA3B1]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EA42D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EA471]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EA60D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EAA3D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EAAFD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00000493]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C5]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000004BC]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B1]; kmem[0] = 0x48; kmem[1] = 0x3B; kmem[2] = 0x90; kmem[3] = 0xE0; kmem[4] = 0x00; kmem[5] = 0x00; kmem[6] = 0x00; kmem[7] = 0xEB; kmem[8] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00054A72]; kmem[0] = 0xE8; kmem[1] = 0xA9; kmem[2] = 0xAD; kmem[3] = 0x2A;
    kmem = (uint8_t *)&kernel_ptr[0x00054A7D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001A3AF8]; kmem[0] = 0xEB; kmem[1] = 0x04; kmem[2] = 0x8A; kmem[3] = 0x06; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00237E2A]; kmem[0] = 0x90; kmem[1] = 0xE9; kmem[2] = 0xC0; kmem[3] = 0x01; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x002B2350]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3; kmem[4] = 0x04; kmem[5] = 0x25; kmem[6] = 0x00; kmem[7] = 0x00; kmem[8] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x0013D510]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x0013D513]; kmem[0] = 0x37;
  } else if (fw_version == 503) {
    kmem = (uint8_t *)&kernel_ptr[0x007673A0]; kmem[0] = 0x55;
    kmem = (uint8_t *)&kernel_ptr[0x00000ABD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EA47D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EA4C1]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EA53D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EA581]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EA71D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EAB4D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EAC0D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00000493]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C5]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000004BC]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B1]; kmem[0] = 0x48; kmem[1] = 0x3B; kmem[2] = 0x90; kmem[3] = 0xE0; kmem[4] = 0x00; kmem[5] = 0x00; kmem[6] = 0x00; kmem[7] = 0xEB; kmem[8] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00054A72]; kmem[0] = 0xE8; kmem[1] = 0x39; kmem[2] = 0xB1; kmem[3] = 0x2A;
    kmem = (uint8_t *)&kernel_ptr[0x00054A7D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001A3C08]; kmem[0] = 0xEB; kmem[1] = 0x04; kmem[2] = 0x8A; kmem[3] = 0x06; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00237F3A]; kmem[0] = 0x90; kmem[1] = 0xE9; kmem[2] = 0xC0; kmem[3] = 0x01; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x002B2620]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3; kmem[4] = 0x04; kmem[5] = 0x25; kmem[6] = 0x00; kmem[7] = 0x00; kmem[8] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x0013D620]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x0013D623]; kmem[0] = 0x37;
  } else if (fw_version == 505 || fw_version == 507) {
    kmem = (uint8_t *)&kernel_ptr[0x007673E0]; kmem[0] = 0x55;
    kmem = (uint8_t *)&kernel_ptr[0x00000ABD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EA47D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EA4C1]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EA53D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EA581]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EA71D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EAB4D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001EAC0D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00000493]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C5]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000004BC]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B1]; kmem[0] = 0x48; kmem[1] = 0x3B; kmem[2] = 0x90; kmem[3] = 0xE0; kmem[4] = 0x00; kmem[5] = 0x00; kmem[6] = 0x00; kmem[7] = 0xEB; kmem[8] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00054A72]; kmem[0] = 0xE8; kmem[1] = 0x39; kmem[2] = 0xB1; kmem[3] = 0x2A;
    kmem = (uint8_t *)&kernel_ptr[0x00054A7D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001A3C08]; kmem[0] = 0xEB; kmem[1] = 0x04; kmem[2] = 0x8A; kmem[3] = 0x06; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00237F3A]; kmem[0] = 0x90; kmem[1] = 0xE9; kmem[2] = 0xC0; kmem[3] = 0x01; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x002B2620]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3; kmem[4] = 0x04; kmem[5] = 0x25; kmem[6] = 0x00; kmem[7] = 0x00; kmem[8] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x0013D620]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x0013D623]; kmem[0] = 0x37;
  } else if (fw_version == 550) {
    kmem = (uint8_t *)&kernel_ptr[0x0077F860]; kmem[0] = 0x55;
    kmem = (uint8_t *)&kernel_ptr[0x00000AED]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0040590D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00405951]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x004059CD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00405A11]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00405BBD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0040606D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0040613D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C6]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x000004BD]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000107C2]; kmem[0] = 0xE8; kmem[1] = 0x79; kmem[2] = 0x62; kmem[3] = 0x3C;
    kmem = (uint8_t *)&kernel_ptr[0x000107CD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0002EE98]; kmem[0] = 0xEB; kmem[1] = 0x04; kmem[2] = 0x25; kmem[3] = 0x06; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x0006390A]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x00400130]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x003C25D9]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x003C25DC]; kmem[0] = 0x37;
  } else if (fw_version == 553) {
    kmem = (uint8_t *)&kernel_ptr[0x0077F760]; kmem[0] = 0x55;
    kmem = (uint8_t *)&kernel_ptr[0x00000AED]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0040580D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00405851]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x004058CD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00405911]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00405ABD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00405F6D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0040603D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C6]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x000004BD]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000107C2]; kmem[0] = 0xE8; kmem[1] = 0x79; kmem[2] = 0x61; kmem[3] = 0x3C;
    kmem = (uint8_t *)&kernel_ptr[0x000107CD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0002EE98]; kmem[0] = 0xEB; kmem[1] = 0x04; kmem[2] = 0x25; kmem[3] = 0x06; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x0006390A]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x00400030]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x003C24D9]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x003C24DC]; kmem[0] = 0x37;
  } else if (fw_version == 555) {
    kmem = (uint8_t *)&kernel_ptr[0x0077FDE0]; kmem[0] = 0x55;
    kmem = (uint8_t *)&kernel_ptr[0x00000AED]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00405BCD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00405C11]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00405C8D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00405CD1]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00405E7D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0040632D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x004063FD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C6]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x000004BD]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000107C2]; kmem[0] = 0xE8; kmem[1] = 0x39; kmem[2] = 0x65; kmem[3] = 0x3C;
    kmem = (uint8_t *)&kernel_ptr[0x000107CD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0002EE98]; kmem[0] = 0xEB; kmem[1] = 0x04; kmem[2] = 0x25; kmem[3] = 0x06; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x0006390A]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x004003F0]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x003C2899]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x003C289C]; kmem[0] = 0x37;
  } else if (fw_version == 556) {
    kmem = (uint8_t *)&kernel_ptr[0x00788780]; kmem[0] = 0x55;
    kmem = (uint8_t *)&kernel_ptr[0x00000ADD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0011464D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00114691]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0011470D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00114751]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001148FD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00114DAD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00114E7D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C6]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x000004BD]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000290E2]; kmem[0] = 0xE8; kmem[1] = 0x69; kmem[2] = 0x2B; kmem[3] = 0x27;
    kmem = (uint8_t *)&kernel_ptr[0x000290ED]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00352258]; kmem[0] = 0xEB; kmem[1] = 0x04; kmem[2] = 0x95; kmem[3] = 0x06; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x0027F65A]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x0001A810]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x0024026D]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x00240270]; kmem[0] = 0x37;
  } else if (fw_version == 600 || fw_version == 602) {
    kmem = (uint8_t *)&kernel_ptr[0x00000ADD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0011464D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00114691]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0011470D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00114751]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001148FD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00114DAD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00114E7D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C6]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x000004BD]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000290E2]; kmem[0] = 0xE8; kmem[1] = 0x69; kmem[2] = 0x2B; kmem[3] = 0x27;
    kmem = (uint8_t *)&kernel_ptr[0x000290ED]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00352258]; kmem[0] = 0xEB; kmem[1] = 0x04; kmem[2] = 0x95; kmem[3] = 0x06; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x0027F65A]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x0001A810]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x0024026D]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x00240270]; kmem[0] = 0x37;
  } else if (fw_version == 620) {
    kmem = (uint8_t *)&kernel_ptr[0x00000ADD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0011464D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00114691]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0011470D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00114751]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001148FD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00114DAD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00114E7D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C6]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x000004BD]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000290E2]; kmem[0] = 0xE8; kmem[1] = 0x89; kmem[2] = 0x2B; kmem[3] = 0x27;
    kmem = (uint8_t *)&kernel_ptr[0x000290ED]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00352278]; kmem[0] = 0xEB; kmem[1] = 0x04; kmem[2] = 0x95; kmem[3] = 0x06; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x0027F67A]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x0001A810]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x0024026D]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x00240270]; kmem[0] = 0x37;
  } else if (fw_version == 650 || fw_version == 651) {
    kmem = (uint8_t *)&kernel_ptr[0x0063C50E]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000ACD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003C114D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003C1191]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003C120D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003C1251]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003C13FD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003C18AD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003C197D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0063CE0F]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C6]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x000004BD]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x0010BB20]; kmem[0] = 0xE8; kmem[1] = 0xBB; kmem[2] = 0x1B; kmem[3] = 0xFC; kmem[4] = 0xFF;
    kmem = (uint8_t *)&kernel_ptr[0x0010BB27]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00451A08]; kmem[0] = 0xEB; kmem[1] = 0x04; kmem[2] = 0x68; kmem[3] = 0x06; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x001D801E]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x001D85AA]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x00419F20]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x000AB57A]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x000AB57D]; kmem[0] = 0x37;
  } else if (fw_version >= 670 && fw_version <= 672) {
    kmem = (uint8_t *)&kernel_ptr[0x0063C8CE]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000ACD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003C14FD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003C1541]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003C15BD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003C1601]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003C17AD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003C1C5D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003C1D2D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0063D1CF]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C6]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x000004BD]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B2]; kmem[0] = 0x48; kmem[1] = 0x3B; kmem[2] = 0x90; kmem[3] = 0xE8;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x0010BED0]; kmem[0] = 0xE8; kmem[1] = 0xBB; kmem[2] = 0x1B; kmem[3] = 0xFC; kmem[4] = 0xFF;
    kmem = (uint8_t *)&kernel_ptr[0x0010BED7]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00451DB8]; kmem[0] = 0xEB; kmem[1] = 0x04; kmem[2] = 0x68; kmem[3] = 0x06; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x001D83CE]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x001D895A]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x0041A2D0]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x000AB57A]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x000AB57D]; kmem[0] = 0x37;
  } else if (fw_version >= 700 && fw_version <= 702) {
    kmem = (uint8_t *)&kernel_ptr[0x0063A160]; kmem[0] = 0x55;
    kmem = (uint8_t *)&kernel_ptr[0x0063ACC0]; kmem[0] = 0x8B; kmem[1] = 0x05; kmem[2] = 0x32; kmem[3] = 0x09;
    kmem = (uint8_t *)&kernel_ptr[0x00639F10]; kmem[0] = 0x55; kmem[1] = 0x48; kmem[2] = 0x89; kmem[3] = 0xE5;
    kmem = (uint8_t *)&kernel_ptr[0x0063A6E0]; kmem[0] = 0x55; kmem[1] = 0x48; kmem[2] = 0x89; kmem[3] = 0xE5;
    kmem = (uint8_t *)&kernel_ptr[0x0030F137]; kmem[0] = 0x74;
    kmem = (uint8_t *)&kernel_ptr[0x0029EEC4]; kmem[0] = 0x15; kmem[1] = 0x02;
    kmem = (uint8_t *)&kernel_ptr[0x0002F295]; kmem[0] = 0xC7;
    kmem = (uint8_t *)&kernel_ptr[0x0002F1A0]; kmem[0] = 0xC6;
    kmem = (uint8_t *)&kernel_ptr[0x0002F741]; kmem[0] = 0xCE;
    kmem = (uint8_t *)&kernel_ptr[0x0063ACCE]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000ACD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0002EF8D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0002EFD1]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0002F04D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0002F091]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0002F23D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0002F6ED]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0002F7BD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0063B5EF]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C6]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x000004BD]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B2]; kmem[0] = 0x48; kmem[1] = 0x3B; kmem[2] = 0x90; kmem[3] = 0xE8;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00087B70]; kmem[0] = 0xE8; kmem[1] = 0x7B; kmem[2] = 0x12; kmem[3] = 0x03; kmem[4] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00087B77]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00264C08]; kmem[0] = 0xEB; kmem[1] = 0x04; kmem[2] = 0x00; kmem[3] = 0x00; kmem[4] = 0x00; kmem[5] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00094EC1]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x0009547B]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x002F2C20]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x001D2336]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x001D2339]; kmem[0] = 0x37;
  } else if (fw_version >= 750 && fw_version <= 755) {
    kmem = (uint8_t *)&kernel_ptr[0x0028FA55]; kmem[0] = 0xC7;
    kmem = (uint8_t *)&kernel_ptr[0x0028F960]; kmem[0] = 0xC6;
    kmem = (uint8_t *)&kernel_ptr[0x0028FF01]; kmem[0] = 0xCE;
    kmem = (uint8_t *)&kernel_ptr[0x00637394]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000ADD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0028F74D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0028F791]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0028F80D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0028F851]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0028F9FD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0028FEAD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0028FF7D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00637CCF]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C6]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x000004BD]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B2]; kmem[0] = 0x48; kmem[1] = 0x3B; kmem[2] = 0x90; kmem[3] = 0xE8;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x0037A320]; kmem[0] = 0xE8; kmem[1] = 0x8B; kmem[2] = 0x49; kmem[3] = 0x06; kmem[4] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x0037A327]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003014C8]; kmem[0] = 0xEB; kmem[1] = 0x04;
    kmem = (uint8_t *)&kernel_ptr[0x00451E04]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x004523C4]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x00029A30]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x000DB17D]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x000DB180]; kmem[0] = 0x37;
  } else if (fw_version >= 800 && fw_version <= 803) {
    kmem = (uint8_t *)&kernel_ptr[0x0025E415]; kmem[0] = 0xC7;
    kmem = (uint8_t *)&kernel_ptr[0x0025E320]; kmem[0] = 0xC6;
    kmem = (uint8_t *)&kernel_ptr[0x0025E8C1]; kmem[0] = 0xCE;
    kmem = (uint8_t *)&kernel_ptr[0x0062D254]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000ACD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0025E10D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0025E151]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0025E1CD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0025E211]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0025E3BD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0025E86D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0025E93D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0062DB3F]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C2]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B5]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x0034D696]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003EC68B]; kmem[0] = 0xEB; kmem[1] = 0x04;
    kmem = (uint8_t *)&kernel_ptr[0x00318D84]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x0031953F]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000951C0]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x000FD03A]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x000FD03D]; kmem[0] = 0x37;
  } else if (fw_version == 850 || fw_version == 852) {
    kmem = (uint8_t *)&kernel_ptr[0x003A4345]; kmem[0] = 0xC7;
    kmem = (uint8_t *)&kernel_ptr[0x003A4250]; kmem[0] = 0xC6;
    kmem = (uint8_t *)&kernel_ptr[0x003A47F1]; kmem[0] = 0xCE;
    kmem = (uint8_t *)&kernel_ptr[0x00624674]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000ACD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003A403D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003A4081]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003A40FD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003A4141]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003A42ED]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003A479D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003A486D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00624F5F]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C2]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B5]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x0022F3D6]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0014D6DB]; kmem[0] = 0xEB; kmem[1] = 0x04;
    kmem = (uint8_t *)&kernel_ptr[0x00017474]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x00017C2F]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x003AD040]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x000826EA]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x000826ED]; kmem[0] = 0x37;
  } else if (fw_version == 900) {
    kmem = (uint8_t *)&kernel_ptr[0x00271705]; kmem[0] = 0xC7;
    kmem = (uint8_t *)&kernel_ptr[0x00271610]; kmem[0] = 0xC6;
    kmem = (uint8_t *)&kernel_ptr[0x00271BB1]; kmem[0] = 0xCE;
    kmem = (uint8_t *)&kernel_ptr[0x00626874]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000ACD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x002713FD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00271441]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x002714BD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00271501]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x002716AD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00271B5D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00271C2D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0062715F]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C2]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B5]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00001A06]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00080B8B]; kmem[0] = 0xEB; kmem[1] = 0x04;
    kmem = (uint8_t *)&kernel_ptr[0x0023AEC4]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x0023B67F]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00221B40]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x0016632A]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x0016632D]; kmem[0] = 0x37;
  } else if (fw_version == 903 || fw_version == 904) {
    kmem = (uint8_t *)&kernel_ptr[0x00271385]; kmem[0] = 0xC7;
    kmem = (uint8_t *)&kernel_ptr[0x00271290]; kmem[0] = 0xC6;
    kmem = (uint8_t *)&kernel_ptr[0x00271831]; kmem[0] = 0xCE;
    kmem = (uint8_t *)&kernel_ptr[0x00624834]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000ACD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0027107D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x002710C1]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0027113D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00271181]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0027132D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x002717DD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x002718AD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0062511F]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C2]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B5]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00001A06]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00080B8B]; kmem[0] = 0xEB; kmem[1] = 0x04;
    kmem = (uint8_t *)&kernel_ptr[0x0023AB94]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x0023B34F]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00221810]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x001662DA]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x001662DD]; kmem[0] = 0x37;
  } else if (fw_version >= 950 && fw_version <= 960) {
    kmem = (uint8_t *)&kernel_ptr[0x00201F15]; kmem[0] = 0xC7;
    kmem = (uint8_t *)&kernel_ptr[0x00201E20]; kmem[0] = 0xC6;
    kmem = (uint8_t *)&kernel_ptr[0x002023C1]; kmem[0] = 0xCE;
    kmem = (uint8_t *)&kernel_ptr[0x00624AE4]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000ACD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00201C0D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00201C51]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00201CCD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00201D11]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00201EBD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0020236D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0020243D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x006253CF]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C2]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B5]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x001FA536]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00196D3B]; kmem[0] = 0xEB; kmem[1] = 0x04;
    kmem = (uint8_t *)&kernel_ptr[0x0019F724]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x0019FEDF]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00011960]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x00122D7A]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x00122D7D]; kmem[0] = 0x37;
  } else if (fw_version == 1000 || fw_version == 1001) {
    kmem = (uint8_t *)&kernel_ptr[0x00472F75]; kmem[0] = 0xC7;
    kmem = (uint8_t *)&kernel_ptr[0x00472E80]; kmem[0] = 0xC6;
    kmem = (uint8_t *)&kernel_ptr[0x00473421]; kmem[0] = 0xCE;
    kmem = (uint8_t *)&kernel_ptr[0x0061E864]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000ACD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00472C6D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00472CB1]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00472D2D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00472D71]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x00472F1D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x004733CD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0047349D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0061F14F]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C2]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B5]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00267756]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0392070B]; kmem[0] = 0xEB; kmem[1] = 0x04;
    kmem = (uint8_t *)&kernel_ptr[0x0018FAA4]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x0019025F]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x001BEA40]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x000ED59A]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x000ED59D]; kmem[0] = 0x37;
  } else if (fw_version >= 1050 && fw_version <= 1071) {
    kmem = (uint8_t *)&kernel_ptr[0x000D75C5]; kmem[0] = 0xC7;
    kmem = (uint8_t *)&kernel_ptr[0x000D74D0]; kmem[0] = 0xC6;
    kmem = (uint8_t *)&kernel_ptr[0x000D7A71]; kmem[0] = 0xCE;
    kmem = (uint8_t *)&kernel_ptr[0x00213013]; kmem[0] = 0xEB; kmem[1] = 0x04;
    kmem = (uint8_t *)&kernel_ptr[0x00213023]; kmem[0] = 0xEB; kmem[1] = 0x04;
    kmem = (uint8_t *)&kernel_ptr[0x00213043]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x00627DB4]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000ACD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000D72BD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000D7301]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000D737D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000D73C1]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000D756D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000D7A1D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000D7AED]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0062869F]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C2]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B5]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x0008C1C6]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0047B2EC]; kmem[0] = 0xEB; kmem[1] = 0x04;
    kmem = (uint8_t *)&kernel_ptr[0x00212AD4]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x00213088]; kmem[0] = 0x90; kmem[1] = 0xE9; kmem[2] = 0x3C; kmem[3] = 0x01;
    kmem = (uint8_t *)&kernel_ptr[0x002DAB60]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x0019C42A]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x0019C42D]; kmem[0] = 0x37;
  } else if (fw_version == 1100) {
    kmem = (uint8_t *)&kernel_ptr[0x002DE045]; kmem[0] = 0xC7;
    kmem = (uint8_t *)&kernel_ptr[0x002DDF50]; kmem[0] = 0xC6;
    kmem = (uint8_t *)&kernel_ptr[0x002DE4F1]; kmem[0] = 0xCE;
    kmem = (uint8_t *)&kernel_ptr[0x001E4C33]; kmem[0] = 0xEB; kmem[1] = 0x04;
    kmem = (uint8_t *)&kernel_ptr[0x001E4C43]; kmem[0] = 0xEB; kmem[1] = 0x04;
    kmem = (uint8_t *)&kernel_ptr[0x001E4C63]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x00623F64]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000ACD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x002DDD3D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x002DDD81]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x002DDDFD]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x002DDE41]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x002DDFED]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x002DE49D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x002DE56D]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0062484F]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00000490]; kmem[0] = 0x00; kmem[1] = 0x00; kmem[2] = 0x00; kmem[3] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004C2]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x000004B9]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x000004B5]; kmem[0] = 0xEB; kmem[1] = 0x00;
    kmem = (uint8_t *)&kernel_ptr[0x00431526]; kmem[0] = 0xEB;
    kmem = (uint8_t *)&kernel_ptr[0x0035C8EC]; kmem[0] = 0xEB; kmem[1] = 0x04;
    kmem = (uint8_t *)&kernel_ptr[0x001E46F4]; kmem[0] = 0x90; kmem[1] = 0xE9;
    kmem = (uint8_t *)&kernel_ptr[0x001E4CA8]; kmem[0] = 0x90; kmem[1] = 0xE9; kmem[2] = 0x3C; kmem[3] = 0x01;
    kmem = (uint8_t *)&kernel_ptr[0x00088CE0]; kmem[0] = 0x48; kmem[1] = 0x31; kmem[2] = 0xC0; kmem[3] = 0xC3;
    kmem = (uint8_t *)&kernel_ptr[0x0015626A]; kmem[0] = 0x37;
    kmem = (uint8_t *)&kernel_ptr[0x0015626D]; kmem[0] = 0x37;
  }

  writeCr0(cr0);

  return 0;
}

int install_patches() {
  struct kpayload_firmware_info kpayload_firmware_info;
  kpayload_firmware_info.fw_version = get_firmware();
  return kexec(&kpayload_patches, &kpayload_firmware_info);
}

int install_payload(struct configuration *config) {
  struct kpayload_payload_info kpayload_payload_info;
  kpayload_payload_info.fw_version = get_firmware();
  kpayload_payload_info.config = *config;
  kpayload_payload_info.buffer = (uint8_t *)kpayload_bin;
  kpayload_payload_info.size = (size_t)kpayload_bin_len;

  return kexec(&kpayload_install_payload, &kpayload_payload_info);
}

int exploit_fixes() {
  struct kpayload_firmware_info kpayload_firmware_info;
  kpayload_firmware_info.fw_version = get_firmware();
  return kexec(&kpayload_exploit_fixes, &kpayload_firmware_info);
}
