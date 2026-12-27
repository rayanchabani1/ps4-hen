#include "path.h"
#include "ps4.h"
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#define MAX_PATTERN_LENGTH 512
#define CHUNK_SIZE (8ul * 1024)
#define MEMSET_MAX_LEN (8ul * 1024)

// https://github.com/idc/ps4-experiments-405/blob/361738a2ee8a0fd32090c80bd2b49dae94ff08a5/hostapp_launch_patcher/source/patch.c#L57
static int get_code_info(const int pid, const void *addrstart, uint64_t *paddress, uint64_t *psize, const uint32_t page_idx) {
  if (!paddress || !psize) {
    return -6;
  }

  int mib[4] = {1, 14, 32, pid};
  size_t size = 0;

  if (sysctl(mib, 4, NULL, &size, NULL, 0) < 0) {
    return -1;
  }

  if (size < sizeof(int)) {
    return -2;
  }

  char *data = (char *)malloc(size);
  if (data == NULL) {
    return -3;
  }

  if (sysctl(mib, 4, data, &size, NULL, 0) < 0) {
    free(data);
    return -4;
  }

  int struct_size = *(int *)data;
  if (struct_size <= 0 || (size_t)struct_size > size) {
    free(data);
    return -2;
  }

  size_t count = size / (size_t)struct_size;
  char *entry = data;

  int found = 0;
  int valid = 0;
  uint32_t idx = 0;
  uint64_t first_addr = 0;
  while (count != 0) {
    int type = *(int *)(&entry[0x4]);
    uint64_t start_addr = *(uint64_t *)(&entry[0x8]);
    uint64_t end_addr = *(uint64_t *)(&entry[0x10]);
    uint64_t code_size = (end_addr >= start_addr) ? (end_addr - start_addr) : 0;
    uint32_t prot = *(uint32_t *)(&entry[0x38]);

    if (addrstart && start_addr == (uint64_t)addrstart) {
      valid = 1;
      idx = 0;
      first_addr = start_addr;
    } else if (!first_addr && addrstart) {
      goto next;
    }

    printf_debug("idx %d page_idx %d\n", idx, page_idx);
    printf_debug("%d %lx %lx (%lu) %x\n", type, start_addr, end_addr, code_size, prot);

    if ((valid && idx == page_idx) || (page_idx == 0 && type == 9 && (prot == 4 || prot == 5))) {
      *paddress = start_addr;
      *psize = code_size;
      found = 1;
      break;
    }

  next:
    entry += struct_size;
    count--;
    idx++;
  }

  free(data);
  return !found ? -5 : 0;
}

static int sys_proc_rw(const int pid, const uintptr_t addr, const void *data, const uint64_t datasz, const uint64_t write_) {
  return syscall(108, pid, addr, data, datasz, write_);
}

static uint32_t pattern_to_byte(const char *pattern, uint8_t *bytes, uint8_t *mask, uint32_t max_len) {
  if (!pattern || !bytes || !mask || max_len == 0) {
    return 0;
  }

  uint32_t count = 0;
  const char *current = pattern;

  while (*current != '\0') {
    while (*current == ' ' || *current == '\t') {
      ++current;
    }
    if (*current == '\0') {
      break;
    }
    if (count >= max_len) {
      return 0;
    }

    if (*current == '?') {
      bytes[count] = 0;
      mask[count] = 0;
      count++;
      ++current;
      if (*current == '?') {
        ++current;
      }
    } else {
      char *endptr = NULL;
      long val = strtol(current, &endptr, 16);
      if (endptr == current) {
        return 0;
      }
      bytes[count] = (uint8_t)val;
      mask[count] = 1;
      count++;
      current = endptr;
    }
  }
  return count;
}

/*
 * @brief Scan for a given byte pattern on a module
 *
 * @param module_base Base of the module to search
 * @param module_size Size of the module to search
 * @param signature   IDA-style byte array pattern
 * @returns           Address of the first occurrence
 */
static uintptr_t PatternScan(const void *module_base, const uint64_t module_size, const char *signature, const uint64_t offset) {
  if (!module_base || !module_size || !signature) {
    return 0;
  }

  uint8_t patternBytes[MAX_PATTERN_LENGTH] = {0};
  uint8_t patternMask[MAX_PATTERN_LENGTH] = {0};
  uint32_t patternLength = pattern_to_byte(signature, patternBytes, patternMask, MAX_PATTERN_LENGTH);
  if (patternLength == 0 || patternLength >= MAX_PATTERN_LENGTH || module_size < patternLength) {
    return 0;
  }

  const uint8_t *scanBytes = (const uint8_t *)module_base;
  const uint64_t limit = module_size - patternLength;

  for (uint64_t i = 0; i <= limit; ++i) {
    bool found = true;
    for (uint32_t j = 0; j < patternLength; ++j) {
      if (patternMask[j] && scanBytes[i + j] != patternBytes[j]) {
        found = false;
        break;
      }
    }
    if (found) {
      return ((uintptr_t)&scanBytes[i] + offset);
    }
  }
  return 0;
}

static uintptr_t pid_chunk_scan(const int pid, const uintptr_t mem_start, const uintptr_t mem_sz, const char *pattern, const size_t pattern_offset) {
  if (!mem_start || mem_sz == 0 || !pattern) {
    return 0;
  }

  uintptr_t found = 0;
  uint8_t mem[CHUNK_SIZE];

  for (size_t i = 0; i < mem_sz; i += CHUNK_SIZE) {
    const size_t read_len = ((mem_sz - i) < CHUNK_SIZE) ? (mem_sz - i) : CHUNK_SIZE;
    const uintptr_t chunk_start = mem_start + i;
    if (sys_proc_rw(pid, chunk_start, mem, read_len, 0) < 0) {
      continue;
    }

    const uintptr_t found_pattern = PatternScan(mem, read_len, pattern, pattern_offset);
    if (found_pattern) {
      const uintptr_t chunk_offset = found_pattern - (uintptr_t)mem;
      found = chunk_start + chunk_offset;
      printf_debug("found data at 0x%lx 0x%lx chunk loc 0x%lx offset 0x%lx\n", found_pattern, chunk_offset, chunk_start, found);
      break;
    }
    sceKernelUsleep(1);
  }

  printf_debug("free mem\n");
  if (!found) {
    printf_debug("couldn't find pattern\n"
                 "%s\n"
                 "pid %d\n", pattern, pid);
  }
  return found;
}

static int sys_proc_memset(const int pid, const uintptr_t src, const uint32_t c, const uint64_t len) {
  if (len > MEMSET_MAX_LEN) {
    printf_debug("Attempting to memset pid %d with length %lu is larger than maximum length %lu\n", pid, len, MEMSET_MAX_LEN);
    return -1;
  }
  uint8_t temp[MEMSET_MAX_LEN];
  memset(temp, (int)c, (size_t)len);
  return sys_proc_rw(pid, src, temp, len, 1);
}

static int WriteJump32_pid(const int pid, const uintptr_t src, const uintptr_t dst, const uint64_t len, const bool call) {
  const int jmpcallbytes = 5;
  if (!src || !dst || len < jmpcallbytes) {
    return -1;
  }
  if (len != jmpcallbytes) {
    if (sys_proc_memset(pid, src, 0x90, len) < 0) {
      return -1;
    }
  }
  const int32_t relativeAddress = (int32_t)(((int64_t)dst - (int64_t)src) - jmpcallbytes);
  const uint8_t op = call ? 0xe8 : 0xe9;
  if (sys_proc_rw(pid, src, &op, sizeof(op), 1) < 0) {
    return -1;
  }
  if (sys_proc_rw(pid, src + 1, &relativeAddress, sizeof(relativeAddress), 1) < 0) {
    return -1;
  }
  return 0;
}

void InstallShellCoreCodeForAppinfo(void) {
  if (!file_exists(IS_SHELLCORE_APPINFO_INSTALLED_PATH)) {
    const int shellcore_pid = findProcess("SceShellCore");
    if (shellcore_pid > 0) {
      uintptr_t sc_start = 0;
      uint64_t sc_size = 0;
      int codeerr = get_code_info(shellcore_pid, 0, &sc_start, &sc_size, 0);
      if (codeerr == 0) {
        const uintptr_t ehframe_header = pid_chunk_scan(shellcore_pid, sc_start, sc_size, "14 00 00 00 00 00 00 00 01 7a 52 00 01 78 10 01 1b 0c 07 08 90 01 00 00", 0);
        const uintptr_t sc_update = pid_chunk_scan(shellcore_pid, sc_start, sc_size, "e8 ? ? ? ? 48 89 df e8 ? ? ? ? 48 89 df e8 ? ? ? ? e8 ? ? ? ? 31 c0", 21);
        printf_debug("ehframe_header %lx\n"
                     "sc_update %lx\n", ehframe_header, sc_update);
        // clang-format off
        // small shellcode to start `/data/hen/plugin_shellcore.prx`
        static unsigned char code[] = {
            0xeb, 0x2e, 0x48, 0x31, 0xc0, 0x49, 0x89, 0xca, 
            0x0f, 0x05, 0xc3, 0x48, 0x89, 0xd1, 0x48, 0x89, 
            0xf2, 0x89, 0xfe, 0xbf, 0x4f, 0x02, 0x00, 0x00, 
            0x31, 0xc0, 0xeb, 0xe6, 0x48, 0x89, 0xf1, 0x48, 
            0x89, 0xfe, 0xbf, 0x52, 0x02, 0x00, 0x00, 0x31, 
            0xd2, 0x45, 0x31, 0xc0, 0x31, 0xc0, 0xeb, 0xd2, 
            0x53, 0x48, 0x83, 0xec, 0x10, 0x48, 0x8d, 0x5c, 
            0x24, 0x04, 0xc7, 0x03, 0x00, 0x00, 0x00, 0x00, 
            0x48, 0x8d, 0x3d, 0x48, 0x00, 0x00, 0x00, 0x48,
            0x89, 0xde, 0xe8, 0xcd, 0xff, 0xff, 0xff, 0x85,
            0xc0, 0x0f, 0x94, 0xc0, 0x8b, 0x3b, 0x85, 0xff,
            0x0f, 0x9f, 0xc1, 0x20, 0xc1, 0x80, 0xf9, 0x01,
            0x75, 0x25, 0x48, 0x8d, 0x5c, 0x24, 0x08, 0x48,
            0xc7, 0x03, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8d,
            0x35, 0x39, 0x00, 0x00, 0x00, 0x48, 0x89, 0xda,
            0xe8, 0x8e, 0xff, 0xff, 0xff, 0x48, 0x8b, 0x03,
            0x48, 0x85, 0xc0, 0x74, 0x02, 0xff, 0xd0, 0x31,
            0xc0, 0x48, 0x83, 0xc4, 0x10, 0x5b, 0xc3, 0x2f,
            0x64, 0x61, 0x74, 0x61, 0x2f, 0x68, 0x65, 0x6e,
            0x2f, 0x70, 0x6c, 0x75, 0x67, 0x69, 0x6e, 0x5f,
            0x73, 0x68, 0x65, 0x6c, 0x6c, 0x63, 0x6f, 0x72,
            0x65, 0x2e, 0x70, 0x72, 0x78, 0x00, 0x70, 0x6c,
            0x75, 0x67, 0x69, 0x6e, 0x5f, 0x6c, 0x6f, 0x61,
            0x64, 0x00, };
        // clang-format on
        if (ehframe_header && sc_update) {
          if (sys_proc_rw(shellcore_pid, ehframe_header, code, sizeof(code), 1) >= 0 &&
              WriteJump32_pid(shellcore_pid, sc_update, ehframe_header, 5, true) == 0) {
            touch_file(IS_SHELLCORE_APPINFO_INSTALLED_PATH);
          }
        }
      }
    }
  }
}
