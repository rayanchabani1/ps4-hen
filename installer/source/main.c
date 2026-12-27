// #define DEBUG_SOCKET
#define DEBUG_IP "192.168.2.2"
#define DEBUG_PORT 9023

#include <ps4.h>
#include <stdbool.h>

#include "common.h"
#include "config.h"
#include "kpayloads.h"
#include "path.h"
#include "plugins.h"
#include "version.h"
#include "patch.h"

// Apply target ID spoofing if configured
static void set_target_id(char *tid) {
  int hex = 0;
  if (!tid || tid[0] == '\0' || sscanf(tid, "%x", &hex) != 1) {
    printf_notification("Spoofing: INVALID...\nCheck your `" HEN_INI "` file");
    return;
  }

  char buffer[0x100] = {0};
  int buffer_size = sizeof(buffer);
  switch (hex) {
  case 0:
    return;
  case 0x80:
    snprintf(buffer, buffer_size, "Diagnostic");
    break;
  case 0x81:
    snprintf(buffer, buffer_size, "Devkit");
    break;
  case 0x82:
    snprintf(buffer, buffer_size, "Testkit");
    break;
  case 0x83:
    snprintf(buffer, buffer_size, "Japan");
    break;
  case 0x84:
    snprintf(buffer, buffer_size, "USA");
    break;
  case 0x85:
    snprintf(buffer, buffer_size, "Europe");
    break;
  case 0x86:
    snprintf(buffer, buffer_size, "Korea");
    break;
  case 0x87:
    snprintf(buffer, buffer_size, "United Kingdom");
    break;
  case 0x88:
    snprintf(buffer, buffer_size, "Mexico");
    break;
  case 0x89:
    snprintf(buffer, buffer_size, "Australia & New Zealand");
    break;
  case 0x8A:
    snprintf(buffer, buffer_size, "South Asia");
    break;
  case 0x8B:
    snprintf(buffer, buffer_size, "Taiwan");
    break;
  case 0x8C:
    snprintf(buffer, buffer_size, "Russia");
    break;
  case 0x8D:
    snprintf(buffer, buffer_size, "China");
    break;
  case 0x8E:
    snprintf(buffer, buffer_size, "Hong Kong");
    break;
  case 0x8F:
    snprintf(buffer, buffer_size, "Brazil");
    break;
  case 0xA0:
    snprintf(buffer, buffer_size, "Kratos");
    break;
  default:
    printf_notification("Spoofing: UNKNOWN...\nCheck your `" HEN_INI "` file");
    return;
  }

  if (hex > 0 && spoof_target_id(hex) != 0) {
    printf_notification("ERROR: Unable to spoof target ID");
    return;
  }
}

int _main(struct thread *td) {
  UNUSED(td);

  found_version = 0;
  initKernel();
  initLibc();

#ifdef DEBUG_SOCKET
  initNetwork();
  DEBUG_SOCK = SckConnect(DEBUG_IP, DEBUG_PORT);
#endif

  uint16_t fw_version = get_firmware();
  if (fw_version < MIN_FW || fw_version > MAX_FW) {
    printf_notification("Unsupported Firmware: %x", fw_version);
    return -1;
  }

  // Jailbreak the process
  jailbreak();

  // Initialize config early enough to verify plugin server state if marker exists
  struct configuration config;
  init_config(&config);

  // Check temp file to prevent re-running HEN, unless PRX server is missing
  if (file_exists(IS_INSTALLED_PATH)) {
    if (config.enable_plugins && !file_exists(PRX_SERVER_PATH)) {
      printf_notification("RayanHEN marker found, retrying PRX setup...");
    } else {
      printf_notification("RayanHEN is already active (FW %x)", fw_version);
      return 0;
    }
  }

  // Apply all HEN kernel patches
  install_patches();

  const bool ver_mismatch = config.config_version != DEFAULT_CONFIG_VERSION;
  bool kill_ui = config.enable_plugins;
  const int wait_sec = 5;
  const int u_to_sec = 1000 * 1000;
  int sleep_sec = kill_ui ? wait_sec : 1;

  if (file_exists(HDD_INI_PATH) && ver_mismatch) {
    upload_ini(HDD_INI_PATH);
    bool found_usb = file_exists(USB_INI_PATH) == 1;
    if (found_usb) {
      upload_ini(USB_INI_PATH);
    }
    printf_notification(
        "Config version (%d/%d) out of date!\n"
        "Updating settings file on %s%s...",
        config.config_version, DEFAULT_CONFIG_VERSION, "HDD",
        found_usb ? " and USB" : "");
    init_config(&config);
    usleep(wait_sec * u_to_sec);
  }

  if (config.exploit_fixes) {
    exploit_fixes();
  }

  if (config.mmap_patches) {
    mmap_patch();
  }

  if (config.block_updates && !config.nobd_patches) {
    block_updates();
  }

  if (config.disable_aslr) {
    disable_aslr();
  }

  if (config.nobd_patches) {
    no_bd_patch();
  }

  // Install and run kpayload
  install_payload(&config);

  // Do this after the kpayload so if the user spoofs it doesn't affect checks in the kpayload
  if (config.target_id[0] != '\0') {
    set_target_id(config.target_id);
  }

  if (config.upload_prx) {
    upload_prx_to_disk();
  }

  if (!config.skip_patches) {
    InstallShellCoreCodeForAppinfo();
  }

  // Create temp file to prevent re-running HEN
  touch_file(IS_INSTALLED_PATH);
  printf_notification("Welcome to RayanHEN %s\nFirmware: %x | By: rayanchabani1", VERSION, fw_version);

  const char *proc = kill_ui ? "SceShellUI" : NULL;
  if (kill_ui) {
    usleep(sleep_sec * u_to_sec);
    printf_notification("RayanHEN will restart %s\nin %d seconds...", proc, sleep_sec);
    usleep(sleep_sec * u_to_sec);
  }

#ifdef DEBUG_SOCKET
  SckClose(DEBUG_SOCK);
#endif

  if (config.enable_plugins && file_exists(PRX_SERVER_PATH)) {
    kill_proc("ScePartyDaemon");
  }
  kill_proc(proc);

  return 0;
}
// #define DEBUG_SOCKET
#define DEBUG_IP "192.168.2.2"
#define DEBUG_PORT 9023

#include <ps4.h>
#include <stdbool.h>

#include "common.h"
#include "config.h"
#include "kpayloads.h"
#include "path.h"
#include "plugins.h"
#include "version.h"
#include "patch.h"

// Apply target ID spoofing if configured
static void set_target_id(char *tid) {
  int hex = 0;
  if (!tid || tid[0] == '\0' || sscanf(tid, "%x", &hex) != 1) {
    printf_notification("Spoofing: INVALID...\nCheck your `" HEN_INI "` file");
    return;
  }

  char buffer[0x100] = {0};
  int buffer_size = sizeof(buffer);
  switch (hex) {
  case 0:
    return;
  case 0x80:
    snprintf(buffer, buffer_size, "Diagnostic");
    break;
  case 0x81:
    snprintf(buffer, buffer_size, "Devkit");
    break;
  case 0x82:
    snprintf(buffer, buffer_size, "Testkit");
    break;
  case 0x83:
    snprintf(buffer, buffer_size, "Japan");
    break;
  case 0x84:
    snprintf(buffer, buffer_size, "USA");
    break;
  case 0x85:
    snprintf(buffer, buffer_size, "Europe");
    break;
  case 0x86:
    snprintf(buffer, buffer_size, "Korea");
    break;
  case 0x87:
    snprintf(buffer, buffer_size, "United Kingdom");
    break;
  case 0x88:
    snprintf(buffer, buffer_size, "Mexico");
    break;
  case 0x89:
    snprintf(buffer, buffer_size, "Australia & New Zealand");
    break;
  case 0x8A:
    snprintf(buffer, buffer_size, "South Asia");
    break;
  case 0x8B:
    snprintf(buffer, buffer_size, "Taiwan");
    break;
  case 0x8C:
    snprintf(buffer, buffer_size, "Russia");
    break;
  case 0x8D:
    snprintf(buffer, buffer_size, "China");
    break;
  case 0x8E:
    snprintf(buffer, buffer_size, "Hong Kong");
    break;
  case 0x8F:
    snprintf(buffer, buffer_size, "Brazil");
    break;
  case 0xA0:
    snprintf(buffer, buffer_size, "Kratos");
    break;
  default:
    printf_notification("Spoofing: UNKNOWN...\nCheck your `" HEN_INI "` file");
    return;
  }

  if (hex > 0 && spoof_target_id(hex) != 0) {
    printf_notification("ERROR: Unable to spoof target ID");
    return;
  }
}

int _main(struct thread *td) {
  UNUSED(td);

  found_version = 0;
  initKernel();
  initLibc();

#ifdef DEBUG_SOCKET
  initNetwork();
  DEBUG_SOCK = SckConnect(DEBUG_IP, DEBUG_PORT);
#endif

  uint16_t fw_version = get_firmware();
  if (fw_version < MIN_FW || fw_version > MAX_FW) {
    printf_notification("Unsupported Firmware: %x", fw_version);
    return -1;
  }

  // Jailbreak the process
  jailbreak();

  // Initialize config early enough to verify plugin server state if marker exists
  struct configuration config;
  init_config(&config);

  // Check temp file to prevent re-running HEN, unless PRX server is missing
  if (file_exists(IS_INSTALLED_PATH)) {
    if (config.enable_plugins && !file_exists(PRX_SERVER_PATH)) {
      printf_notification("RayanHEN marker found, retrying PRX setup...");
    } else {
      printf_notification("RayanHEN is already active (FW %x)", fw_version);
      return 0;
    }
  }

  // Apply all HEN kernel patches
  install_patches();

  const bool ver_mismatch = config.config_version != DEFAULT_CONFIG_VERSION;
  bool kill_ui = config.enable_plugins;
  const int wait_sec = 5;
  const int u_to_sec = 1000 * 1000;
  int sleep_sec = kill_ui ? wait_sec : 1;

  if (file_exists(HDD_INI_PATH) && ver_mismatch) {
    upload_ini(HDD_INI_PATH);
    bool found_usb = file_exists(USB_INI_PATH) == 1;
    if (found_usb) {
      upload_ini(USB_INI_PATH);
    }
    printf_notification(
        "Config version (%d/%d) out of date!\n"
        "Updating settings file on %s%s...",
        config.config_version, DEFAULT_CONFIG_VERSION, "HDD",
        found_usb ? " and USB" : "");
    init_config(&config);
    usleep(wait_sec * u_to_sec);
  }

  if (config.exploit_fixes) {
    exploit_fixes();
  }

  if (config.mmap_patches) {
    mmap_patch();
  }

  if (config.block_updates && !config.nobd_patches) {
    block_updates();
  }

  if (config.disable_aslr) {
    disable_aslr();
  }

  if (config.nobd_patches) {
    no_bd_patch();
  }

  // Install and run kpayload
  install_payload(&config);

  // Do this after the kpayload so if the user spoofs it doesn't affect checks in the kpayload
  if (config.target_id[0] != '\0') {
    set_target_id(config.target_id);
  }

  if (config.upload_prx) {
    upload_prx_to_disk();
  }

  if (!config.skip_patches) {
    InstallShellCoreCodeForAppinfo();
  }

  // Create temp file to prevent re-running HEN
  touch_file(IS_INSTALLED_PATH);
  printf_notification("Welcome to RayanHEN %s\nFirmware: %x | By: rayanchabani1", VERSION, fw_version);

  const char *proc = kill_ui ? "SceShellUI" : NULL;
  if (kill_ui) {
    usleep(sleep_sec * u_to_sec);
    printf_notification("RayanHEN will restart %s\nin %d seconds...", proc, sleep_sec);
    usleep(sleep_sec * u_to_sec);
  }

#ifdef DEBUG_SOCKET
  SckClose(DEBUG_SOCK);
#endif

  if (config.enable_plugins && file_exists(PRX_SERVER_PATH)) {
    kill_proc("ScePartyDaemon");
  }
  kill_proc(proc);

  return 0;
}
