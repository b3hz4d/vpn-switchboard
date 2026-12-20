// C side of the libopenconnect bindings: callbacks that forward into Go, and small
// accessors for fields cgo can't reach cleanly.
#ifndef VPN_SWITCHBOARD_OC_SHIM_H
#define VPN_SWITCHBOARD_OC_SHIM_H

#include <stdint.h>
#include <openconnect.h>

struct openconnect_info *ocs_new(uintptr_t handle, const char *useragent);
struct oc_choice *ocs_choice(struct oc_form_opt_select *sel, int i);
int ocs_opt_type(struct oc_form_opt *opt);
const char *ocs_opt_value(struct oc_form_opt *opt);
const char *ocs_ip_dns(const struct oc_ip_info *info, int i);
int ocs_write_cmd(int fd, char cmd);
// ocs_harden_tls keeps GnuTLS from loading PKCS#11 modules from its config folders
// (Homebrew's, which the user can change); the helper runs as root.
void ocs_harden_tls(void);

#endif
