#include "shim.h"
#include "_cgo_export.h"

#include <gnutls/pkcs11.h>
#include <stdarg.h>
#include <stdio.h>
#include <unistd.h>

// The progress callback is printf-style (variadic), which Go can't implement directly.
static void progress_cb(void *priv, int level, const char *fmt, ...) {
	char buf[2048];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	goOcProgress((uintptr_t)priv, level, buf);
}

static int auth_form_cb(void *priv, struct oc_auth_form *form) {
	return goOcAuthForm((uintptr_t)priv, form);
}

static int validate_cert_cb(void *priv, const char *reason) {
	return goOcValidateCert((uintptr_t)priv, (char *)reason);
}

static int write_config_cb(void *priv, const char *buf, int len) {
	(void)priv;
	(void)buf;
	(void)len;
	return 0; // the gateway's XML profile isn't needed
}

static int external_browser_cb(struct openconnect_info *vpninfo, const char *uri, void *priv) {
	(void)vpninfo;
	return goOcOpenURL((uintptr_t)priv, (char *)uri);
}

static void reconnected_cb(void *priv) {
	goOcReconnected((uintptr_t)priv);
}

static void stats_cb(void *priv, const struct oc_stats *st) {
	goOcStats((uintptr_t)priv, st->rx_bytes, st->tx_bytes);
}

struct openconnect_info *ocs_new(uintptr_t handle, const char *useragent) {
	struct openconnect_info *v = openconnect_vpninfo_new(useragent, validate_cert_cb, write_config_cb,
							     auth_form_cb, progress_cb, (void *)handle);
	if (!v)
		return NULL;
	openconnect_set_external_browser_callback(v, external_browser_cb);
	openconnect_set_reconnected_handler(v, reconnected_cb);
	openconnect_set_stats_handler(v, stats_cb);
	return v;
}

struct oc_choice *ocs_choice(struct oc_form_opt_select *sel, int i) {
	return sel->choices[i];
}

int ocs_opt_type(struct oc_form_opt *opt) {
	return opt->type;
}

const char *ocs_opt_value(struct oc_form_opt *opt) {
	return opt->_value;
}

const char *ocs_ip_dns(const struct oc_ip_info *info, int i) {
	return (i >= 0 && i < 3) ? info->dns[i] : NULL;
}

int ocs_write_cmd(int fd, char cmd) {
	return (int)write(fd, &cmd, 1);
}

void ocs_harden_tls(void) {
	// Manual mode: no modules are loaded unless asked for by name (they never are).
	gnutls_pkcs11_init(GNUTLS_PKCS11_FLAG_MANUAL, NULL);
}
