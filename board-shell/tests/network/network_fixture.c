/* SPDX-License-Identifier: Apache-2.0 */
/* Run the production listeners on QEMU Ethernet instead of USB-provisioned Wi-Fi. */
#define main unused_esp_main
#include "../../src/main.c"
#undef main

int main(void)
{
	char ip[NET_IPV4_ADDR_LEN];

	wifi_iface = net_if_get_default();
	get_ip(ip);
	if (strcmp(ip, CONFIG_NET_CONFIG_MY_IPV4_ADDR) != 0) {
		printk("NETWORK FIXTURE: static Ethernet address unavailable (%s)\n", ip);
		return -ENETDOWN;
	}

	/* Public fixture only. No test key or Ethernet setup is built into ESP firmware. */
	for (size_t i = 0; i < sizeof(psk); ++i) {
		psk[i] = (uint8_t)i;
	}
	if (tls_credential_add(PSK_TAG, TLS_CREDENTIAL_PSK, psk, sizeof(psk)) ||
	    tls_credential_add(PSK_TAG, TLS_CREDENTIAL_PSK_ID, psk_identity,
			       sizeof(psk_identity) - 1)) {
		printk("NETWORK FIXTURE: could not set disposable PSK\n");
		return -EINVAL;
	}
	atomic_set(&provisioned, 1);
	return serve_lan(ip);
}
