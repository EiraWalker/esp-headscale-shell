#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/version.h>

int main(void)
{
	unsigned int sequence = 0;

	while (true) {
		printk("Zephyr ESP32-S3 USB OK seq=%u uptime_ms=%lld version=%s\n",
		       sequence++, (long long)k_uptime_get(), KERNEL_VERSION_STRING);
		k_sleep(K_SECONDS(1));
	}
	return 0;
}
