/* SPDX-License-Identifier: Apache-2.0 */
/* Allows compiling the ESP entry point; the test never calls it. */
#define WIFI_STORAGE_RAM 0
#define ESP_OK 0
int esp_wifi_set_storage(int storage);
