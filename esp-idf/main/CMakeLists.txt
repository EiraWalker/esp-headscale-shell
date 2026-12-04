# SPDX-License-Identifier: Apache-2.0
idf_component_register(
    SRCS "main.c" "board_network.c" "provision.c" "board_console.c"
         "ble_console.c" "dx32_bridge.c" "gatt_tunnel_control.c" "tail_services.c" "lan_shell.c"
    INCLUDE_DIRS "."
    REQUIRES bt esp_driver_usb_serial_jtag esp_event esp_netif esp_timer esp_wifi
             lwip mbedtls microlink nvs_flash)
