/* SPDX-License-Identifier: Apache-2.0 */
#include "provision.h"
#include <string.h>

void board_secret_clear(void *object, size_t n)
{
    volatile unsigned char *p = object;
    while (n--) *p++ = 0;
}

static int digit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool decode(const char *hex, size_t n, uint8_t *bytes, size_t cap)
{
    if (!hex || n < 4 || n % 2 || n / 2 > cap) return false;
    for (size_t i = 0; i < n / 2; ++i) {
        int h = digit(hex[2*i]), l = digit(hex[2*i+1]);
        if (h < 0 || l < 0) return false;
        bytes[i] = (uint8_t)((h << 4) | l);
    }
    return true;
}

static bool printable(const uint8_t *s, size_t n, uint8_t low)
{
    for (size_t i = 0; i < n; ++i) if (s[i] < low || s[i] > 126) return false;
    return true;
}

bool board_decode_wifi(const char *hex, size_t n, const char *exact_ssid,
                       struct board_wifi_provision *out)
{
    uint8_t f[WIFI_FRAME_BYTES] = {0};
    bool ok = false;
    if (out && exact_ssid && decode(hex, n, f, sizeof(f))) {
        size_t s = f[0], p = f[1];
        ok = s && s <= 32 && p >= 8 && p <= 63 && n/2 == 2+s+p+32 &&
             strlen(exact_ssid) == s && !memcmp(f+2, exact_ssid, s) && printable(f+2+s,p,32);
        if (ok) {
            memset(out, 0, sizeof(*out));
            memcpy(out->ssid, f+2, s);
            memcpy(out->password, f+2+s, p);
            memcpy(out->lan_psk, f+2+s+p, sizeof(out->lan_psk));
        }
    }
    board_secret_clear(f, sizeof(f));
    return ok;
}

static bool dns_char(uint8_t c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static bool https_host(const uint8_t *buf, size_t len)
{
    if (len < 9 || memcmp(buf,"https://",8)) return false;
    size_t i = 8, label = 0;
    for (;i < len && buf[i] != ':'; ++i) {
        if (buf[i] == '.') {
            if (!label || !dns_char(buf[i-1])) return false;
            label = 0;
        } else {
            if (!dns_char(buf[i]) && !(label && buf[i]=='-')) return false;
            ++label;
        }
    }
    if (!label || !dns_char(buf[i-1])) return false;
    if (i == len) return true;
    size_t start = ++i;
    unsigned port = 0;
    for (; i < len; ++i) {
        if (i-start >= 5 || buf[i]<'0' || buf[i]>'9') return false;
        port = port*10 + (buf[i]-'0');
    }
    return port && port <= 65535;
}

bool board_decode_tail(const char *hex, size_t n, struct board_tail_provision *out)
{
    uint8_t f[TAIL_FRAME_BYTES] = {0};
    bool ok = false;
    if (out && decode(hex, n, f, sizeof(f))) {
        size_t u = f[0], k = f[1];
        if (u <= 63 && k <= 95 && n/2 == 2+u+k+4 && https_host(f+2,u) && printable(f+2+u,k,33)) {
            const uint8_t *ip = f+2+u+k;
            uint32_t peer = ((uint32_t)ip[0]<<24) | ((uint32_t)ip[1]<<16) | ((uint32_t)ip[2]<<8) | ip[3];
            if ((peer & UINT32_C(0xffc00000)) == UINT32_C(0x64400000)) {
                memset(out, 0, sizeof(*out));
                memcpy(out->login_server,f+2,u);
                memcpy(out->auth_key,f+2+u,k);
                out->allowed_peer = peer;
                ok = true;
            }
        }
    }
    board_secret_clear(f, sizeof(f));
    return ok;
}

bool board_decode_msh(const char *hex, size_t n, struct board_msh_provision *out)
{
    uint8_t f[MSH_FRAME_BYTES];
    if (!out || n != 2 * sizeof(f) || !decode(hex,n,f,sizeof(f)) || f[0] > 1 || f[1] > 1) return false;
    unsigned any = 0, all = 255;
    for (size_t i=2;i<sizeof(f);++i) { any |= f[i]; all &= f[i]; }
    if (!any || all == 255) return false;
    const char digits[] = "0123456789ABCDEF";
    for (size_t i=0;i<6;++i) {
        out->address[3*i] = digits[f[i+2] >> 4];
        out->address[3*i+1] = digits[f[i+2] & 15];
        out->address[3*i+2] = (i == 5) ? '\0' : ':';
    }
    out->random_address = f[0] != 0;
    out->allow_unsecured = f[1] != 0;
    return true;
}
