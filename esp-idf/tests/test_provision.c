#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "provision.h"

static size_t encode(const unsigned char *p, size_t n, char *dst)
{
    const char *hex="0123456789abcdef";
    for (size_t i=0; i<n; ++i) { dst[2*i]=hex[p[i]>>4]; dst[2*i+1]=hex[p[i]&15]; }
    return 2*n;
}

static size_t tail(const char *url, const char *secret, unsigned char *frame)
{
    size_t u=strlen(url), k=strlen(secret);
    frame[0]=u; frame[1]=k; memcpy(frame+2,url,u); memcpy(frame+2+u,secret,k);
    memcpy(frame+2+u+k,(unsigned char[]){100,70,0,2},4);
    return 2+u+k+4;
}

int main(void)
{
    unsigned char raw[TAIL_FRAME_BYTES]={11,8};
    char hex[TAIL_FRAME_BYTES*2+1];
    const char *ap="xiangyu804";
    raw[0]=strlen(ap);
    memcpy(raw+2,ap,strlen(ap)); memcpy(raw+2+strlen(ap),"testonly",8);
    struct board_wifi_provision w={0};
    size_t n=encode(raw,2+strlen(ap)+8+32,hex);
    assert(board_decode_wifi(hex,n,ap,&w));
    assert(!strcmp((char*)w.ssid,ap) && !strcmp((char*)w.password,"testonly"));
    assert(!board_decode_wifi(hex,n,"a-different-ap",&w));
    assert(!board_decode_wifi(hex,n-1,ap,&w));
    assert(!strcmp((char*)w.ssid,ap));
    const char *url="https://headscale.example.test:443";
    n=encode(raw,tail(url,"fixture-only-key",raw),hex);
    struct board_tail_provision t={0};
    assert(board_decode_tail(hex,n,&t));
    assert(t.allowed_peer == 0x64460002 && !strcmp(t.login_server,url));
    hex[n-8]='0'; hex[n-7]='a';
    assert(!board_decode_tail(hex,n,&t));
    n=encode(raw,tail("http://headscale.example.test","fixture-only-key",raw),hex);
    assert(!board_decode_tail(hex,n,&t));
    n=encode(raw,tail("https://headscale.example.test/path","fixture-only-key",raw),hex);
    assert(!board_decode_tail(hex,n,&t));
    n=encode(raw,tail("https://headscale.example.test:65536","fixture-only-key",raw),hex);
    assert(!board_decode_tail(hex,n,&t));
    n=encode(raw,tail(url,"",raw),hex);
    assert(board_decode_tail(hex,n,&t));  /* reuse persisted node identity */
    assert(t.auth_key[0]=='\0');
    board_secret_clear(&t,sizeof(t));
    for (size_t i=0;i<sizeof(t);i++) assert(((const unsigned char *)&t)[i]==0);
    struct board_msh_provision m={0};
    assert(board_decode_msh("0000028967452301",16,&m));
    assert(!m.random_address && !m.allow_unsecured && !strcmp(m.address,"02:89:67:45:23:01"));
    assert(board_decode_msh("0101C28967452301",16,&m));
    assert(m.random_address && m.allow_unsecured && !strcmp(m.address,"C2:89:67:45:23:01"));
    assert(!board_decode_msh("0200C28967452301",16,&m));
    assert(!board_decode_msh("0102C28967452301",16,&m));
    assert(!board_decode_msh("0000000000000000",16,&m));
    assert(!board_decode_msh("0000FFFFFFFFFFFF",16,&m));
    assert(!board_decode_msh("0000C2896745230Z",16,&m));
    assert(!board_decode_msh("0000C28967452301",15,&m));
    assert(m.random_address && m.allow_unsecured && !strcmp(m.address,"C2:89:67:45:23:01"));
    puts("USB provisioning frame tests passed");
}
