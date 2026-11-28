"""Small AES-GCM compatibility layer for Termux's package-provided OpenSSL 3."""
import ctypes as c
import os
from pathlib import Path


class InvalidTag(Exception):
    pass


class AESGCM:
    def __init__(self, key):
        if len(key) != 32:
            raise ValueError('Only 256-bit keys are supported')
        self.key = key
        prefix = Path(os.environ.get('PREFIX', '/data/data/com.termux/files/usr'))
        self.lib = c.CDLL(str(prefix / 'lib' / 'libcrypto.so.3'))
        p, n, np = c.c_void_p, c.c_int, c.POINTER(c.c_int)
        specs = {
            'EVP_CIPHER_CTX_new': (p,), 'EVP_aes_256_gcm': (p,),
            'EVP_CIPHER_CTX_free': (None, p), 'EVP_CIPHER_CTX_ctrl': (n, p, n, n, p),
        }
        for direction in ('Encrypt', 'Decrypt'):
            specs[f'EVP_{direction}Init_ex'] = (n, p, p, p, p, p)
            specs[f'EVP_{direction}Update'] = (n, p, p, np, p, n)
            specs[f'EVP_{direction}Final_ex'] = (n, p, p, np)
        for name, (result, *params) in specs.items():
            f = getattr(self.lib, name)
            f.restype, f.argtypes = result, params

    def _crypt(self, nonce, payload, aad, decrypt):
        if len(nonce) != 12 or len(payload) > 1024 or len(aad) > 1024:
            raise ValueError('Invalid AES-GCM input bounds')
        if decrypt and len(payload) < 16:
            raise InvalidTag()
        if decrypt:
            payload, tag = payload[:-16], c.create_string_buffer(payload[-16:], 16)
        else:
            tag = c.create_string_buffer(16)
        ctx = self.lib.EVP_CIPHER_CTX_new()
        if not ctx:
            raise ValueError('OpenSSL could not allocate a cipher context')
        out = c.create_string_buffer(len(payload) + 16)
        length = c.c_int()
        def check(result):
            if result != 1:
                raise ValueError('OpenSSL could not process the encrypted Termux key')
        try:
            name = 'Decrypt' if decrypt else 'Encrypt'
            init = getattr(self.lib, 'EVP_' + name + 'Init_ex')
            update = getattr(self.lib, 'EVP_' + name + 'Update')
            final = getattr(self.lib, 'EVP_' + name + 'Final_ex')
            check(init(ctx, self.lib.EVP_aes_256_gcm(), None, self.key, nonce))
            check(update(ctx, None, c.byref(length), aad, len(aad)))
            check(update(ctx, out, c.byref(length), payload, len(payload)))
            count = length.value
            if decrypt:
                check(self.lib.EVP_CIPHER_CTX_ctrl(ctx, 0x11, 16, tag))  # EVP_CTRL_GCM_SET_TAG
            code = final(ctx, c.byref(out, count), c.byref(length))
            if decrypt and code != 1:
                raise InvalidTag()
            check(code)
            data = out.raw[:count + length.value]
            if decrypt:
                return data
            check(self.lib.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, tag))  # EVP_CTRL_GCM_GET_TAG
            return data + tag.raw
        finally:
            c.memset(out, 0, len(out))
            self.lib.EVP_CIPHER_CTX_free(ctx)

    def encrypt(self, nonce, payload, aad):
        return self._crypt(nonce, payload, aad, False)

    def decrypt(self, nonce, payload, aad):
        return self._crypt(nonce, payload, aad, True)
