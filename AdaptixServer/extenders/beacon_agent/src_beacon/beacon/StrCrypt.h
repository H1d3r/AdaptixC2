#pragma once

//
// Compile-time XOR string and byte-array encryption.
// All literals are encrypted in .rdata at build time.
// Decryption happens on the stack at runtime.
//

template <unsigned int N>
struct XorStr {
    char encrypted[N];
    unsigned char key;

    constexpr XorStr(const char (&str)[N], unsigned char k)
        : encrypted{}, key(k)
    {
        for (unsigned int i = 0; i < N; i++)
            encrypted[i] = str[i] ^ k;
    }

    // Decrypt onto caller-provided stack buffer, return pointer
    char* decrypt(char* buf) const {
        for (unsigned int i = 0; i < N; i++)
            buf[i] = encrypted[i] ^ key;
        return buf;
    }
};

// Key derivation: use line and counter to produce a non-zero byte
#define _XKEY(line, cnt) ((unsigned char)(((line) * 131 + (cnt) * 37 + 17) & 0xFF) | 1)

// Usage: char _buf[sizeof("amsi.dll")]; char* s = XORSTR("amsi.dll", _buf);
// Or use the auto-buffer version below.
#define XORSTR_BUF(str, buf) \
    ([]() -> const XorStr<sizeof(str)>& { \
        static constexpr XorStr<sizeof(str)> _x(str, _XKEY(__LINE__, __COUNTER__)); \
        return _x; \
    }()).decrypt(buf)

// Auto-buffer version: declares a stack array and decrypts into it.
// Returns char*. The buffer lives until end of enclosing scope.
#define XORSTR(str) \
    ([&]() -> char* { \
        static constexpr XorStr<sizeof(str)> _x(str, _XKEY(__LINE__, __COUNTER__)); \
        static_assert(sizeof(str) <= 256, "XORSTR: string too long"); \
        char* _buf = (char*)__builtin_alloca(sizeof(str)); \
        _x.decrypt(_buf); \
        return _buf; \
    }())


// Byte array encryption for patch bytes
template <unsigned int N>
struct XorBytes {
    unsigned char encrypted[N];
    unsigned char key;

    constexpr XorBytes(const unsigned char (&arr)[N], unsigned char k)
        : encrypted{}, key(k)
    {
        for (unsigned int i = 0; i < N; i++)
            encrypted[i] = arr[i] ^ k;
    }

    void decrypt(unsigned char* buf) const {
        for (unsigned int i = 0; i < N; i++)
            buf[i] = encrypted[i] ^ key;
    }
};

// Helper to construct XorBytes from an initializer list at compile time
#define _XORBYTES_IMPL(key, ...) \
    ([]() -> const auto& { \
        static constexpr unsigned char _raw[] = { __VA_ARGS__ }; \
        static constexpr XorBytes<sizeof(_raw)> _x(_raw, key); \
        return _x; \
    }())

// Usage: BYTE buf[6]; XORBYTES_DECODE(buf, 0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3);
#define XORBYTES_DECODE(buf, ...) \
    _XORBYTES_IMPL(_XKEY(__LINE__, __COUNTER__), __VA_ARGS__).decrypt((unsigned char*)(buf))
