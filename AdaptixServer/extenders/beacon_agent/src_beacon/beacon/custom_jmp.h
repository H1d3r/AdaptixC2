#pragma once
#include <windows.h>

#ifdef _WIN64
typedef ULONG_PTR custom_jmp_buf[10];
#else
typedef ULONG_PTR custom_jmp_buf[6];
#endif

#ifdef __cplusplus
extern "C" {
#endif

int  custom_setjmp(custom_jmp_buf buf) __attribute__((returns_twice));
void custom_longjmp(custom_jmp_buf buf, int val) __attribute__((noreturn));

#ifdef __cplusplus
}
#endif
