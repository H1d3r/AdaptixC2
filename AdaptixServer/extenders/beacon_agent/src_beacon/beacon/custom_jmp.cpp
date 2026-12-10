#include "custom_jmp.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifdef _WIN64

__attribute__((naked, returns_twice)) int custom_setjmp(custom_jmp_buf buf)
{
    __asm__ __volatile__(
        "mov [rcx],      rbx\n"
        "mov [rcx + 8],  rsp\n"
        "mov [rcx + 16], rbp\n"
        "mov [rcx + 24], r12\n"
        "mov [rcx + 32], r13\n"
        "mov [rcx + 40], r14\n"
        "mov [rcx + 48], r15\n"
        "mov [rcx + 56], rsi\n"
        "mov [rcx + 64], rdi\n"
        "mov rax, [rsp]\n"
        "mov [rcx + 72], rax\n"
        "xor eax, eax\n"
        "ret\n"
    );
}

__attribute__((naked)) void custom_longjmp(custom_jmp_buf buf, int val)
{
    __asm__ __volatile__(
        "mov rax, [rcx + 72]\n"
        "mov rbx, [rcx]\n"
        "mov rsp, [rcx + 8]\n"
        "mov rbp, [rcx + 16]\n"
        "mov r12, [rcx + 24]\n"
        "mov r13, [rcx + 32]\n"
        "mov r14, [rcx + 40]\n"
        "mov r15, [rcx + 48]\n"
        "mov rsi, [rcx + 56]\n"
        "mov rdi, [rcx + 64]\n"
        "test edx, edx\n"
        "jnz 1f\n"
        "inc edx\n"
        "1:\n"
        "mov eax, edx\n"
        "push rax\n"
        "mov rax, [rcx + 72]\n"
        "xchg rax, [rsp]\n"
        "ret\n"
    );
}

#else

__attribute__((naked, returns_twice)) int custom_setjmp(custom_jmp_buf buf)
{
    __asm__ __volatile__(
        "mov ecx, [esp + 4]\n"
        "mov [ecx],      ebx\n"
        "mov [ecx + 4],  esp\n"
        "mov [ecx + 8],  ebp\n"
        "mov [ecx + 12], esi\n"
        "mov [ecx + 16], edi\n"
        "mov eax, [esp]\n"
        "mov [ecx + 20], eax\n"
        "xor eax, eax\n"
        "ret\n"
    );
}

__attribute__((naked)) void custom_longjmp(custom_jmp_buf buf, int val)
{
    __asm__ __volatile__(
        "mov ecx, [esp + 4]\n"
        "mov edx, [esp + 8]\n"
        "mov eax, [ecx + 20]\n"
        "mov ebx, [ecx]\n"
        "mov esp, [ecx + 4]\n"
        "mov ebp, [ecx + 8]\n"
        "mov esi, [ecx + 12]\n"
        "mov edi, [ecx + 16]\n"
        "test edx, edx\n"
        "jnz 1f\n"
        "inc edx\n"
        "1:\n"
        "push eax\n"
        "mov eax, edx\n"
        "ret\n"
    );
}

#endif

#ifdef __cplusplus
}
#endif
