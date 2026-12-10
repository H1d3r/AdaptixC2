#pragma once

#include "ApiLoader.h"

#define MAX_SYSCALLS       16
#define MAX_GADGETS        64
#define MAX_RET_GADGETS    32

struct SYSCALL_ENTRY {
    ULONG hash;
    DWORD ssn;
};

struct RET_GADGET {
    PVOID pAddr;
    BYTE  stackAdj;  // ADD RSP, <this>; RET
};

struct SYSCALL_TABLE {
    SYSCALL_ENTRY entries[MAX_SYSCALLS];
    ULONG count;

    // Randomized syscall;ret gadget pool (SysWhispers4 style)
    PVOID pGadgets[MAX_GADGETS];
    ULONG gadgetCount;

    // DoomSyscalls return address spoofing gadgets (ADD RSP, xx; RET)
    RET_GADGET retGadgets[MAX_RET_GADGETS];
    ULONG retGadgetCount;
};

extern SYSCALL_TABLE g_SyscallTable;

BOOL SyscallsInit();
BOOL IsRunningOnArm();

SYSCALL_ENTRY* SyscallLookup(ULONG funcHash);

NTSTATUS Sys_NtAllocateVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, ULONG_PTR ZeroBits, PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect);
NTSTATUS Sys_NtProtectVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize, ULONG NewProtect, PULONG OldProtect);
NTSTATUS Sys_NtFreeVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize, ULONG FreeType);
NTSTATUS Sys_NtOpenProcess(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PCLIENT_ID ClientId);
NTSTATUS Sys_NtClose(HANDLE Handle);
NTSTATUS Sys_NtQueryInformationProcess(HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength, PULONG ReturnLength);
NTSTATUS Sys_NtQuerySystemInformation(SYSTEM_INFORMATION_CLASS SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength);
NTSTATUS Sys_NtOpenProcessToken(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess, PHANDLE TokenHandle);
NTSTATUS Sys_NtOpenThreadToken(HANDLE ThreadHandle, ACCESS_MASK DesiredAccess, BOOLEAN OpenAsSelf, PHANDLE TokenHandle);
NTSTATUS Sys_NtWaitForSingleObject(HANDLE Handle, BOOLEAN Alertable, PLARGE_INTEGER Timeout);
