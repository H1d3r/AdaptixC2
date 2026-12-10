#pragma once

#include "ApiLoader.h"
#include "Syscalls.h"

void SleepObfuscate(ULONG dwSleepMs);
void SleepObfuscateWithEvent(HANDLE hEvent, ULONG dwSleepMs);
