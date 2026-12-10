#include "WaitMask.h"
#include "SleepObf.h"

static ULONG CalcSleepMs(ULONG worktime, ULONG sleepTime, ULONG jitter)
{
    ULONG maxSleepTime = 0;
    if (worktime) {
        maxSleepTime = worktime * 1000;
    }
    else if (sleepTime) {
        maxSleepTime = sleepTime * 1000;
        if (jitter) {
            ULONG deltaTime = 0;
            ULONG minTime = sleepTime * jitter / 100;
            if (minTime)
                deltaTime = GenerateRandom32() % minTime;
            if (deltaTime < maxSleepTime)
                maxSleepTime -= deltaTime * 1000;
        }
    }
    return maxSleepTime;
}

void WaitMask(ULONG worktime, ULONG sleepTime, ULONG jitter)
{
    ULONG ms = CalcSleepMs(worktime, sleepTime, jitter);
    mySleep(ms);
}

void WaitMaskWithEvent(HANDLE hEvent, ULONG worktime, ULONG sleepTime, ULONG jitter)
{
    ULONG maxSleepTime = CalcSleepMs(worktime, sleepTime, jitter);

    if (hEvent) {
        // (D) Encrypt beacon image during event-based wait too
        SleepObfuscateWithEvent(hEvent, maxSleepTime);
        ApiWin->ResetEvent(hEvent);
    }
    else {
        SleepObfuscate(maxSleepTime);
    }
}

void mySleep(ULONG ms)
{
    SleepObfuscate(ms);
}
