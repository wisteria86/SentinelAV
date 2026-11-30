// Purpose: Declare AMSI provider interfaces and shared native registration contracts.
// Works with: provider.cpp; harness.cpp; probe.cpp
// Used by: provider.cpp (the DLL), harness.cpp and probe.cpp (the two test programs)

// Shared definitions for the SentinelAV AMSI provider.
//
// AMSI (Antimalware Scan Interface) is the Windows feature that lets script hosts such as
// PowerShell hand a script to installed antivirus products before running it. A product joins
// in by shipping a small COM DLL (the "provider"). This header holds the few values the
// provider DLL and its two test programs must agree on.

#pragma once
#include <windows.h>
#include <amsi.h>

// The COM class ID that identifies our provider to Windows.
// Not registered by this build or its test harness.
inline constexpr CLSID CLSID_SentinelAmsi =
    {0xde3be5b6,0x4db7,0x4f8f,{0xa7,0x1c,0x05,0x76,0xcd,0xaf,0x45,0x81}};
// The largest buffer (1 MiB) the provider will copy and send for scanning; bigger ones are refused.
inline constexpr ULONG kMaxContent = 1024 * 1024;

#ifdef SENTINEL_AMSI_TESTING
// Test builds only: send scans to the named pipe `name` and accept it only if the process
// serving that pipe has the id `expectedPid`. The production DLL does not contain this function.
void SetTestBroker(const wchar_t* name, DWORD expectedPid);
#endif
