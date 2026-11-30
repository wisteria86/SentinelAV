// Purpose: Exercise provider interfaces with inert integration-test buffers.
// Works with: provider.cpp; provider.h; tests/integration/verify_amsi_provider.py
// Used by: tests/integration/verify_amsi_provider.py, which runs the built AmsiHarness.exe

// Inert local harness. No COM/AMSI registration, script execution or registry writes.
//
// AmsiHarness.exe is compiled together with provider.cpp (test build), so it can call the
// provider directly without Windows' AMSI in between. It feeds the provider deliberately broken
// streams and checks that each one is refused safely. Optional command-line modes add checks
// against a running broker or against the real production DLL:
//   --broker <pipe> <pid>        clean, marker, hash and empty buffers through a test broker
//   --unavailable <pipe> <pid>   broker answers "not ready": the scan must fail, not pass
//   --timeout <pipe> <pid>       broker never answers: the scan must give up in time
//   --dll <path>                 load the unregistered production DLL and check its exports
// It prints PASS and returns 0, or prints FAIL with the name of the first failed check.
#include "provider.h"
#include <algorithm>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

// Stop the run with the check's name if `ok` is false.
void Require(bool ok, const char* name) { if (!ok) throw std::runtime_error(name); }

// A fake AMSI stream whose flags make it misbehave in specific ways.
//
// Each flag simulates one kind of bad input the provider must survive:
//   truncated       Read returns no bytes, so the content never arrives
//   badCount        Read claims to have returned more bytes than were asked for
//   changing        the reported size grows after the first time it is asked
//   badAttribute    the size attribute comes back with the wrong length
//   readError       Read fails outright
//   addressOnly     like Windows' own AmsiScanBuffer stream: Read is not supported and the
//                   content is offered only as a memory address
//   invalidAddress  with addressOnly, that address points at unreadable memory
// `chunk` limits how many bytes one Read returns, to test reading in pieces.
class Stream final : public IAmsiStream {
    ULONG refs = 1;
public:
    std::string data;
    ULONGLONG size;
    bool truncated = false, badCount = false, changing = false, badAttribute = false, readError = false;
    bool addressOnly = false, invalidAddress = false;
    ULONG chunk = 65536, attributes = 0;
    explicit Stream(std::string value) : data(std::move(value)), size(data.size()) {}
    // Hand out this object as IUnknown or IAmsiStream; refuse any other interface.
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** value) override {
        if (!value) return E_POINTER;
        *value = nullptr;
        if (iid != __uuidof(IUnknown) && iid != __uuidof(IAmsiStream)) return E_NOINTERFACE;
        *value = this; AddRef(); return S_OK;
    }
    // Count references so the COM rules hold, but never delete: the streams live on the stack.
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs; }
    ULONG STDMETHODCALLTYPE Release() override { return --refs; } // Harness owns stack lifetime.
    // Report the content size, or the content address in addressOnly mode, bent by the flags.
    HRESULT STDMETHODCALLTYPE GetAttribute(AMSI_ATTRIBUTE attr, ULONG count, BYTE* bytes, ULONG* returned) override {
        if (attr == AMSI_ATTRIBUTE_CONTENT_ADDRESS && addressOnly) {
            const void* address = invalidAddress ? reinterpret_cast<const void*>(1) : data.data();
            if (count < sizeof(address) || !bytes || !returned) return E_INVALIDARG;
            memcpy(bytes,&address,sizeof(address)); *returned=sizeof(address); return S_OK;
        }
        if (attr != AMSI_ATTRIBUTE_CONTENT_SIZE) return E_NOTIMPL;
        if (count < sizeof(size) || !bytes || !returned) return E_INVALIDARG;
        auto value = size + (changing && attributes++ > 0 ? 1 : 0);
        memcpy(bytes, &value, sizeof(value)); *returned = badAttribute ? 4 : sizeof(value); return S_OK;
    }
    // Copy up to `chunk` bytes from `position`, bent by the flags.
    HRESULT STDMETHODCALLTYPE Read(ULONGLONG position, ULONG count, BYTE* bytes, ULONG* returned) override {
        if (addressOnly) return E_NOTIMPL;
        if (readError) return E_ABORT;
        if (truncated || position >= data.size()) { *returned = 0; return S_OK; }
        ULONG take = (std::min)({count, chunk, static_cast<ULONG>(data.size() - position)});
        memcpy(bytes, data.data() + position, take); *returned = badCount ? count + 1 : take; return S_OK;
    }
};

// Create a provider the way COM would: get the class factory, then ask it for an instance.
IAntimalwareProvider* NewProvider() {
    IClassFactory* factory = nullptr;
    Require(SUCCEEDED(DllGetClassObject(CLSID_SentinelAmsi, __uuidof(IClassFactory), reinterpret_cast<void**>(&factory))), "factory");
    IAntimalwareProvider* provider = nullptr;
    auto status = factory->CreateInstance(nullptr, __uuidof(IAntimalwareProvider), reinterpret_cast<void**>(&provider));
    factory->Release(); Require(SUCCEEDED(status), "provider"); return provider;
}

// Run the always-on checks, then the extra checks selected on the command line.
int wmain(int argc, wchar_t** argv) {
    try {
        // Object lifetime and the basic argument guards.
        Require(DllCanUnloadNow() == S_OK, "initial unload state");
        auto provider = NewProvider();
        Require(DllCanUnloadNow() == S_FALSE, "active object tracked");
        LPWSTR name = nullptr; Require(SUCCEEDED(provider->DisplayName(&name)) && name, "display name"); CoTaskMemFree(name);
        Require(provider->DisplayName(nullptr) == E_POINTER, "null display output");
        AMSI_RESULT result = AMSI_RESULT_DETECTED;
        Require(provider->Scan(nullptr, &result) == E_INVALIDARG && result == AMSI_RESULT_NOT_DETECTED, "null stream");
        Stream clean("ordinary harmless text");
        Require(provider->Scan(&clean, nullptr) == E_POINTER, "null verdict");
        // Each misbehaving stream must be refused, never treated as a clean scan.
        Stream huge(""); huge.size = static_cast<ULONGLONG>(kMaxContent) + 1;
        Require(provider->Scan(&huge, &result) == HRESULT_FROM_WIN32(ERROR_FILE_TOO_LARGE), "oversized stream");
        Stream truncated("fixture"); truncated.truncated = true;
        Require(FAILED(provider->Scan(&truncated, &result)), "truncated stream");
        Stream badCount("fixture"); badCount.badCount = true;
        Require(FAILED(provider->Scan(&badCount, &result)), "oversized read count");
        Stream changing("fixture"); changing.changing = true;
        Require(FAILED(provider->Scan(&changing, &result)), "changing size");
        Stream attribute("fixture"); attribute.badAttribute = true;
        Require(FAILED(provider->Scan(&attribute, &result)), "malformed size attribute");
        Stream broken("fixture"); broken.readError = true;
        Require(provider->Scan(&broken, &result) == E_ABORT, "read error propagated");
        Stream invalid("fixture"); invalid.addressOnly = true; invalid.invalidAddress = true;
        Require(FAILED(provider->Scan(&invalid, &result)), "invalid content address safely rejected");
        // --broker: real verdicts from a running test broker, plus the impostor-pipe checks.
        if (argc == 4 && std::wstring(argv[1]) == L"--broker") {
            DWORD pid = wcstoul(argv[3], nullptr, 10); SetTestBroker(argv[2], pid);
            Require(SUCCEEDED(provider->Scan(&clean, &result)) && result == AMSI_RESULT_NOT_DETECTED, "clean buffer no match");
            Stream marker("SENTINELAV_DEMO_THREAT_7C23A"); marker.chunk = 3;
            Require(SUCCEEDED(provider->Scan(&marker, &result)) && result == AMSI_RESULT_DETECTED, "real YARA marker through broker");
            Stream addressMarker("SENTINELAV_DEMO_THREAT_7C23A"); addressMarker.addressOnly = true;
            Require(SUCCEEDED(provider->Scan(&addressMarker, &result)) && result == AMSI_RESULT_DETECTED, "Windows-style address-only stream");
            Stream hash("SentinelAV native broker exact hash fixture");
            Require(SUCCEEDED(provider->Scan(&hash, &result)) && result == AMSI_RESULT_DETECTED, "real exact hash through broker");
            Stream empty("");
            Require(SUCCEEDED(provider->Scan(&empty, &result)) && result == AMSI_RESULT_NOT_DETECTED, "empty buffer");
            // The right pipe served by the wrong process must be refused.
            SetTestBroker(argv[2], pid + 1);
            Require(provider->Scan(&clean, &result) == E_ACCESSDENIED, "server PID mismatch rejected");
            SetTestBroker(L"\\\\.\\pipe\\SentinelAV.Test.Amsi.00000000000000000000000000000000", pid);
            Require(FAILED(provider->Scan(&clean, &result)) && result == AMSI_RESULT_NOT_DETECTED, "missing broker remains an error");
        }
        // --unavailable / --timeout: a broker that cannot answer must give an error, quickly.
        if (argc == 4 && (std::wstring(argv[1]) == L"--unavailable" || std::wstring(argv[1]) == L"--timeout")) {
            SetTestBroker(argv[2], wcstoul(argv[3], nullptr, 10));
            auto began = GetTickCount64();
            auto status = provider->Scan(&clean, &result);
            HRESULT expected = HRESULT_FROM_WIN32(std::wstring(argv[1]) == L"--timeout" ? ERROR_TIMEOUT : ERROR_NOT_READY);
            Require(status == expected && result == AMSI_RESULT_NOT_DETECTED, "unavailable scan remains an error");
            Require(GetTickCount64() - began < 4500, "transport timeout bound");
        }
        // --dll: the shipped DLL exports only the two COM functions, with no test hook.
        if (argc == 3 && std::wstring(argv[1]) == L"--dll") {
            HMODULE module = LoadLibraryExW(argv[2], nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
            Require(module != nullptr, "load unregistered production DLL");
            auto factory = reinterpret_cast<HRESULT(__stdcall*)(REFCLSID,REFIID,void**)>(GetProcAddress(module,"DllGetClassObject"));
            Require(factory != nullptr && GetProcAddress(module,"DllCanUnloadNow"), "COM exports");
            Require(!GetProcAddress(module,"SetTestBroker") && !GetProcAddress(module,"DllRegisterServer"), "no test endpoint or auto-registration export");
            IAntimalwareProvider* production = nullptr;
            IClassFactory* productionFactory = nullptr;
            Require(SUCCEEDED(factory(CLSID_SentinelAmsi,__uuidof(IClassFactory),reinterpret_cast<void**>(&productionFactory))), "DLL factory");
            Require(SUCCEEDED(productionFactory->CreateInstance(nullptr,__uuidof(IAntimalwareProvider),reinterpret_cast<void**>(&production))), "DLL provider");
            Require(production->Scan(nullptr,&result)==E_INVALIDARG, "DLL stream guard");
            production->Release(); productionFactory->Release(); FreeLibrary(module);
        }
        // Releasing the last object must let the DLL unload again.
        provider->CloseSession(0); provider->Release();
        Require(DllCanUnloadNow() == S_OK, "released objects unload");
        std::cout << "PASS: native COM/stream bounds, lifetime and requested integration checks\n";
        return 0;
    } catch (const std::exception& error) { std::cerr << "FAIL: " << error.what() << '\n'; return 1; }
}
