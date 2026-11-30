// Purpose: Implement the COM AMSI provider and forward bounded buffers to the local broker.
// Works with: provider.h; provider.def; platform/core/amsi_broker.py; scripts/build-amsi.ps1
// Used by: Windows AMSI, which loads SentinelAVAmsi.dll into script hosts such as PowerShell

// How a scan flows:
//   1. A script host (PowerShell, the Windows Script Host, ...) asks AMSI to check some content.
//   2. AMSI calls Provider::Scan below with a stream holding that content.
//   3. Scan copies at most kMaxContent bytes out of the stream.
//   4. Inspect sends the bytes over a named pipe to the SentinelAV service (the Python "broker"
//      in platform/core/amsi_broker.py), which runs the real detection engine.
//   5. The broker's one-word answer (clean / detected / not ready) goes back to AMSI.
// The DLL itself never decides whether content is malicious; it only moves bytes safely.

#include "provider.h"
#include <algorithm>
#include <atomic>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <vector>

namespace {
// Live COM objects, LockServer calls, and scans in progress. COM may unload the DLL only when
// the first two are zero; the third caps how many scans can run at once.
std::atomic<long> objects{0}, locks{0}, scans{0};
// "SMA1" in little-endian ASCII: the first word of every request and reply on the pipe.
constexpr DWORD magic = 0x31414d53;
// Each scan, including its pipe round trip, must finish within three seconds.
constexpr DWORD timeoutMs = 3000;
// The pipe the SentinelAV service listens on.
constexpr wchar_t pipeName[] = L"\\\\.\\pipe\\SentinelAV.Amsi.v1";

// Owns a Windows HANDLE and closes it when it goes out of scope, so no early return can leak it.
struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE h) : value(h) {}
    ~Handle() { if (value != INVALID_HANDLE_VALUE && value) CloseHandle(value); }
    Handle(const Handle&) = delete;
};
// The same idea for Service Control Manager handles, which need CloseServiceHandle instead.
struct ServiceHandle {
    SC_HANDLE value;
    explicit ServiceHandle(SC_HANDLE h) : value(h) {}
    ~ServiceHandle() { if (value) CloseServiceHandle(value); }
};
#ifdef SENTINEL_AMSI_TESTING
// Test builds only: a stand-in pipe and the process id expected to serve it.
std::wstring testPipe;
DWORD testPid = 0;
#endif

// Find the process id of the running SentinelAV protection service.
//
// Inspect later checks that the process answering on the pipe is this exact process, so another
// program cannot pretend to be the scanner by creating a pipe with the same name.
// Fails if the service is missing or not running.
HRESULT ExpectedServer(DWORD* pid) {
#ifdef SENTINEL_AMSI_TESTING
    if (!testPipe.empty()) { *pid = testPid; return S_OK; }
#endif
    ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager.value) return HRESULT_FROM_WIN32(GetLastError());
    ServiceHandle service(OpenServiceW(manager.value, L"SentinelAVProtection", SERVICE_QUERY_STATUS));
    if (!service.value) return HRESULT_FROM_WIN32(GetLastError());
    SERVICE_STATUS_PROCESS state{};
    DWORD needed = 0;
    if (!QueryServiceStatusEx(service.value, SC_STATUS_PROCESS_INFO,
        reinterpret_cast<BYTE*>(&state), sizeof(state), &needed)) return HRESULT_FROM_WIN32(GetLastError());
    if (state.dwCurrentState != SERVICE_RUNNING || !state.dwProcessId)
        return HRESULT_FROM_WIN32(ERROR_SERVICE_NOT_ACTIVE);
    *pid = state.dwProcessId;
    return S_OK;
}

// Write (write = true) or read (write = false) exactly `length` bytes on the pipe.
//
// Uses overlapped (asynchronous) I/O so every step can be abandoned at `deadline`: a slow or
// stuck service can never hang the script host. A short transfer is repeated until all bytes
// have moved; a zero-byte or impossible count is treated as broken data.
HRESULT Transfer(HANDLE pipe, bool write, void* bytes, DWORD length, ULONGLONG deadline) {
    DWORD offset = 0;
    while (offset < length) {
        Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!event.value) return HRESULT_FROM_WIN32(GetLastError());
        OVERLAPPED operation{};
        operation.hEvent = event.value;
        DWORD count = 0;
        BOOL ok = write ? WriteFile(pipe, static_cast<BYTE*>(bytes) + offset, length - offset, &count, &operation)
                        : ReadFile(pipe, static_cast<BYTE*>(bytes) + offset, length - offset, &count, &operation);
        if (!ok) {
            DWORD error = GetLastError();
            if (error != ERROR_IO_PENDING) return HRESULT_FROM_WIN32(error);
            // The operation is still running: wait for it, but only until the deadline.
            auto now = GetTickCount64();
            DWORD wait = now >= deadline ? 0 : static_cast<DWORD>(deadline - now);
            DWORD state = WaitForSingleObject(event.value, wait);
            if (state != WAIT_OBJECT_0) {
                // Out of time: cancel it and wait for the cancel to land before `operation` goes away.
                CancelIoEx(pipe, &operation);
                GetOverlappedResult(pipe, &operation, &count, TRUE);
                return HRESULT_FROM_WIN32(state == WAIT_TIMEOUT ? ERROR_TIMEOUT : ERROR_GEN_FAILURE);
            }
            if (!GetOverlappedResult(pipe, &operation, &count, FALSE)) return HRESULT_FROM_WIN32(GetLastError());
        }
        if (!count || count > length - offset) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        offset += count;
    }
    return S_OK;
}

// Send `content` to the SentinelAV service and turn its answer into an AMSI result.
//
// The exchange is three 32-bit words each way plus the content:
//   request: magic, version 1, content length, then the content bytes
//   reply:   magic, version 1, verdict (0 = clean, 1 = detected, 2 = service not ready)
// Any failure (no service, wrong process on the pipe, timeout, malformed reply) is returned as
// an error rather than as "clean", so AMSI knows the content was not actually checked.
HRESULT Inspect(std::vector<BYTE>& content, AMSI_RESULT* result, ULONGLONG deadline) {
    DWORD expected = 0;
    HRESULT status = ExpectedServer(&expected);
    if (FAILED(status)) return status;
    const wchar_t* name = pipeName;
#ifdef SENTINEL_AMSI_TESTING
    if (!testPipe.empty()) name = testPipe.c_str();
#endif
    // Open the pipe, waiting (up to the deadline) while every instance is busy.
    // Write-data only; clients cannot create another server instance with this ACL.
    HANDLE opened = INVALID_HANDLE_VALUE;
    do {
        opened = CreateFileW(name, FILE_GENERIC_READ | FILE_WRITE_DATA, 0, nullptr, OPEN_EXISTING,
                            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (opened != INVALID_HANDLE_VALUE || GetLastError() != ERROR_PIPE_BUSY) break;
        auto now = GetTickCount64();
        if (now >= deadline || !WaitNamedPipeW(name, static_cast<DWORD>(deadline - now)))
            return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
    } while (GetTickCount64() < deadline);
    Handle pipe(opened);
    if (pipe.value == INVALID_HANDLE_VALUE) return HRESULT_FROM_WIN32(GetLastError());
    // Only talk to the real service: the process serving this pipe must be the one we looked up.
    ULONG actual = 0;
    if (!GetNamedPipeServerProcessId(pipe.value, &actual)) return HRESULT_FROM_WIN32(GetLastError());
    if (actual != expected) return E_ACCESSDENIED;
    DWORD request[3] = {magic, 1, static_cast<DWORD>(content.size())};
    status = Transfer(pipe.value, true, request, sizeof(request), deadline);
    if (SUCCEEDED(status) && !content.empty())
        status = Transfer(pipe.value, true, content.data(), static_cast<DWORD>(content.size()), deadline);
    DWORD reply[3]{};
    if (SUCCEEDED(status)) status = Transfer(pipe.value, false, reply, sizeof(reply), deadline);
    if (FAILED(status)) return status;
    if (reply[0] != magic || reply[1] != 1 || reply[2] > 2) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    if (reply[2] == 2) return HRESULT_FROM_WIN32(ERROR_NOT_READY);
    *result = reply[2] == 1 ? AMSI_RESULT_DETECTED : AMSI_RESULT_NOT_DETECTED;
    return S_OK;
}

// The AMSI provider object that Windows calls for every scan.
//
// It is a COM object, so it is reference-counted: AddRef/Release track how many callers hold it,
// and it deletes itself when the last one lets go.
class Provider final : public IAntimalwareProvider {
    std::atomic<ULONG> refs{1};
public:
    Provider() { ++objects; }
    ~Provider() { --objects; }
    // Hand out this object as IUnknown or IAntimalwareProvider; refuse any other interface.
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** value) override {
        if (!value) return E_POINTER;
        *value = nullptr;
        if (iid != __uuidof(IUnknown) && iid != __uuidof(IAntimalwareProvider)) return E_NOINTERFACE;
        *value = static_cast<IAntimalwareProvider*>(this); AddRef(); return S_OK;
    }
    // One more caller is holding this object.
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs; }
    // One caller let go; free the object when nobody holds it any more.
    ULONG STDMETHODCALLTYPE Release() override { ULONG count = --refs; if (!count) delete this; return count; }
    // Read the content AMSI wants checked and ask the SentinelAV service for a verdict.
    //
    // The result starts as "not detected" so that every early exit leaves a defined answer, but
    // every problem is also reported through the returned HRESULT. Safety limits:
    //   - at most 4 scans run at once (a fifth gets ERROR_BUSY);
    //   - content larger than kMaxContent is refused rather than partly scanned;
    //   - the whole scan, including the pipe round trip, must finish within timeoutMs;
    //   - if the content size changes while it is being read, the scan is refused.
    HRESULT STDMETHODCALLTYPE Scan(IAmsiStream* stream, AMSI_RESULT* result) override {
        if (!result) return E_POINTER;
        *result = AMSI_RESULT_NOT_DETECTED;
        if (!stream) return E_INVALIDARG;
        if (++scans > 4) { --scans; return HRESULT_FROM_WIN32(ERROR_BUSY); }
        // Gives the scan slot back however this function exits.
        struct Active { ~Active() { --scans; } } active;
        try {
            ULONGLONG deadline = GetTickCount64() + timeoutMs;
            // Ask the stream how big the content is.
            ULONGLONG size = 0;
            ULONG returned = 0;
            HRESULT status = stream->GetAttribute(AMSI_ATTRIBUTE_CONTENT_SIZE, sizeof(size),
                                                 reinterpret_cast<BYTE*>(&size), &returned);
            if (FAILED(status)) return status;
            if (returned != sizeof(size)) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            if (size > kMaxContent) return HRESULT_FROM_WIN32(ERROR_FILE_TOO_LARGE);
            // Copy the content out in chunks of at most 64 KiB.
            std::vector<BYTE> bytes(static_cast<size_t>(size));
            ULONG offset = 0;
            while (offset < bytes.size()) {
                if (GetTickCount64() >= deadline) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
                ULONG count = 0, requested = (std::min)(65536UL, static_cast<ULONG>(bytes.size()) - offset);
                status = stream->Read(offset, requested, bytes.data() + offset, &count);
                if (status == E_NOTIMPL) {
                    // Windows' AmsiScanBuffer stream exposes an address and
                    // returns E_NOTIMPL from Read. Copy through the kernel's
                    // checked self-process read API; never dereference it.
                    const void* address = nullptr;
                    status = stream->GetAttribute(AMSI_ATTRIBUTE_CONTENT_ADDRESS, sizeof(address),
                                                  reinterpret_cast<BYTE*>(&address), &returned);
                    if (FAILED(status)) return status;
                    if (returned != sizeof(address) || !address) return E_POINTER;
                    SIZE_T copied = 0;
                    if (!ReadProcessMemory(GetCurrentProcess(), address, bytes.data(), bytes.size(), &copied))
                        return HRESULT_FROM_WIN32(GetLastError());
                    if (copied != bytes.size()) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                    offset = static_cast<ULONG>(bytes.size());
                    break;
                }
                if (FAILED(status)) return status;
                if (!count || count > requested) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                offset += count;
            }
            if (GetTickCount64() >= deadline) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
            // Reject growing streams instead of silently scanning only a prefix.
            ULONGLONG finalSize = 0;
            status = stream->GetAttribute(AMSI_ATTRIBUTE_CONTENT_SIZE, sizeof(finalSize),
                                         reinterpret_cast<BYTE*>(&finalSize), &returned);
            if (FAILED(status)) return status;
            if (returned != sizeof(finalSize) || finalSize != size) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            return Inspect(bytes, result, deadline);
        } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
          catch (...) { return E_UNEXPECTED; }
    }
    // Called when a script host finishes a group of related scans; there is nothing to clean up.
    void STDMETHODCALLTYPE CloseSession(ULONGLONG) override {} // Session correlation is not yet implemented.
    // Return the provider's display name in memory the caller frees with CoTaskMemFree.
    HRESULT STDMETHODCALLTYPE DisplayName(LPWSTR* name) override {
        if (!name) return E_POINTER;
        constexpr wchar_t text[] = L"SentinelAV AMSI (prototype)";
        *name = static_cast<LPWSTR>(CoTaskMemAlloc(sizeof(text)));
        if (!*name) return E_OUTOFMEMORY;
        memcpy(*name, text, sizeof(text)); return S_OK;
    }
};

// The COM class factory: the object Windows asks to create new Provider instances.
class Factory final : public IClassFactory {
    std::atomic<ULONG> refs{1};
public:
    Factory() { ++objects; }
    ~Factory() { --objects; }
    // Hand out this object as IUnknown or IClassFactory; refuse any other interface.
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** value) override {
        if (!value) return E_POINTER;
        *value = nullptr;
        if (iid != __uuidof(IUnknown) && iid != __uuidof(IClassFactory)) return E_NOINTERFACE;
        *value = static_cast<IClassFactory*>(this); AddRef(); return S_OK;
    }
    // One more caller is holding the factory.
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs; }
    // One caller let go; free the factory when nobody holds it any more.
    ULONG STDMETHODCALLTYPE Release() override { ULONG count = --refs; if (!count) delete this; return count; }
    // Create a new Provider and return the interface the caller asked for.
    // Aggregation (wrapping it inside another COM object) is not supported.
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID iid, void** value) override {
        if (!value) return E_POINTER;
        *value = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        auto provider = new(std::nothrow) Provider();
        if (!provider) return E_OUTOFMEMORY;
        HRESULT status = provider->QueryInterface(iid, value); provider->Release(); return status;
    }
    // Keep the DLL loaded (lock = TRUE) or allow it to unload again (lock = FALSE).
    // The count never drops below zero, even if a caller unlocks more often than it locked.
    HRESULT STDMETHODCALLTYPE LockServer(BOOL lock) override {
        if (lock) ++locks;
        else {
            long count = locks.load();
            while (count > 0 && !locks.compare_exchange_weak(count, count - 1)) {}
        }
        return S_OK;
    }
};
} // namespace

#ifdef SENTINEL_AMSI_TESTING
// Test builds only: point scans at a test pipe and the process id expected to serve it.
void SetTestBroker(const wchar_t* name, DWORD expectedPid) { testPipe = name; testPid = expectedPid; }
#endif

// DLL export: COM calls this to get the class factory for our provider's class ID.
STDAPI DllGetClassObject(REFCLSID clsid, REFIID iid, void** value) {
    if (!value) return E_POINTER;
    *value = nullptr;
    if (clsid != CLSID_SentinelAmsi) return CLASS_E_CLASSNOTAVAILABLE;
    auto factory = new(std::nothrow) Factory();
    if (!factory) return E_OUTOFMEMORY;
    HRESULT status = factory->QueryInterface(iid, value); factory->Release(); return status;
}
// DLL export: COM calls this to ask whether the DLL can be unloaded.
// Answers yes only when no provider or factory objects are alive and nothing has locked it.
STDAPI DllCanUnloadNow() {
    return objects == 0 && locks == 0 ? S_OK : S_FALSE;
}
