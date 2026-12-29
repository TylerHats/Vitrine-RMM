// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

#include <windows.h>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <new>

#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif

extern "C" int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, LPWSTR lpCmdLine, int nCmdShow);

typedef void (__cdecl* InitFn)(void);
extern "C" {
__attribute__((section(".ctors"), used)) InitFn __vitrine_ctors_begin[1] = { reinterpret_cast<InitFn>(static_cast<uintptr_t>(-1)) };
extern InitFn __vitrine_ctors_end[];
__attribute__((section(".CRT$XCA"), used)) InitFn __vitrine_crt_xca[1] = { nullptr };
__attribute__((section(".CRT$XCZ"), used)) InitFn __vitrine_crt_xcz[1] = { nullptr };
}

static void runGlobalConstructors() {
  for (InitFn* p = __vitrine_crt_xca + 1; p < __vitrine_crt_xcz; ++p) {
    if (*p) (*p)();
  }
  for (InitFn* p = __vitrine_ctors_end; p > __vitrine_ctors_begin + 1; ) {
    --p;
    if (*p && reinterpret_cast<uintptr_t>(*p) != ~static_cast<uintptr_t>(0)) {
      (*p)();
    }
  }
}

namespace std {
void __throw_bad_alloc() { ExitProcess(1); }
void __throw_bad_array_new_length() { ExitProcess(1); }
void __throw_length_error(const char*) { ExitProcess(1); }
void __throw_logic_error(const char*) { ExitProcess(1); }
void __throw_out_of_range(const char*) { ExitProcess(1); }
void __throw_out_of_range_fmt(const char*, ...) { ExitProcess(1); }
void __throw_runtime_error(const char*) { ExitProcess(1); }
void __throw_invalid_argument(const char*) { ExitProcess(1); }
}

void* operator new(std::size_t n) {
  if (n == 0) n = 1;
  void* p = HeapAlloc(GetProcessHeap(), 0, n);
  if (!p) ExitProcess(1);
  return p;
}
void* operator new[](std::size_t n) { return ::operator new(n); }
void* operator new(std::size_t n, const std::nothrow_t&) noexcept {
  if (n == 0) n = 1;
  return HeapAlloc(GetProcessHeap(), 0, n);
}
void* operator new[](std::size_t n, const std::nothrow_t&) noexcept {
  if (n == 0) n = 1;
  return HeapAlloc(GetProcessHeap(), 0, n);
}
void operator delete(void* p) noexcept { if (p) HeapFree(GetProcessHeap(), 0, p); }
void operator delete[](void* p) noexcept { if (p) HeapFree(GetProcessHeap(), 0, p); }
void operator delete(void* p, std::size_t) noexcept { if (p) HeapFree(GetProcessHeap(), 0, p); }
void operator delete[](void* p, std::size_t) noexcept { if (p) HeapFree(GetProcessHeap(), 0, p); }

static void* allocAlignedHeap(std::size_t n, std::align_val_t al, bool exitOnFail) {
  if (n == 0) n = 1;
  std::size_t align = static_cast<std::size_t>(al);
  if (align < sizeof(void*)) align = sizeof(void*);
  if ((align & (align - 1)) != 0) {
    std::size_t pow2 = sizeof(void*);
    while (pow2 < align && pow2 <= (SIZE_MAX >> 1)) pow2 <<= 1;
    align = pow2;
  }
  if (n > SIZE_MAX - align - sizeof(void*)) {
    if (exitOnFail) ExitProcess(1);
    return nullptr;
  }
  void* raw = HeapAlloc(GetProcessHeap(), 0, n + align - 1 + sizeof(void*));
  if (!raw) {
    if (exitOnFail) ExitProcess(1);
    return nullptr;
  }
  uintptr_t base = reinterpret_cast<uintptr_t>(raw) + sizeof(void*);
  uintptr_t aligned = (base + align - 1) & ~(static_cast<uintptr_t>(align) - 1);
  reinterpret_cast<void**>(aligned)[-1] = raw;
  return reinterpret_cast<void*>(aligned);
}
static void freeAlignedHeap(void* p) noexcept {
  if (!p) return;
  void* raw = reinterpret_cast<void**>(p)[-1];
  HeapFree(GetProcessHeap(), 0, raw);
}
void* operator new(std::size_t n, std::align_val_t al) { return allocAlignedHeap(n, al, true); }
void* operator new[](std::size_t n, std::align_val_t al) { return allocAlignedHeap(n, al, true); }
void* operator new(std::size_t n, std::align_val_t al, const std::nothrow_t&) noexcept { return allocAlignedHeap(n, al, false); }
void* operator new[](std::size_t n, std::align_val_t al, const std::nothrow_t&) noexcept { return allocAlignedHeap(n, al, false); }
void operator delete(void* p, std::align_val_t) noexcept { freeAlignedHeap(p); }
void operator delete[](void* p, std::align_val_t) noexcept { freeAlignedHeap(p); }
void operator delete(void* p, std::size_t, std::align_val_t) noexcept { freeAlignedHeap(p); }
void operator delete[](void* p, std::size_t, std::align_val_t) noexcept { freeAlignedHeap(p); }
void operator delete(void* p, std::align_val_t, const std::nothrow_t&) noexcept { freeAlignedHeap(p); }
void operator delete[](void* p, std::align_val_t, const std::nothrow_t&) noexcept { freeAlignedHeap(p); }

extern "C" {
uintptr_t __stack_chk_guard = static_cast<uintptr_t>(0x595e9fbd94fda766ULL);
__attribute__((noreturn)) void __stack_chk_fail() {
  TerminateProcess(GetCurrentProcess(), 0xC0000409u);
  ExitProcess(0xC0000409u);
}

__attribute__((no_stack_protector)) static void initSecurityCookie() {
  uintptr_t g = 0;
  HMODULE hAdv = GetModuleHandleW(L"advapi32.dll");
  if (!hAdv) hAdv = LoadLibraryExW(L"advapi32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (hAdv) {
    typedef BOOLEAN (WINAPI *PFN_RtlGenRandom)(PVOID, ULONG);
    auto fnRand = reinterpret_cast<PFN_RtlGenRandom>(reinterpret_cast<void*>(GetProcAddress(hAdv, "SystemFunction036")));
    if (fnRand) {
      fnRand(&g, static_cast<ULONG>(sizeof(g)));
    }
  }
  LARGE_INTEGER qpc{};
  QueryPerformanceCounter(&qpc);
  g ^= static_cast<uintptr_t>(qpc.QuadPart);
  g ^= static_cast<uintptr_t>(GetTickCount64());
  g ^= static_cast<uintptr_t>(GetCurrentProcessId()) << 16;
  g ^= reinterpret_cast<uintptr_t>(&qpc);
  if (g == 0) g = static_cast<uintptr_t>(0x595e9fbd94fda766ULL);
  __stack_chk_guard = g;
}
// Unreachable exception landing-pad stubs for -fno-exceptions builds against prebuilt libstdc++.a;
// operator new and std::__throw_* call ExitProcess(1) so no C++ exception is ever thrown.
void _Unwind_Resume(void*) { ExitProcess(1); }
int __gxx_personality_seh0(void*, void*, void*, void*) { return 1; }
void* __cxa_begin_catch(void*) { ExitProcess(1); }
void __cxa_end_catch() { ExitProcess(1); }
void __cxa_rethrow() { ExitProcess(1); }
void __cxa_throw(void*, void*, void (*)(void*)) { ExitProcess(1); }

// Bind directly to UCRT imports rather than MinGW inline wrappers to avoid infinite recursion.
extern int (__cdecl* __imp___stdio_common_vsprintf)(unsigned long long, char*, std::size_t, const char*, void*, va_list);
extern double (__cdecl* __imp_strtod)(const char*, char**);

int __cdecl __mingw_vsnprintf(char* s, std::size_t n, const char* fmt, va_list ap) {
  constexpr unsigned long long kStdSnprintf = 2ULL;  // _CRT_INTERNAL_PRINTF_STANDARD_SNPRINTF_BEHAVIOR
  if (!s || n == 0) {
    return __imp___stdio_common_vsprintf(kStdSnprintf, nullptr, 0, fmt, nullptr, ap);
  }
  int r = __imp___stdio_common_vsprintf(kStdSnprintf, s, n, fmt, nullptr, ap);
  if (r < 0) s[0] = '\0';
  else if (static_cast<std::size_t>(r) >= n) s[n - 1] = '\0';
  return r;
}

int __cdecl __mingw_snprintf(char* s, std::size_t n, const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int r = __mingw_vsnprintf(s, n, fmt, ap);
  va_end(ap);
  return r;
}

double __cdecl __mingw_strtod(const char* nptr, char** endptr) {
  return __imp_strtod(nptr, endptr);
}

int __cxa_guard_acquire(long long* g) {
  volatile LONG* flag = reinterpret_cast<volatile LONG*>(g);
  for (;;) {
    LONG val = InterlockedCompareExchange(flag, 0x100, 0);
    if (val == 0) return 1;
    if ((val & 0xFF) != 0) return 0;
    SwitchToThread();
  }
}
void __cxa_guard_release(long long* g) { InterlockedExchange(reinterpret_cast<volatile LONG*>(g), 1); }
void __cxa_guard_abort(long long* g) { InterlockedExchange(reinterpret_cast<volatile LONG*>(g), 0); }
void __cxa_pure_virtual() { ExitProcess(1); }
int atexit(void (__cdecl*)(void)) { return 0; }

__attribute__((no_stack_protector)) void WINAPI wWinMainCRTStartup() {
  HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
  if (hK32) {
    typedef BOOL (WINAPI *PFN_SetDefaultDllDirectories)(DWORD);
    auto fnSetDllDirs = reinterpret_cast<PFN_SetDefaultDllDirectories>(
        reinterpret_cast<void*>(GetProcAddress(hK32, "SetDefaultDllDirectories")));
    if (fnSetDllDirs) {
      fnSetDllDirs(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
  }
  initSecurityCookie();
  runGlobalConstructors();
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  GetStartupInfoW(&si);
  int showCmd = (si.dwFlags & STARTF_USESHOWWINDOW) ? si.wShowWindow : SW_SHOWDEFAULT;
  LPWSTR cmdLine = GetCommandLineW();
  if (cmdLine) {
    bool inQuote = false;
    while (*cmdLine) {
      if (*cmdLine == L'"') inQuote = !inQuote;
      else if (!inQuote && (*cmdLine == L' ' || *cmdLine == L'\t')) break;
      cmdLine++;
    }
    while (*cmdLine == L' ' || *cmdLine == L'\t') cmdLine++;
  }
  int rc = wWinMain(GetModuleHandleW(nullptr), nullptr, cmdLine ? cmdLine : const_cast<LPWSTR>(L""), showCmd);
  ExitProcess(static_cast<UINT>(rc));
}
}

