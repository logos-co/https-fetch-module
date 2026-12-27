// The loader calls of test_https_fetch.cpp on Windows. Only the Windows build has this directory on its include path.
#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstring>

#define RTLD_NOW 0
#define RTLD_LOCAL 0

inline void* dlopen(const char* path, int) {
    wchar_t wide[4096];
    if (::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide, 4096) == 0) return nullptr;
    return reinterpret_cast<void*>(::LoadLibraryW(wide));
}

inline void* dlsym(void* handle, const char* name) {
    const FARPROC f = ::GetProcAddress(static_cast<HMODULE>(handle), name);
    void* p = nullptr;
    std::memcpy(&p, &f, sizeof p);
    return p;
}

inline int dlclose(void* handle) { return ::FreeLibrary(static_cast<HMODULE>(handle)) ? 0 : 1; }
