#pragma once

#include <Windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace nt {

constexpr ULONG SystemModuleInformationClass = 11;
constexpr ULONG SystemCodeIntegrityInformationClass = 103;

struct RTL_PROCESS_MODULE_INFORMATION {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
};

struct RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION Modules[1];
};

struct SYSTEM_CODEINTEGRITY_INFORMATION {
    ULONG Length;
    ULONG CodeIntegrityOptions;
};

struct RouteCheckResult {
    bool isAdmin = false;
    bool testSigning = false;
    bool hvciEnabled = false;
    bool blocklistEnabled = false;
    DWORD osBuild = 0;
};

RouteCheckResult CheckEnvironmentRoute();
bool EnablePrivilege(const wchar_t* privilegeName);

uint64_t GetKernelModuleBase(const std::string& moduleName, uint32_t* outSize = nullptr);
uint64_t GetKernelModuleExport(uint64_t kernelModuleBase, const std::string& localModuleName, const char* exportName);

bool ReadFileBytes(const std::wstring& path, std::vector<uint8_t>& outBuffer);

} // namespace nt
