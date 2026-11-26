#include "nt_utils.hpp"

#include <winternl.h>
#include <algorithm>
#include <cctype>
#include <fstream>

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "advapi32.lib")

extern "C" NTSTATUS NTAPI NtQuerySystemInformation(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

namespace nt {

namespace {

std::string ToLowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

bool ReadRegDword(HKEY root, const wchar_t* subkey, const wchar_t* valueName, DWORD& outVal) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD size = sizeof(DWORD);
    LSTATUS st = RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(&outVal), &size);
    RegCloseKey(hKey);
    return st == ERROR_SUCCESS && type == REG_DWORD;
}

} // namespace

RouteCheckResult CheckEnvironmentRoute() {
    RouteCheckResult res{};

    BOOL isAdmin = FALSE;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID adminGroup = nullptr;
    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                 0, 0, 0, 0, 0, 0, &adminGroup)) {
        CheckTokenMembership(nullptr, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    res.isAdmin = (isAdmin == TRUE);

    SYSTEM_CODEINTEGRITY_INFORMATION sci{};
    sci.Length = sizeof(sci);
    ULONG retLen = 0;
    if (NT_SUCCESS(NtQuerySystemInformation(SystemCodeIntegrityInformationClass, &sci, sizeof(sci), &retLen))) {
        constexpr ULONG CODEINTEGRITY_OPTION_TESTSIGN = 0x02;
        res.testSigning = (sci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_TESTSIGN) != 0;
    }

    DWORD val = 0;
    if (ReadRegDword(HKEY_LOCAL_MACHINE,
                     L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
                     L"Enabled", val)) {
        res.hvciEnabled = (val != 0);
    }

    if (ReadRegDword(HKEY_LOCAL_MACHINE,
                     L"SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
                     L"VulnerableDriverBlocklistEnable", val)) {
        res.blocklistEnabled = (val != 0);
    }

    typedef NTSTATUS(WINAPI* RtlGetVersionFn)(PRTL_OSVERSIONINFOW);
    if (auto hNtdll = GetModuleHandleW(L"ntdll.dll")) {
        auto rtlGetVersion = reinterpret_cast<RtlGetVersionFn>(GetProcAddress(hNtdll, "RtlGetVersion"));
        if (rtlGetVersion) {
            RTL_OSVERSIONINFOW rovi{};
            rovi.dwOSVersionInfoSize = sizeof(rovi);
            if (NT_SUCCESS(rtlGetVersion(&rovi))) {
                res.osBuild = rovi.dwBuildNumber;
            }
        }
    }

    return res;
}

bool EnablePrivilege(const wchar_t* privilegeName) {
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return false;
    }

    LUID luid{};
    if (!LookupPrivilegeValueW(nullptr, privilegeName, &luid)) {
        CloseHandle(hToken);
        return false;
    }

    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    BOOL ok = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    DWORD err = GetLastError();
    CloseHandle(hToken);
    return ok && err == ERROR_SUCCESS;
}

uint64_t GetKernelModuleBase(const std::string& moduleName, uint32_t* outSize) {
    ULONG bytes = 0;
    NTSTATUS status = NtQuerySystemInformation(SystemModuleInformationClass, nullptr, 0, &bytes);
    if (bytes == 0) {
        return 0;
    }

    std::vector<uint8_t> buf(bytes + 4096);
    status = NtQuerySystemInformation(SystemModuleInformationClass, buf.data(), static_cast<ULONG>(buf.size()), &bytes);
    if (!NT_SUCCESS(status)) {
        return 0;
    }

    auto* modules = reinterpret_cast<RTL_PROCESS_MODULES*>(buf.data());
    const std::string target = ToLowerAscii(moduleName);

    for (ULONG i = 0; i < modules->NumberOfModules; ++i) {
        const auto& mod = modules->Modules[i];
        const char* fileName = reinterpret_cast<const char*>(mod.FullPathName + mod.OffsetToFileName);
        if (ToLowerAscii(fileName) == target) {
            if (outSize) {
                *outSize = mod.ImageSize;
            }
            return reinterpret_cast<uint64_t>(mod.ImageBase);
        }
    }
    return 0;
}

uint64_t GetKernelModuleExport(uint64_t kernelModuleBase, const std::string& localModuleName, const char* exportName) {
    if (!kernelModuleBase || !exportName) {
        return 0;
    }

    HMODULE hLocal = LoadLibraryExA(localModuleName.c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (!hLocal) {
        return 0;
    }

    FARPROC proc = GetProcAddress(hLocal, exportName);
    uint64_t result = 0;
    if (proc) {
        const uint64_t rva = reinterpret_cast<uint64_t>(proc) - reinterpret_cast<uint64_t>(hLocal);
        result = kernelModuleBase + rva;
    }

    FreeLibrary(hLocal);
    return result;
}

bool ReadFileBytes(const std::wstring& path, std::vector<uint8_t>& outBuffer) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file.is_open()) {
        return false;
    }
    const std::streamsize size = file.tellg();
    if (size <= 0) {
        return false;
    }
    file.seekg(0, std::ios::beg);
    outBuffer.resize(static_cast<size_t>(size));
    return static_cast<bool>(file.read(reinterpret_cast<char*>(outBuffer.data()), size));
}

} // namespace nt
