#pragma once

#include <Windows.h>
#include <cstdint>
#include <string>

class ServiceGuard {
public:
    ServiceGuard() = default;
    ~ServiceGuard();

    ServiceGuard(const ServiceGuard&) = delete;
    ServiceGuard& operator=(const ServiceGuard&) = delete;

    bool LoadDriver(const std::wstring& serviceName, const std::wstring& driverPath);
    void UnloadDriver();

private:
    std::wstring serviceName_;
    bool loaded_ = false;
};

class IKernelProvider {
public:
    virtual ~IKernelProvider() = default;

    virtual bool Initialize(const std::wstring& driverPath) = 0;
    virtual void Shutdown() = 0;

    virtual bool ReadMemory(uint64_t address, void* buffer, size_t size) = 0;
    virtual bool WriteMemory(uint64_t address, const void* buffer, size_t size) = 0;
    virtual bool WriteToReadOnlyMemory(uint64_t address, const void* buffer, size_t size) = 0;

    virtual uint64_t AllocatePool(size_t size) = 0;
    virtual bool FreePool(uint64_t address) = 0;

    template <typename Ret, typename... Args>
    bool CallKernelFunction(uint64_t kernelFuncAddr, Ret* outResult, Args... args);

protected:
    virtual bool CallKernelFunctionRaw(uint64_t kernelFuncAddr, uint64_t* outResult,
                                       uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) = 0;
};

template <typename Ret, typename... Args>
bool IKernelProvider::CallKernelFunction(uint64_t kernelFuncAddr, Ret* outResult, Args... args) {
    static_assert(sizeof...(Args) <= 4, "CallKernelFunction supports up to 4 arguments");
    uint64_t packed[4] = { 0, 0, 0, 0 };
    size_t idx = 0;
    ((packed[idx++] = static_cast<uint64_t>(args)), ...);

    uint64_t rawRes = 0;
    if (!CallKernelFunctionRaw(kernelFuncAddr, &rawRes, packed[0], packed[1], packed[2], packed[3])) {
        return false;
    }
    if (outResult) {
        *outResult = static_cast<Ret>(rawRes);
    }
    return true;
}
