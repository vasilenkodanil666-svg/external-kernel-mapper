#pragma once

#include "kernel_provider.hpp"
#include <Windows.h>
#include <cstdint>
#include <string>

class IntelProvider final : public IKernelProvider {
public:
    IntelProvider() = default;
    ~IntelProvider() override;

    IntelProvider(const IntelProvider&) = delete;
    IntelProvider& operator=(const IntelProvider&) = delete;

    bool Initialize(const std::wstring& driverPath) override;
    void Shutdown() override;

    bool ReadMemory(uint64_t address, void* buffer, size_t size) override;
    bool WriteMemory(uint64_t address, const void* buffer, size_t size) override;
    bool WriteToReadOnlyMemory(uint64_t address, const void* buffer, size_t size) override;

    uint64_t AllocatePool(size_t size) override;
    bool FreePool(uint64_t address) override;

protected:
    bool CallKernelFunctionRaw(uint64_t kernelFuncAddr, uint64_t* outResult,
                               uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) override;

private:
    bool CopyMemoryRaw(uint64_t dest, uint64_t src, uint64_t size);
    bool GetPhysicalAddress(uint64_t virtAddr, uint64_t* outPhysAddr);
    uint64_t MapIoSpace(uint64_t physAddr, uint32_t size);
    bool UnmapIoSpace(uint64_t virtAddr, uint32_t size);

    HANDLE hDevice_ = INVALID_HANDLE_VALUE;
    ServiceGuard serviceGuard_;

    uint64_t ntoskrnlBase_ = 0;
    uint64_t kernelExAllocatePoolWithTag_ = 0;
    uint64_t kernelExFreePoolWithTag_ = 0;
    uint64_t kernelHookTarget_ = 0;
    void* userHookTarget_ = nullptr;
};
