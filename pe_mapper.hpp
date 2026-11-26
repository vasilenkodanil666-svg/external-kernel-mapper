#pragma once

#include "kernel_provider.hpp"
#include <cstdint>
#include <vector>

struct MapResult {
    bool success = false;
    uint64_t kernelBase = 0;
    uint32_t imageSize = 0;
    NTSTATUS driverEntryStatus = 0;
};

MapResult MapKernelDriver(IKernelProvider& provider, const std::vector<uint8_t>& rawPe, bool freeOnEntryFailure = true);
