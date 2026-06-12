#pragma once
#include "utils.hpp"
#include <ntifs.h>

// MMVAD_FLAGS layout changed in 19H1 (build 18362).
// Pre-19H1: VadType at bit 0, Protection at bit 3.
struct PMMVAD_FLAGS
{
    uint32_t commit_charge : 31;
    uint32_t private_memory : 1;
};

struct PMMVAD_FLAGS_19H1
{
    uint32_t lock              : 1;
    uint32_t lock_contended    : 1;
    uint32_t delete_in_progress : 1;
    uint32_t private_fixed     : 1;
    uint32_t private_memory    : 1;
    uint32_t graphics          : 1;
    uint32_t private_memory_always_clear : 1;
    uint32_t private_memory_ex : 1;
    uint32_t pad               : 24;
};

// Minimal MMVAD structure. Only the fields we write are listed.
struct MMVAD_SHORT
{
    RTL_BALANCED_NODE node;
    uint64_t          starting_vpn;
    uint64_t          ending_vpn;
    uint64_t          starting_vpn_high : 8;
    uint64_t          ending_vpn_high   : 8;
    uint64_t          commit_charge_high : 8;
    uint64_t          spare_nt64vad      : 8;
    uint64_t          reference_count    : 32;
    // ...
};

using MiAllocateVad_t      = MMVAD_SHORT* (*)(uint64_t start_vpn, uint64_t end_vpn, bool banked);
using MiInsertVadCharges_t = int (*)(MMVAD_SHORT* vad, PEPROCESS process);
using MiInsertVad_t        = void (*)(MMVAD_SHORT* vad, PEPROCESS process);

namespace vad
{
    // Extends module_base's SizeOfImage by extension_size and backs the extended region
    // with a new VAD entry, making the region appear as part of the module to the kernel.
    //
    // Requires nt_base/nt_size for pattern scanning and the build number to handle
    // the PMMVAD_FLAGS layout difference introduced in build 18362.
    inline bool extend_module(
        PEPROCESS process,
        uint64_t  module_base,
        uint32_t  extension_size,
        uint8_t*  nt_base,
        size_t    nt_size,
        uint32_t  build_number)
    {
        // Locate the undocumented VAD functions via pattern scan.
        const auto alloc_vad_addr    = utils::get_alloc_vad(nt_base, nt_size);
        const auto insert_charge_addr = utils::get_insert_charge(nt_base, nt_size);
        const auto insert_vad_addr   = utils::get_insert_vad(nt_base, nt_size, build_number);

        if (!alloc_vad_addr || !insert_charge_addr || !insert_vad_addr) return false;

        const auto MiAllocateVad      = reinterpret_cast<MiAllocateVad_t>(alloc_vad_addr);
        const auto MiInsertVadCharges = reinterpret_cast<MiInsertVadCharges_t>(insert_charge_addr);
        const auto MiInsertVad        = reinterpret_cast<MiInsertVad_t>(insert_vad_addr);

        // Find the LDR_DATA_TABLE_ENTRY for the module and bump its SizeOfImage.
        PPEB_LDR_DATA ldr = PsGetProcessPeb(process)->Ldr;
        PLIST_ENTRY   head = &ldr->InLoadOrderModuleList;
        bool          bumped = false;

        for (auto entry = head->Flink; entry != head; entry = entry->Flink)
        {
            const auto ldr_entry = CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
            if (reinterpret_cast<uint64_t>(ldr_entry->DllBase) == module_base)
            {
                ldr_entry->SizeOfImage += extension_size;
                bumped = true;
                break;
            }
        }

        if (!bumped) return false;

        const uint64_t extend_start = module_base + (ldr->InLoadOrderModuleList.Flink ? 0 : 0);
        const uint64_t start_vpn    = (module_base >> 12);
        const uint64_t end_vpn      = ((module_base + extension_size - 1) >> 12);

        auto* new_vad = MiAllocateVad(start_vpn, end_vpn, false);
        if (!new_vad) return false;

        if (build_number >= 18362)
        {
            auto* flags = reinterpret_cast<PMMVAD_FLAGS_19H1*>(
                reinterpret_cast<uint8_t*>(new_vad) + sizeof(MMVAD_SHORT));
            flags->private_memory = 1;
        }
        else
        {
            auto* flags = reinterpret_cast<PMMVAD_FLAGS*>(
                reinterpret_cast<uint8_t*>(new_vad) + sizeof(MMVAD_SHORT));
            flags->private_memory = 1;
        }

        if (MiInsertVadCharges(new_vad, process) != 0)
            return false;

        MiInsertVad(new_vad, process);
        return true;
    }
}
