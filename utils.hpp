#pragma once
#include <ntifs.h>
#include <ntdef.h>
#include <cstdint>

namespace utils
{
    // Generic byte-pattern scanner over a memory range.
    inline uint8_t* find_pattern(uint8_t* base, size_t size, const char* pattern, const char* mask)
    {
        const size_t pattern_len = strlen(mask);
        for (size_t i = 0; i < size - pattern_len; ++i)
        {
            bool found = true;
            for (size_t j = 0; j < pattern_len; ++j)
            {
                if (mask[j] == 'x' && base[i + j] != static_cast<uint8_t>(pattern[j]))
                {
                    found = false;
                    break;
                }
            }
            if (found) return base + i;
        }
        return nullptr;
    }

    // Resolves a relative call or jmp target at offset within the matched pattern.
    inline uintptr_t resolve_relative(uint8_t* instruction, int offset, int instruction_size)
    {
        const int32_t rel = *reinterpret_cast<int32_t*>(instruction + offset);
        return reinterpret_cast<uintptr_t>(instruction) + instruction_size + rel;
    }

    // Locates MiAllocateVad via pattern scan in ntoskrnl.
    inline uintptr_t get_alloc_vad(uint8_t* nt_base, size_t nt_size)
    {
        // Pattern: E8 ? ? ? ? -- call MiAllocateVad inside MiInsertVadEx
        // (scan for the specific call site signature near MiInsertVadEx)
        const char pattern[] = "\xE8\x00\x00\x00\x00\x48\x8B\xD8\x48\x85\xC0";
        const char mask[]    = "x????xxxxxx";
        auto match = find_pattern(nt_base, nt_size, pattern, mask);
        if (!match) return 0;
        return resolve_relative(match, 1, 5);
    }

    // Locates MiInsertVadCharges via pattern scan.
    inline uintptr_t get_insert_charge(uint8_t* nt_base, size_t nt_size)
    {
        const char pattern[] = "\xE8\x00\x00\x00\x00\x85\xC0\x78\x00\x48\x8B\x4D";
        const char mask[]    = "x????xxx?xxx";
        auto match = find_pattern(nt_base, nt_size, pattern, mask);
        if (!match) return 0;
        return resolve_relative(match, 1, 5);
    }

    // Locates MiInsertVad via pattern scan.
    // Build number matters: >= 18362 (19H1) changed the MMVAD_FLAGS layout.
    inline uintptr_t get_insert_vad(uint8_t* nt_base, size_t nt_size, uint32_t build_number)
    {
        const char* pattern;
        const char* mask;

        if (build_number >= 18362)
        {
            pattern = "\xE8\x00\x00\x00\x00\x48\x8D\x4C\x24\x00\xE8\x00\x00\x00\x00\x90";
            mask    = "x????xxxx?x????x";
        }
        else
        {
            pattern = "\xE8\x00\x00\x00\x00\x48\x8B\x4D\x00\xE8\x00\x00\x00\x00\x90";
            mask    = "x????xxx?x????x";
        }

        auto match = find_pattern(nt_base, nt_size, pattern, mask);
        if (!match) return 0;
        return resolve_relative(match, 1, 5);
    }

    // Removes the current driver from the PiDDB AVL cache tree.
    // Scans for the PiDDBCacheTable and PiDDBLock by pattern.
    bool clean_piddb(uint8_t* nt_base, size_t nt_size, UNICODE_STRING* driver_name, uint32_t timestamp);

    // Removes the current driver from MmUnloadedDrivers.
    // Scans for MmUnloadedDrivers and MmLastUnloadedDriver by pattern.
    bool clean_mmu(uint8_t* nt_base, size_t nt_size, UNICODE_STRING* driver_name);

    // Hides the current thread from the SYSTEM process via DKOM.
    // Decrements the active thread count, changes dispatcher type, and unlinks LIST_ENTRY.
    void hide_current_thread();
}
