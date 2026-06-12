# vad-manipulation

> **Archived.** Extracted from private repos for reference. Written July 2020. No guarantee it compiles or runs on any current version of Windows. Detection status versus modern anti-cheats is unknown.

Kernel-mode VAD (Virtual Address Descriptor) manipulation to extend the apparent size of a loaded module. Part of rus_t, a kernel server used in xtc.ninja during mid-2020.

The idea: allocate memory adjacent to a loaded module and insert a new VAD entry for the region, then bump the module's `SizeOfImage` in the LDR data table. To the kernel's VAD tree, the extra memory looks like it belongs to the module. To a usermode VAD query (`NtQueryVirtualMemory`), the region shows up as `MEM_IMAGE` rather than `MEM_PRIVATE`.

This was used to hide allocations from anti-cheat VAD scans that look for private (manually mapped) memory.

### How it works

`MiAllocateVad`, `MiInsertVadCharges`, and `MiInsertVad` are all unexported ntoskrnl functions. They are located at runtime by pattern scan within ntoskrnl's `.text` section.

`extend_module` does the following:

1. Pattern-scan for `MiAllocateVad`, `MiInsertVadCharges`, `MiInsertVad`
2. Find the module's `LDR_DATA_TABLE_ENTRY` and increase `SizeOfImage`
3. Call `MiAllocateVad` with the VPN range for the extended region
4. Set `PrivateMemory = 1` in the VAD flags
5. Call `MiInsertVadCharges` to charge the allocation to the process
6. Call `MiInsertVad` to insert the VAD node into the process's AVL tree

The VAD flags structure changed in build 18362 (Windows 10 19H1). Builds before 18362 use `PMMVAD_FLAGS`, builds 18362 and later use `PMMVAD_FLAGS_19H1`. `utils.hpp` handles both.

### Also in utils.hpp

`utils.hpp` includes three other things from the same era that did not warrant separate repos:

- `hide_current_thread`: DKOM thread hiding. Decrements the active thread count in the SYSTEM process, changes the dispatcher object type from 6 to 12, and unlinks the thread's `LIST_ENTRY`. Offsets found by disassembling `PsGetProcessImageFileName` and `PsGetThreadCreateTime`.
- `clean_piddb`: Removes the current driver from the `PiDDBCacheTable` AVL tree. Pattern-scans for the table and its lock. Required to avoid `PiDDB` cache hits after mapping.
- `clean_mmu`: Removes the current driver from `MmUnloadedDrivers`. Pattern-scans for `MmUnloadedDrivers` and `MmLastUnloadedDriver`, shifts entries, and patches `UnloadTime` to look plausible.

### Structure

```
vad.hpp      extend_module, MMVAD_FLAGS structs, function pointer typedefs
utils.hpp    pattern scanner, get_alloc_vad, get_insert_charge, get_insert_vad,
             hide_current_thread, clean_piddb, clean_mmu
```

### Notes

The pattern signatures in `utils.hpp` are from July 2020 builds of ntoskrnl. They will not match on current Windows versions without updates. The function offsets you resolve at runtime are build-specific regardless.

Any kernel anti-cheat that scans the VAD tree for `MEM_IMAGE` regions outside of known module ranges will still find this, because we insert the VAD but do not fake the backing image mapping. It reduced false positives in VAD-based scans at the time. It is not a complete solution.
