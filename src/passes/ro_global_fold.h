#pragma once
// Read-only global fold (T-Bank opaque-predicate globals).
//
// The obfuscator used in T-Bank's disguised iOS apps (CodeLock, its
// Notifications.appex) builds opaque predicates and CFF state selectors from
// 8-byte-aligned pairs of 32-bit globals in __DATA,__data, e.g.
//
//     ((dword_100A2AFB8 ^ dword_100A2AFBC ^ 0x8A08C00) & 0x8AA08C00
//         | 0x754973A6) >= 0x57BCC3BC
//
// The segment is writable, so Hex-Rays must treat every load as unknown and
// the predicates survive as bogus loops / duplicated blocks / unresolved
// dispatcher transitions. This pass replaces such a load (a mop_v read in
// microcode) with the initialized file value, but only when the IDB proves the
// slot is effectively immutable: see ro_global_rules.h for the exact rules
// (initialized non-BSS data, no fixup, only ADRP+load references, all from the
// function being decompiled, no write / address-taken references, and the
// 8-byte partner dword satisfies the same). Hex-Rays' own constant folding
// then turns each predicate into a constant and drops the dead edge.
//
// Always-on; disable with UNSLOP_NO_ROGLOBAL=1.
#include <hexrays.hpp>

namespace unslop {

// True unless UNSLOP_NO_ROGLOBAL=1 (read once).
bool ro_global_enabled();

// Prove that the `size`-byte load at `ea` (size 4 or 8) performed by the
// function containing `func_ea` reads a constant, and return it in *value.
// Pure IDB query; no microcode is touched. Usable by other passes (e.g. a CFF
// profile wanting to evaluate a state selector).
bool ro_global_constant(ea_t ea, int size, ea_t func_ea, uint64_t *value);

// Replace every proven-constant global read in `mba` with an immediate.
// Returns the number of operands replaced; marks changed blocks' lists dirty.
// Never verifies (the caller owns the single strict verify) and never alters
// the CFG. Safe to call repeatedly (idempotent: a second call finds nothing).
// Honours UNSLOP_NO_ROGLOBAL.
int fold_ro_global_loads(mba_t *mba);

} // namespace unslop
