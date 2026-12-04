#pragma once
// Pure (IDA-free) decision rules for the read-only global fold.
//
// The IDA-facing pass (ro_global_fold.cpp) collects plain facts about a
// candidate global slot from the IDB - segment kind, fixups, item layout and
// every cross-reference - and hands them to these rules. Keeping the rules
// free of SDK types lets CI prove them offline (tests/test_ro_global_rules.cpp)
// without an IDA license.
//
// The obfuscator in T-Bank's iOS apps (CodeLock / Notifications.appex) emits,
// per obfuscated function, 8-byte-aligned pairs of 32-bit globals in
// __DATA,__data that are only ever *loaded* by that one function, and turns
// them into opaque predicates. A slot is folded to its file value only when
// every rule below holds; any unknown reference kind rejects the slot.
#include <cstdint>
#include <cstddef>

namespace unslop
{

enum class RoRefKind
{
  read,        // dr_R from an instruction
  page_offset, // dr_O from an ARM64 ADRP (page base only, cannot escape alone)
  offset,      // dr_O from anything else (address taken / may escape)
  write,       // dr_W
  other,       // dr_I, dr_T, dr_S, data->data, unknown
};

struct RoRef
{
  RoRefKind kind;
  bool from_code;   // source is an instruction head
  bool same_func;   // source belongs to the function being decompiled
};

// Classify one xref. `xtype` uses IDA's dref_t numbering (dr_O=1, dr_W=2,
// dr_R=3); `is_adrp` says the source instruction is ARM64 ADRP.
inline constexpr RoRefKind ro_classify_ref(int xtype, bool from_code, bool is_adrp)
{
  return !from_code ? RoRefKind::other
       : xtype == 3 ? RoRefKind::read
       : xtype == 2 ? RoRefKind::write
       : xtype == 1 ? (is_adrp ? RoRefKind::page_offset : RoRefKind::offset)
       : RoRefKind::other;
}

// Accumulated verdict over the references of one 4-byte slot.
struct RoRefSummary
{
  int reads = 0;      // accepted loads from the current function
  bool rejected = false;
};

inline constexpr RoRefSummary ro_add_ref(RoRefSummary s, RoRef r)
{
  if ( s.rejected )
    return s;
  if ( !r.from_code || !r.same_func )
  {
    s.rejected = true;          // used elsewhere: not a private opaque constant
    return s;
  }
  switch ( r.kind )
  {
    case RoRefKind::read:        ++s.reads; break;
    case RoRefKind::page_offset: break;  // ADRP half of an ADRP+LDR pair
    default:                     s.rejected = true; break;
  }
  return s;
}

// Static facts about the 4-byte slot itself.
struct RoSlotFacts
{
  bool initialized_data;  // loaded bytes in a non-BSS data segment
  bool has_fixup;         // any fixup/rebase overlapping the 8-byte pair slot
  bool item_ok;           // slot is its own item head, item no larger than 8
};

inline constexpr bool ro_slot_ok(RoSlotFacts f, RoRefSummary refs)
{
  return f.initialized_data && !f.has_fixup && f.item_ok
      && !refs.rejected && refs.reads > 0;
}

// The pair shape: the loaded dword AND its 8-byte-aligned partner (ea ^ 4)
// both satisfy ro_slot_ok. A lone dword is left alone (conservative).
inline constexpr bool ro_pair_ok(bool self_ok, bool partner_ok)
{
  return self_ok && partner_ok;
}

inline constexpr uint64_t ro_partner(uint64_t ea) { return ea ^ 4; }

// A microcode load of `size` bytes at `ea` is foldable only for natural
// widths (1, 2, 4, 8 - Hex-Rays narrows `(uint8_t)dword_X` to a 1-byte read),
// naturally aligned and fully inside one aligned 8-byte pair.
inline constexpr bool ro_load_shape_ok(uint64_t ea, int size)
{
  return (size == 1 || size == 2 || size == 4 || size == 8)
      && (ea & uint64_t(size - 1)) == 0
      && (ea & 7) + uint64_t(size) <= 8;
}

// First 4-byte slot touched by a valid load (slots are 4-byte aligned).
inline constexpr uint64_t ro_slot_of(uint64_t ea) { return ea & ~uint64_t(3); }

// Little-endian assembly of a loaded value from raw bytes.
inline uint64_t ro_value_le(const uint8_t *bytes, int size)
{
  uint64_t v = 0;
  for ( int i = size - 1; i >= 0; --i )
    v = (v << 8) | bytes[i];
  return v;
}

} // namespace unslop
