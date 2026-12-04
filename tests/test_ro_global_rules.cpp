// Offline checks for the read-only global fold decision rules
// (src/passes/ro_global_rules.h). No IDA SDK or license needed.
#include "../src/passes/ro_global_rules.h"

#include <cstdio>
#include <cstdlib>

using namespace unslop;

// --- xref classification (dref_t: dr_O=1, dr_W=2, dr_R=3, dr_T=4, dr_I=5) --
static_assert(ro_classify_ref(3, true, false) == RoRefKind::read, "LDR is a read");
static_assert(ro_classify_ref(1, true, true) == RoRefKind::page_offset, "ADRP page base");
static_assert(ro_classify_ref(1, true, false) == RoRefKind::offset, "ADD/ADR takes the address");
static_assert(ro_classify_ref(2, true, false) == RoRefKind::write, "STR is a write");
static_assert(ro_classify_ref(5, true, false) == RoRefKind::other, "informational is unknown");
static_assert(ro_classify_ref(3, false, false) == RoRefKind::other, "data->data ref is unknown");

constexpr RoRef R(RoRefKind k, bool code = true, bool same = true) { return RoRef{k, code, same}; }

constexpr RoRefSummary sum2(RoRef a, RoRef b) { return ro_add_ref(ro_add_ref(RoRefSummary{}, a), b); }

constexpr RoSlotFacts kGood{true, false, true};

// --- the obfuscator shape: ADRP + LDR from the decompiled function ---------
static_assert(ro_slot_ok(kGood, sum2(R(RoRefKind::page_offset), R(RoRefKind::read))),
              "ADRP+LDR pair from the same function folds");
static_assert(!ro_slot_ok(kGood, ro_add_ref(RoRefSummary{}, R(RoRefKind::page_offset))),
              "a slot that is never loaded is not folded");

// --- every rejection path ---------------------------------------------------
static_assert(!ro_slot_ok(kGood, sum2(R(RoRefKind::read), R(RoRefKind::write))),
              "any write rejects");
static_assert(!ro_slot_ok(kGood, sum2(R(RoRefKind::read), R(RoRefKind::offset))),
              "address taken (ADRP+ADD) rejects");
static_assert(!ro_slot_ok(kGood, sum2(R(RoRefKind::read), R(RoRefKind::other))),
              "unknown reference kind rejects");
static_assert(!ro_slot_ok(kGood, sum2(R(RoRefKind::read), R(RoRefKind::read, true, false))),
              "a load from another function rejects");
static_assert(!ro_slot_ok(kGood, sum2(R(RoRefKind::read), R(RoRefKind::read, false, true))),
              "a reference from data rejects");
static_assert(!ro_slot_ok(RoSlotFacts{false, false, true}, sum2(R(RoRefKind::page_offset), R(RoRefKind::read))),
              "BSS / uninitialized / non-data segment rejects");
static_assert(!ro_slot_ok(RoSlotFacts{true, true, true}, sum2(R(RoRefKind::page_offset), R(RoRefKind::read))),
              "a dyld fixup over the pair rejects");
static_assert(!ro_slot_ok(RoSlotFacts{true, false, false}, sum2(R(RoRefKind::page_offset), R(RoRefKind::read))),
              "a slot inside a larger array/struct item rejects");
// Rejection is sticky regardless of order.
static_assert(!ro_slot_ok(kGood, sum2(R(RoRefKind::write), R(RoRefKind::read))),
              "write before read still rejects");

// --- pair shape -------------------------------------------------------------
static_assert(ro_pair_ok(true, true), "both halves proven");
static_assert(!ro_pair_ok(true, false), "partner not proven");
static_assert(!ro_pair_ok(false, true), "self not proven");
static_assert(ro_partner(0x100A2AF00) == 0x100A2AF04, "low half partner");
static_assert(ro_partner(0x100A2AF04) == 0x100A2AF00, "high half partner");

// --- load shapes -------------------------------------------------------------
static_assert(ro_load_shape_ok(0x100A2AF00, 4) && ro_load_shape_ok(0x100A2AF04, 4), "dword halves");
static_assert(ro_load_shape_ok(0x100A2AF00, 8), "aligned qword over the pair");
static_assert(!ro_load_shape_ok(0x100A2AF04, 8), "qword straddling two pairs");
static_assert(ro_load_shape_ok(0x100A2E620, 1) && ro_load_shape_ok(0x100A2E625, 1), "byte truncation");
static_assert(ro_load_shape_ok(0x100A2E622, 2) && !ro_load_shape_ok(0x100A2E623, 2), "aligned word only");
static_assert(!ro_load_shape_ok(0x100A2AF02, 4), "misaligned dword");
static_assert(!ro_load_shape_ok(0x100A2AF00, 3) && !ro_load_shape_ok(0x100A2AF00, 16), "odd widths");
static_assert(ro_slot_of(0x100A2E625) == 0x100A2E624, "byte maps to its slot");

static int failures = 0;
static void check(bool ok, const char *what)
{
  if ( !ok )
  {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++failures;
  }
}

int main()
{
  // Little-endian value assembly, using the CodeLock pair at 0x100A2AF00.
  const uint8_t pair[8] = { 0xef, 0x07, 0x9e, 0x77, 0x9f, 0xd3, 0x9f, 0x00 };
  uint32_t lo = uint32_t(ro_value_le(pair, 4));
  uint32_t hi = uint32_t(ro_value_le(pair + 4, 4));
  check(lo == 0x779e07efu, "dword_100A2AF00 == 0x779e07ef");
  check(hi == 0x009fd39fu, "dword_100A2AF04 == 0x009fd39f");
  check(ro_value_le(pair, 8) == 0x009fd39f779e07efull, "qword over the pair");
  check(ro_value_le(pair, 1) == 0xef && ro_value_le(pair + 2, 2) == 0x779e, "narrow reads");

  // Once both loads are constants the documented predicate is a constant:
  //   ((1613506656 * ((dword_100A2AF00 - dword_100A2AF04) & 0x553E57A))
  //       & 0x91CD5D80) > 0x2418A872
  uint32_t v = (1613506656u * ((lo - hi) & 0x553E57Au)) & 0x91CD5D80u;
  check(v == 0x90081C00u && v > 0x2418A872u, "sample predicate folds to true");

  if ( failures == 0 )
    std::puts("ro_global_rules: all checks passed");
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
