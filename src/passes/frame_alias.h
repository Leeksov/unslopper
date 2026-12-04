#pragma once
// Frame-alias promotion ("slot promotion").
//
// Obfuscators hide stack variables behind a second stack slot that holds the
// variable's address:   A = &S;  ...  *A = x;  y = *A;
// Hex-Rays treats every location at or above the lowest address-taken stack
// offset as aliased, so it neither forwards these stores nor sees that the
// `*A = next` writes in a flattened function update the state variable S.
//
// This pass proves, for each pointer-holding variable A (stack slot or
// register), that every reachable read of A observes `&S` (all direct
// definitions are `mov &S, A`, every use is the address of a stx/ldx, A's own
// address is never taken, A lies outside the aliasable frame region, and each
// use is covered by a definition on every path from the entry). It then
// rewrites `stx x, sel, A` -> `mov x, %S` and `ldx sel, A` -> `%S`, which is
// the identical memory access spelled directly.
#include <hexrays.hpp>
#include <cstdint>
#include <utility>
#include <vector>

namespace unslop {

struct FrameAliasReport
{
  int candidates = 0;      // variables whose definitions are all `mov &S, A`
  int promoted_vars = 0;   // candidates whose proof held
  int rewritten = 0;       // stx/ldx sites rewritten to direct stack accesses
  int64_t min_escape = -1; // lowest escaping frame offset (-1: none)
  // Bounded escape intervals (tbank::escape_intervals): the planner's and
  // the promotion's aliasing model. min_escape is the conservative monotone
  // model used by drop_dead_frame_stores.
  std::vector<std::pair<int64_t, int64_t>> escape_ivls;
  // Targets [off, off+size) reachable through confined pointer variables that
  // were NOT promoted: any indirect store may modify them.
  std::vector<std::pair<int64_t, int>> confined;
  // Slots [off, off+8) of pointer variables promoted by this call.
  std::vector<std::pair<int64_t, int>> promoted_slots;
};

// Analyse (and when `apply` is true, rewrite) proven frame aliases.
// Never changes control flow. Returns the number of rewritten sites.
int promote_frame_aliases(mba_t *mba, bool apply, FrameAliasReport *report = nullptr);

// Analysis only (no rewrite): lowest escaping frame offset and the targets
// of confined pointer variables. Stack locations whose last byte lies at or
// above min_escape, or that overlap a confined target, may be modified by
// indirect stores (and, for min_escape, by calls).
// `tracked` (a stack offset, or INT64_MIN) names a slot whose address the
// caller tracks itself: flows of &tracked are not counted as escapes.
FrameAliasReport frame_alias_facts(mba_t *mba, int64_t tracked = INT64_MIN);

// Remove side-effect-free direct stores to stack slots that are never read
// by reachable code, never escape (frame_alias_facts model) and are not
// confined pointer targets. Used after a CFF rewrite left the dead state
// variable and alias definitions behind (Hex-Rays keeps them because it
// treats every slot above the lowest taken address as aliased).
// `scaffold` slots (a rewritten CFF state variable and promoted pointer
// variables) are judged with the bounded escape model instead.
int drop_dead_frame_stores(mba_t *mba,
                           const std::vector<std::pair<int64_t, int>> &scaffold = {});

} // namespace unslop
