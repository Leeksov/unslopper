#pragma once
// T-Bank / CodeLock (iOS Swift) control-flow flattening.
//
// Shape: a 32-bit stack state variable, a signed-compare binary-search-tree
// dispatcher ending in equality tests, `while (state != EXIT)` exit, next
// states written through a stack pointer alias (`*alias = v`), two-way next
// states selected by CSEL at shared store tails, and opaque predicates over
// pairs of read-only `__data` dwords. See docs/tbank_swift_cff.md.
#include <hexrays.hpp>
#include <string>

namespace unslop {

struct TbankDiagnostics
{
  std::string reason = "not_attempted";
  int cases = 0;        // distinct constants compared by the dispatcher
  int dispatch_blocks = 0;
  int contexts = 0;     // planned (block, facts) contexts
  int dispatches = 0;   // resolved dispatcher contexts
  int folded = 0;       // non-dispatcher conditionals proven constant
  int promoted = 0;     // frame-alias accesses rewritten
};

// All-or-nothing context specialization of the dispatcher (GLBOPT1 only).
// Returns the number of resolved dispatcher contexts (0 = original kept,
// apart from proven frame-alias promotion, reported in diagnostics->promoted).
int unflatten_tbank_cff(mba_t *mba, TbankDiagnostics *diagnostics = nullptr);

// Forget per-decompilation state (called on hxe_microcode).
void tbank_begin_decompilation(ea_t ea);

// True while the profile runs Hex-Rays' optimizer on a detached trial copy;
// the optimizer callback must not process that copy.
bool tbank_trial_active();

} // namespace unslop
