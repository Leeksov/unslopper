/*
 *  Unslopper - a Hex-Rays microcode-level control-flow-flattening remover.
 *
 *  This translation unit is the plugin entry point and the deflattening
 *  orchestrator. It installs a custom block-level optimizer (optblock_t)
 *  that runs, exactly once per function, at the MMAT_LOCOPT maturity level.
 *
 *  Pipeline (ported from CFFDeflattener / _deflat in cff_deflat.py):
 *      1. select a Profile (first whose detect() fires, else generic)
 *      2. detect_dispatcher()      - recover the flattening dispatcher
 *      3. profile->configure()     - refine the DispatcherInfo
 *      4. rewrite_cfg()            - retarget flattened gotos to real targets
 *      5. profile->post_process()  - family-specific cleanup
 *      6. mba->verify(true)        - on failure the function is marked skip
 *
 *  Modelled on the vds11 sample (optblock_t + plugin_ctx_t + PLUGIN_MULTI).
 */

#include <hexrays.hpp>
#include <funcs.hpp>
#include <kernwin.hpp>
#include <nalt.hpp>
#include <atomic>
#include <cstdlib>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <vector>

#include "unslop_types.h"
#include "unslop_log.h"
#include "microcode_utils.h"
#include "dispatcher.h"
#include "state_resolver.h"
#include "cfg_rewriter.h"
#include "mba_simplify.h"
#include "opaque_mba.h"
#include "ro_global_fold.h"
#include "fairplay_dispatch.h"
#include "profile.h"
#include "stack_jtbl.h"
#include "tbank_swift.h"
#include "ixguard_mba.h"
#include "hash_predicates.h"
#include "svc_flags.h"
#include "anti_decompiler.h"
#include "semantic_diffusion.h"
#include "virtual_call.h"
#include "svc_resolver.h"
#include "verified_jump.h"
#include "core/cff_activity.h"
#include "arxan_branches.h"
#include "genshin.h"
#include "promon_thumb_audit.h"

namespace unslop {

//--------------------------------------------------------------------------
// FIX 3: upper size cap. Functions with more than this many microcode blocks
// are skipped outright - they are almost never real CFF and the full-MBA
// analysis would hang IDA's single UI thread. Overridable once at plugin init
// from the environment (UNSLOP_MAX_BLOCKS).
static int g_max_blocks = 4000;

//--------------------------------------------------------------------------
// Profile registry.
//
// The factories return freshly-allocated Profile instances; the header
// contract is that callers do not own the returned pointers, so we build a
// single persistent set of instances on first use and hand back the same
// pointers on every call. They live for the lifetime of the process.
std::vector<Profile*> all_profiles()
{
  static std::vector<Profile*> profiles;
  if ( profiles.empty() )
  {
    // Detection-priority order: the more specific families first, the
    // generic OLLVM shape last so it does not shadow the others.
    profiles.push_back(make_genshin()); // native prepass; skipped below
    profiles.push_back(make_tbank_swift()); // self-contained planner; skipped below
    profiles.push_back(make_mvg());
    profiles.push_back(make_promon());
    profiles.push_back(make_dexprotector());
    profiles.push_back(make_ollvm());
  }
  return profiles;
}

//--------------------------------------------------------------------------
// Unslopper block optimizer.
struct UnslopperOptblock : public optblock_t
{
  // Dedup is keyed by (entry_ea, maturity): the pipeline now runs once per
  // maturity level (GLBOPT1 and GLBOPT2), so a function may legitimately be
  // processed at each level. Entries belong to one generated microcode array,
  // not the database lifetime: hxe_microcode clears them for every fresh
  // decompilation, including after mark_cfunc_dirty() or a type change.
  typedef std::pair<ea_t, int> fkey_t;
  std::set<fkey_t> done;         // (func, maturity) already processed (dedup)
  std::set<fkey_t> skip;         // (func, maturity) that failed verification
  std::set<fkey_t> not_cff;      // FIX 6: no dispatcher / rejected by pre-filter
  std::set<ea_t>   svc_done;     // functions already syscall-annotated (once)
  bool active = true;
  bool hash_snapshot = false;
  struct Diagnostics {
    StackJtblDiagnostics stack;
    TbankDiagnostics tbank;
    ArxanDiagnostics arxan;
    std::string hash_reason="not_attempted";
    int mba=0,hash=0,hash_candidates=0,edges=0,errors=0,svc_flags=0,roglobal=0;
  };
  std::map<ea_t,Diagnostics> diagnostics;
  CffActivity<ea_t> cff_activity; // verified edits observed across repeated F5

  // Statistics.
  int stat_deflattened = 0;     // functions with >=1 change
  int stat_changes     = 0;     // total CFG edges rewritten
  int stat_errors      = 0;     // functions that errored / failed verify

  virtual int idaapi func(mblock_t *blk) override;

  int run_pipeline(mba_t *mba, bool *definitely_not_cff);

  // Read-only global loads that only become constant-addressed during global
  // optimization (e.g. an ADRP hoisted out of a loop: at LOCOPT the load is
  // still `ldx [x8+#off]` with x8 defined in another block). Run from
  // hxe_glbopt; returns MERR_LOOP after a verified change so Hex-Rays restarts
  // optimization, 0 when nothing changed, MERR_BADBLK if verify fails.
  std::map<ea_t,int> glbopt_restarts;
  int late_ro_global_fold(mba_t *mba)
  {
    if ( !active || affine_context_trial_active() || tbank_trial_active() )
      return 0;
    int &restarts = glbopt_restarts[mba->entry_ea];
    if ( restarts >= 3 )
      return 0;                  // bounded: never loop the optimizer forever
    int n = 0;
    try { n = fold_ro_global_loads(mba); }
    catch ( ... ) { n = 0; }
    if ( n <= 0 )
      return 0;
    mba->mark_chains_dirty();
    try { mba->verify(true); }
    catch ( ... )
    {
      ++stat_errors;
      ++diagnostics[mba->entry_ea].errors;
      msg("[unslop] %a: verify FAILED after late read-only global fold\n", mba->entry_ea);
      return MERR_BADBLK;
    }
    ++restarts;
    diagnostics[mba->entry_ea].roglobal += n;
    DLOG(L_INFO, "ro-global (glbopt): folded %d load(s), restarting optimization", n);
    return MERR_LOOP;
  }

  void begin_decompilation(ea_t ea)
  {
    for ( auto *cache : { &done, &skip, &not_cff } )
    {
      auto first = cache->lower_bound(fkey_t(ea, 0));
      auto last = first;
      while ( last != cache->end() && last->first == ea )
        ++last;
      cache->erase(first, last);
    }
    svc_done.erase(ea);
    glbopt_restarts.erase(ea);
    tbank_begin_decompilation(ea);
    diagnostics[ea]=Diagnostics{};
  }

  void reset()
  {
    done.clear();
    skip.clear();
    not_cff.clear();
    svc_done.clear();
    glbopt_restarts.clear();
    diagnostics.clear();
    cff_activity.clear();
    stat_deflattened = 0;
    stat_changes = 0;
    stat_errors = 0;
  }
};

//--------------------------------------------------------------------------
// Run the full deflattening pipeline over one microcode array. Returns the
// number of changes made. Does not touch the dedup sets or verify (the caller
// owns those), so it mirrors _deflat() in the Python driver.
int UnslopperOptblock::run_pipeline(mba_t *mba, bool *definitely_not_cff)
{
  // Whether this function can be cached as "not CFF" when we return 0. Set on
  // the pre-filter rejections and on a missing/invalid dispatcher; left false
  // for return paths that only fail a profile refinement (those may still be
  // CFF and are worth re-attempting).
  *definitely_not_cff = false;

  StackJtblDiagnostics affine_context_report;
  int affine_context_changes = unflatten_affine_context_jtbl(mba, &affine_context_report);
  if ( affine_context_changes > 0 )
  {
    diagnostics[mba->entry_ea].stack = affine_context_report;
    return affine_context_changes;
  }

  StackJtblDiagnostics stack_report;
  int stack_changes = unflatten_stack_jtbl(mba,&stack_report);
  if(mba->maturity==MMAT_GLBOPT1)
    diagnostics[mba->entry_ea].stack=stack_report;
  if ( stack_changes > 0 )
    return stack_changes;

  // T-Bank/CodeLock signed-BST stack CFF (self-contained profile). A proven
  // frame-alias promotion may be reported without a dispatcher rewrite; it
  // is a pure access respelling and is covered by the single verify below.
  TbankDiagnostics tbank_report;
  int tbank_changes = unflatten_tbank_cff(mba, &tbank_report);
  if ( mba->maturity == MMAT_GLBOPT1 && tbank_report.reason != "deferred_until_glbopt1" )
    diagnostics[mba->entry_ea].tbank = tbank_report;
  if ( tbank_changes > 0 )
    return tbank_changes;

  // Too small to be a flattened function (lower guard).
  if ( mba->qty < 6 )
  {
    *definitely_not_cff = true;
    return 0;
  }

  // FIX 3: upper size cap. Above the cap the full-MBA analysis is too
  // expensive to run on IDA's UI thread; treat as not-CFF and bail.
  if ( mba->qty > g_max_blocks )
  {
    *definitely_not_cff = true;
    return 0;
  }

  // FIX 3 + FIX 4: single O(instructions) pass over the whole array. It
  // computes the maximum predecessor count (a cheap CFF pre-filter) and, in
  // the same walk, records which trigger opcodes are present so the four
  // extra microcode passes can be signature-gated below.
  int max_npred = 0;
  bool has_ijmp = false;      // any m_ijmp        -> anti-decompiler indirect jmp
  bool has_icall = false;     // any m_icall       -> virtual-call devirtualization
  bool has_ptrcast = false;   // any m_low/m_xdu/m_xds cast
  bool has_svc = false;       // any m_call/m_icall (conservative syscall flag)
  bool has_stackrt = false;   // any m_stx/m_ldx   -> stack round-trip
  for ( int i = 0; i < mba->qty; ++i )
  {
    mblock_t *b = mba->get_mblock(i);
    if ( b == nullptr )
      continue;
    int np = b->npred();
    if ( np > max_npred )
      max_npred = np;
    for ( minsn_t *ins = b->head; ins != nullptr; ins = ins->next )
    {
      switch ( ins->opcode )
      {
        case m_ijmp:  has_ijmp = true;  break;
        case m_icall: has_icall = true; has_svc = true; break;
        case m_call:  has_svc = true;   break;
        case m_low:
        case m_xdu:
        case m_xds:   has_ptrcast = true; break;
        case m_stx:
        case m_ldx:   has_stackrt = true; break;
        default: break;
      }
    }
  }

  // FIX 3: no block has 3+ predecessors -> there is no flattening dispatcher
  // to recover. Reject cheaply before building the reg-map / detecting.
  if ( max_npred < 3 )
  {
    *definitely_not_cff = true;
    return 0;
  }

  // FIX 2: build the register-constant map ONCE for the whole function and
  // thread it through every pass that would otherwise rebuild it (dispatcher
  // detection, profile detect/configure, CFG rewrite, svc resolution). This is
  // the single remaining call to build_reg_const_map outside microcode_utils.
  std::map<mreg_t, uint64_t> regmap;
  build_reg_const_map(mba, &regmap);

  // 1. Pick a profile: first whose structural detect() fires. If none match
  //    we fall back to a generic pass (no profile) that still tries to
  //    recover a dispatcher and rewrite it.
  Profile *profile = nullptr;
  for ( Profile *p : all_profiles() )
  {
    if ( p != nullptr && !p->native_only() && !p->self_contained()
      && p->detect(mba, regmap) )
    {
      profile = p;
      break;
    }
  }
  DLOG(L_INFO, "profile: %s (qty=%d max_npred=%d)",
       profile != nullptr ? profile->name() : "no profile",
       mba->qty, max_npred);

  // 2. Recover the dispatcher. Required for both the profile and the
  //    generic fallback path.
  DispatcherInfo di;
  if ( !detect_dispatcher(mba, &di, regmap) || !di.valid )
  {
    DLOG(L_INFO, "no dispatcher");
    *definitely_not_cff = true;
    return 0;
  }
  DLOG(L_INFO,
       "dispatcher: strategy=%d block_idx=%d state_reg=%d states=%d disp_blocks=%d",
       di.detection_strategy, di.block_idx, int(di.state_reg),
       int(di.state_map.size()), int(di.dispatcher_blocks.size()));

  // The Promon profile models a comparison-tree dispatcher. Its broad
  // pre-detection may also match an unrelated function containing a switch
  // and ordinary range/equality conditions. Never let it reinterpret a
  // proven m_jtbl state map as a Promon BST (configure() replaces that map).
  if ( profile != nullptr && profile->kind() == ProfileKind::PROMON
    && di.detection_strategy == 2 )
  {
    DLOG(L_INFO, "ignore Promon profile on jump-table dispatcher");
    profile = nullptr;
  }
  if ( di.detection_strategy == 2 && !di.emulated )
  {
    // A direct case edge bypasses every instruction in the jtbl block.
    // Without the exact carrier and purity proofs, even the opt-in legacy
    // rewriter must leave that dispatcher in place.
    DLOG(L_INFO, "jump-table remains analysis-only; no safe CFG rewrite");
    *definitely_not_cff = true;
    return 0;
  }

  // Route each rewriter to the maturity where its mutations are valid:
  //   - emulated D-810 path  -> GLBOPT1/GLBOPT2 (structurer runs after)
  //   - register/legacy path -> LOCOPT only (corrupts GLBOPT microcode)
  // Returning 0 (not marking not_cff) lets the other maturity handle it.
  if ( di.emulated )
  {
    if ( mba->maturity != MMAT_GLBOPT1 && mba->maturity != MMAT_GLBOPT2 )
    {
      DLOG(L_DEBUG, "defer emulated path to GLBOPT (maturity=%d)", mba->maturity);
      return 0;
    }
  }
  else
  {
    // The register/legacy rewriter is opt-in: it is weaker on register-BST
    // dispatchers AND can still produce microcode Hex-Rays rejects (INTERR) on
    // some shapes. Default OFF so the plugin is crash-safe out of the box; the
    // strong+stable emulated path handles transform-BST protectors. Enable with
    // UNSLOP_LEGACY=1 to attempt register-BST families (e.g. AppDome/Promon).
    static int legacy = -1;
    if ( legacy < 0 )
    {
      qstring ev;
      legacy = (qgetenv("UNSLOP_LEGACY", &ev) && atoi(ev.c_str()) != 0) ? 1 : 0;
    }
    if ( !legacy )
    {
      DLOG(L_DEBUG, "register path disabled (set UNSLOP_LEGACY=1 to enable)");
      *definitely_not_cff = true;
      return 0;
    }
    if ( mba->maturity != MMAT_LOCOPT )
    {
      DLOG(L_DEBUG, "defer register path to LOCOPT (maturity=%d)", mba->maturity);
      return 0;
    }
  }

  // 3. Let the matched profile refine the recovered dispatcher. A profile
  //    may reject the function by returning false from configure().
  // When the emulated-BST resolver (strategy 4) already produced an exact
  // per-block state map, it is authoritative: skip profile refinement so a
  // greedily-matched profile (e.g. promon on a DexProtector XOR-BST) cannot
  // pollute di->state_map or reset the strategy.
  if ( profile != nullptr && !di.emulated )
  {
    if ( !profile->configure(mba, &di, regmap) )
      return 0;
  }

  // 4. Rewrite the flattened CFG into direct edges. rewrite_cfg's return
  //    folds edge rewrites and pruned blocks together; recover the pruned
  //    count from the block-count delta so the summary can break them out.
  int qty_before = mba->qty;
  int cfg_ret = rewrite_cfg(mba, &di, profile, regmap);
  int stat_pruned = qty_before - mba->qty;   // blocks removed by pruning
  int stat_edges  = cfg_ret - stat_pruned;    // edges actually rewritten
  int changes = cfg_ret;

  // 5. Family-specific cleanup (opaque predicates, MBA, ...).
  int stat_mba = 0;
  if ( profile != nullptr && changes > 0 )
  {
    stat_mba = profile->post_process(mba, changes);
    changes += stat_mba;
  }

  // 6. New microcode passes. FIX 4: signature-gate each pass on the trigger
  //    opcodes recorded during the single scan above. A pass is skipped only
  //    when its trigger opcode is definitively absent; when in doubt we still
  //    run it (correctness first). semantic-diffusion is a cheap stack
  //    round-trip fold, gated on any m_stx/m_ldx to stack.
  int stat_adec = 0, stat_sdiff = 0, stat_vcall = 0, stat_svc = 0;
  if ( has_ijmp || has_ptrcast )
  {
    stat_adec = resolve_anti_decompiler(mba);
    changes += stat_adec;
  }
  if ( has_stackrt )
  {
    stat_sdiff = fold_semantic_diffusion(mba);
    changes += stat_sdiff;
  }
  if ( has_icall )
  {
    stat_vcall = devirtualize_calls(mba);
    changes += stat_vcall;
  }
  // (syscall annotation moved to an INDEPENDENT layer in func(): it must run
  //  on functions that have no CFF dispatcher, so it cannot live here.)

  DLOG(L_INFO,
       "passes: edges=%d pruned=%d adec=%d sdiff=%d vcall=%d svc=%d mba=%d "
       "(total=%d)",
       stat_edges, stat_pruned, stat_adec, stat_sdiff, stat_vcall, stat_svc,
       stat_mba, changes);

  // FIX 5: the pass files no longer mark chains dirty themselves; do it
  // exactly once here, only when something actually changed.
  if ( changes > 0 )
    mba->mark_chains_dirty();

  return changes;
}

//--------------------------------------------------------------------------
int idaapi UnslopperOptblock::func(mblock_t *blk)
{
  if ( !active )
    return 0;
  if ( affine_context_trial_active() || tbank_trial_active() )
    return 0; // detached downstream optimizer preflight must not recurse

  mba_t *mba = blk->mba;
  // Run the full unflatten pipeline at the GLOBAL-optimization maturities so
  // Hex-Rays' structurer restructures the resulting direct edges into if/while
  // AFTER we unflatten. GLBOPT1 gives an early shot on already-propagated
  // microcode; GLBOPT2 (most global opts done) is the primary, cleanest pass.
  // Accept both the local-opt and global-opt maturities. The register/legacy
  // rewriter is only valid at MMAT_LOCOPT (it corrupts the more-optimized
  // GLBOPT microcode -> Hex-Rays INTERR); the emulated D-810 path needs the
  // later GLBOPT maturities so the structurer re-forms if/while afterwards.
  // run_pipeline routes each path to its safe maturity once the dispatcher is
  // classified (see the di.emulated gate below).
  if ( mba == nullptr
    || (mba->maturity != MMAT_LOCOPT
        && mba->maturity != MMAT_GLBOPT1
        && mba->maturity != MMAT_GLBOPT2) )
  {
    return 0;
  }

  // Process each (function, maturity) exactly once. func() is invoked per-block,
  // but the pipeline analyses the whole array, so we gate on (entry_ea,maturity).
  ea_t ea = mba->entry_ea;
  fkey_t key(ea, int(mba->maturity));
  if ( done.find(key) != done.end()
    || skip.find(key) != skip.end()
    || not_cff.find(key) != not_cff.end() )  // FIX 6: negative-result cache
  {
    return 0;
  }
  done.insert(key);
  log_begin_func(ea);

  // ---- Independent syscall-annotation layer (decoupled from CFF) ----------
  // BitGuard/MVG hides the Darwin selector in an MBA slice ending in svc #0x80.
  // Most of these live in ordinary RASP/mach wrappers with NO CFF dispatcher,
  // so this must run regardless of dispatcher recovery. Annotation-only (adds a
  // comment via the resolved constant); it never mutates the CFG.
  DLOG(L_DEBUG, "svc layer check: maturity=%d ea=0x%llx already=%d",
       int(mba->maturity), (unsigned long long)ea,
       svc_done.find(ea)!=svc_done.end()?1:0);
  // NOTE: the microcode svc fold is UNRELIABLE on Guardsquare/MVG — Hex-Rays
  // folds the svc slice out of the microcode, so most sites have no covering
  // block and the few that fold can be wrong. The reliable path is the offline
  // disassembly resolver (mvg_svc_map.json + tools/apply_svc_map.py). This
  // microcode pass is therefore opt-in via UNSLOP_SVC=1.
  static int svc_on = -1;
  if ( svc_on < 0 ) { qstring ev; svc_on = (qgetenv("UNSLOP_SVC",&ev)&&atoi(ev.c_str())!=0)?1:0; }
  if ( svc_on && mba->maturity == MMAT_LOCOPT && svc_done.find(ea) == svc_done.end() )
  {
    svc_done.insert(ea);
    std::map<mreg_t, uint64_t> svc_regmap;
    build_reg_const_map(mba, &svc_regmap);
    int n = resolve_svcs(mba, svc_regmap);
    if ( n > 0 )
      DLOG(L_INFO, "svc layer: annotated %d syscall(s)", n);
  }

  auto &report=diagnostics[ea];

  // ---- Read-only global fold (T-Bank opaque-predicate globals) -----------
  // Must run before the opaque layer and CFF recovery so both see the
  // constants. Replaces only IDB-proven immutable mop_v reads with immediates
  // (no CFG edits); Hex-Rays folds the arithmetic and the dead edges after we
  // return. Opt out with UNSLOP_NO_ROGLOBAL=1. Covered by the verify below.
  int ro_changes = 0;
  try { ro_changes = fold_ro_global_loads(mba); }
  catch ( ... ) { ro_changes = 0; }
  if ( ro_changes > 0 )
  {
    mba->mark_chains_dirty();
    report.roglobal += ro_changes;
    DLOG(L_INFO, "ro-global layer: folded %d load(s)", ro_changes);
  }

  // ---- makeOpaque / MBA simplification layer (decoupled from CFF) ---------
  // FairPlay (`makeOpaque`) and Arxan-style MBA obfuscators do not flatten the
  // CFG; they wrap expressions in opaque algebra (S-box chains, affine round-
  // trips, opaque predicates, MBA spellings of x-c). These handlers have NO
  // dispatcher, so this must run regardless of CFF recovery. Every rule is
  // self-proving (verified S-box tables, proven modular inverses, always-true
  // residues), so it is safe to run unconditionally. Opt out with
  // UNSLOP_NO_OPAQUE=1. The single strict verify below covers these edits.
  int opaque_changes = 0;
  int ixguard_mba_changes = simplify_ixguard_mba(mba);
  report.mba+=ixguard_mba_changes;
  int hash_candidates=0;std::string hash_reason;
  int hash_changes=simplify_hash_predicates(mba,hash_snapshot,&hash_candidates,&hash_reason);
  report.hash+=hash_changes;report.hash_candidates+=hash_candidates;
  if(hash_candidates || !report.hash_candidates)report.hash_reason=hash_reason;
  static int opq_on = -1;
  if ( opq_on < 0 )
  {
    qstring ev;
    opq_on = (qgetenv("UNSLOP_NO_OPAQUE", &ev) && atoi(ev.c_str()) != 0) ? 0 : 1;
  }
  if ( opq_on )
  {
    try { opaque_changes = simplify_opaque_mba(mba); }
    catch ( ... ) { opaque_changes = 0; }
    if ( opaque_changes > 0 )
    {
      mba->mark_chains_dirty();
      DLOG(L_INFO, "opaque layer: simplified %d expression(s)", opaque_changes);
    }
  }

  opaque_changes += ixguard_mba_changes+hash_changes+ro_changes;

  int changes = 0;
  bool not_cff_result = false;
  try
  {
    changes = run_pipeline(mba, &not_cff_result);
  }
  catch ( ... )
  {
    // A profile / recovery step threw: leave the function untouched.
    DLOG(L_ERROR, "pipeline threw an exception");
    ++stat_errors;
    ++report.errors;
    log_end_func();
    return 0;
  }

  if ( changes <= 0 && opaque_changes <= 0 )
  {
    // Cache a rejection for the remaining callbacks on this generated array.
    // A new decompilation must reconsider it: types or bytes may have changed.
    if ( not_cff_result )
      not_cff.insert(key);
    log_end_func();
    return 0;
  }

  // FIX 1: exactly ONE verify, here at the end of func(). Debug builds do the
  // full always-verify; release does the cheaper conditional check. Either way
  // a corrupt result throws and we mark the function skip so the broken form
  // is never emitted again.
  try
  {
    // Always strict-verify: a deobfuscator must never hand Hex-Rays corrupt
    // microcode (that triggers INTERR and aborts IDA). On failure we mark the
    // (func,maturity) as skip so it is not re-attempted.
    mba->verify(true);
  }
  catch ( ... )
  {
    DLOG(L_ERROR, "verify FAILED after pipeline (function skipped)");
    skip.insert(key);
    ++stat_errors;
    ++report.errors;
    log_end_func();
    return 0;
  }

  qstring fname;
  if ( get_func_name(&fname, ea) <= 0 )
    fname.sprnt("%a", ea);
  stat_changes += changes;
  report.edges+=changes;
  cff_activity.note_verified(ea, report.edges);
  if ( changes > 0 )
  {
    ++stat_deflattened;
    if ( opaque_changes > 0 )
      msg("[unslop] %s: deflattened, %d edge(s) rewritten (+%d opaque)\n",
          fname.c_str(), changes, opaque_changes);
    else
      msg("[unslop] %s: deflattened, %d edge(s) rewritten\n", fname.c_str(), changes);
  }
  else
  {
    // Opaque-only cleanup: no dispatcher, but makeOpaque/MBA expressions folded.
    if ( ro_changes > 0 )
      msg("[unslop] %s: %d opaque expression(s) simplified (%d read-only global load(s))\n",
          fname.c_str(), opaque_changes, ro_changes);
    else
      msg("[unslop] %s: %d opaque expression(s) simplified\n",
          fname.c_str(), opaque_changes);
  }
  DLOG(L_INFO, "func done: %d edge(s), %d opaque", changes, opaque_changes);

  log_end_func();
  return changes + opaque_changes;
}

//--------------------------------------------------------------------------
struct plugin_ctx_t : public plugmod_t
{
  UnslopperOptblock optimizer;
  bool installed = false;
  bool callback_installed = false;
  std::map<ea_t,int> arxan_pending;

  static ssize_t idaapi on_hexrays_event(
          void *ud, hexrays_event_t event, va_list va)
  {
    if ( event == hxe_flowchart_ea )
    {
      const auto *fc = va_arg(va, const qflow_chart_ea_t *);
      mba_t *mba = va_arg(va, mba_t *);
      bitset_t *reachable = va_arg(va, bitset_t *);
      auto *ctx = static_cast<plugin_ctx_t *>(ud);
      if ( mba != nullptr )
        ctx->arxan_pending[mba->entry_ea] = ctx->optimizer.active
          ? expand_arxan_reachability(fc, mba, reachable) : 0;
    }
    if ( event == hxe_preoptimized )
    {
      mba_t *mba = va_arg(va, mba_t *);
      auto *ctx = static_cast<plugin_ctx_t *>(ud);
      if ( mba != nullptr && ctx->optimizer.active )
      {
        auto it = ctx->optimizer.diagnostics.find(mba->entry_ea);
        if ( it != ctx->optimizer.diagnostics.end() && it->second.arxan.changed > 0 )
        {
          try { mba->verify(true); it->second.arxan.verified = 1; }
          catch ( ... )
          {
            ++it->second.errors;
            ++ctx->optimizer.stat_errors;
            msg("[unslop] Arxan microcode verification failed at %a\n", mba->entry_ea);
            return MERR_BADBLK;
          }
        }
      }
    }
    if ( event == hxe_glbopt )
    {
      mba_t *mba = va_arg(va, mba_t *);
      auto *ctx = static_cast<plugin_ctx_t *>(ud);
      if ( mba != nullptr )
        return ctx->optimizer.late_ro_global_fold(mba);
    }
    if ( event == hxe_microcode )
    {
      mba_t *mba = va_arg(va, mba_t *);
      if ( mba != nullptr )
      {
        auto *ctx = static_cast<plugin_ctx_t *>(ud);
        ctx->optimizer.begin_decompilation(mba->entry_ea);
        ctx->optimizer.diagnostics[mba->entry_ea].arxan.reachable_added = ctx->arxan_pending[mba->entry_ea];
        ctx->arxan_pending.erase(mba->entry_ea);
        if ( ctx->optimizer.active )
          ctx->optimizer.diagnostics[mba->entry_ea].svc_flags=preserve_svc_carry(mba);
        if ( ctx->optimizer.active )
        {
          restore_arxan_branches(mba, &ctx->optimizer.diagnostics[mba->entry_ea].arxan);
          restore_verified_jumps(mba);
        }
      }
    }
    return 0;
  }

  plugin_ctx_t()
  {
    callback_installed = install_hexrays_callback(on_hexrays_event, this);
    if ( !callback_installed )
    {
      optimizer.active = false;
      msg("[unslop] cannot install decompilation lifecycle callback\n");
      return;
    }
    install_optblock_handler(&optimizer);
    installed = true;
    msg("[unslop] installed - press F5 to decompile with deflattening\n");
  }

  ~plugin_ctx_t()
  {
    if ( installed )
      remove_optblock_handler(&optimizer);
    if ( callback_installed )
      remove_hexrays_callback(on_hexrays_event, this);
    term_hexrays_plugin();
  }

  virtual bool idaapi run(size_t arg) override;
};

//--------------------------------------------------------------------------
// run() argument protocol:
//   1 - disable  (remove handler)
//   2 - enable   (install handler)
//   3 - status
//  30 - Genshin native manifest dry-run (before F5)
//  31 - Genshin native manifest apply (IDB-only)
//   0 / other - toggle
bool idaapi plugin_ctx_t::run(size_t arg)
{
  switch ( arg )
  {
    case 1: // disable
      if ( installed )
      {
        remove_optblock_handler(&optimizer);
        installed = false;
      }
      optimizer.active = false;
      msg("[unslop] disabled\n");
      break;

    case 2: // enable
      if ( !installed )
      {
        install_optblock_handler(&optimizer);
        installed = true;
      }
      optimizer.active = true;
      msg("[unslop] enabled\n");
      break;

    case 3: // status
      msg("[unslop] %s - %d function(s) deflattened, %d edge(s), %d error(s)\n",
          (installed && optimizer.active) ? "ON" : "OFF",
          optimizer.stat_deflattened,
          optimizer.stat_changes,
          optimizer.stat_errors);
      break;

    case 4: // Structured per-function diagnostic summaries for this instance.
      for(const auto &row:optimizer.diagnostics) {
        const auto &d=row.second;
        int observed_edges=optimizer.cff_activity.observed_edges(row.first);
        msg("[unslop-report] {\"ea\":\"0x%llx\",\"stack\":\"%s\",\"cases\":%d,\"contexts\":%d,\"mba\":%d,\"hash\":%d,\"hash_candidates\":%d,\"hash_reason\":\"%s\",\"edges\":%d,\"errors\":%d,\"svc_flags\":%d,\"roglobal\":%d,\"observed_edges\":%d,\"observed_changed\":%d}\n",
            (unsigned long long)row.first,d.stack.reason.c_str(),d.stack.cases,d.stack.contexts,
            d.mba,d.hash,d.hash_candidates,d.hash_reason.c_str(),d.edges,d.errors,d.svc_flags,
            d.roglobal,observed_edges,observed_edges>0?1:0);
        msg("[unslop-tbank] {\"ea\":\"0x%llx\",\"reason\":\"%s\",\"cases\":%d,\"dispatch_blocks\":%d,\"contexts\":%d,\"dispatches\":%d,\"folded\":%d,\"promoted\":%d}\n",
            (unsigned long long)row.first,d.tbank.reason.c_str(),d.tbank.cases,d.tbank.dispatch_blocks,
            d.tbank.contexts,d.tbank.dispatches,d.tbank.folded,d.tbank.promoted);
        msg("[unslop-arxan] {\"ea\":\"0x%llx\",\"verified\":%d,\"reachable_added\":%d,\"matched\":%d,\"changed\":%d,\"ownership_rejected\":%d,\"entry_rejected\":%d,\"missing_block\":%d}\n",
            (unsigned long long)row.first,d.arxan.verified,d.arxan.reachable_added,d.arxan.matched,d.arxan.changed,
            d.arxan.ownership_rejected,d.arxan.entry_rejected,d.arxan.missing_block);
      }
      break;
    case 20: // Explicit analysis assumption; does not patch target data.
      optimizer.hash_snapshot=true;
      for(const auto &row:optimizer.diagnostics)
        if(row.second.hash_candidates)mark_cfunc_dirty(row.first,false);
      msg("[unslop] FNV FIXED-SEED SNAPSHOT enabled: conditional analysis view, not runtime immutability\n");
      break;
    case 21:
      optimizer.hash_snapshot=false;
      for(const auto &row:optimizer.diagnostics)
        if(row.second.hash_candidates)mark_cfunc_dirty(row.first,false);
      msg("[unslop] FNV fixed-seed snapshot disabled\n");
      break;

    case 10: // FairPlay: resolve the VM dispatch handler table (one-shot)
      fairplay_resolve_vm_table();
      break;

    case 30: // Genshin native profile: verify one function without IDB edits.
    case 31: // Genshin native profile: apply verified IDB-only branch rewrites.
    {
      qstring path;
      if ( !qgetenv("UNSLOP_GENSHIN_MANIFEST", &path) || path.empty() )
      {
        const char *chosen = ask_file(false, "*.json", "Select Genshin unflatten manifest");
        if ( chosen == nullptr )
        {
          msg("[unslop-genshin] no manifest selected\n");
          break;
        }
        path = chosen;
      }
      GenshinReport report;
      bool ok = run_genshin_manifest(path.c_str(), arg == 31, &report);
      if ( !ok )
        msg("[unslop-genshin] rejected: %s\n", report.error.c_str());
      else
        msg("[unslop-genshin] %s at %a: %d site(s), %d already folded, %d changed; review F5 before saving\n",
            arg == 31 ? "applied" : "verified", report.function_start,
            report.sites, report.already_folded, report.changed);
      break;
    }
    case 40: // Opt-in, read-only ARM32 Thumb Promon CFF audit.
      audit_promon_thumb_native();
      break;

    default: // toggle
      if ( installed && optimizer.active )
      {
        remove_optblock_handler(&optimizer);
        installed = false;
        optimizer.active = false;
        msg("[unslop] toggled OFF - %d deflattened, %d error(s)\n",
            optimizer.stat_deflattened, optimizer.stat_errors);
      }
      else
      {
        if ( !installed )
        {
          install_optblock_handler(&optimizer);
          installed = true;
        }
        optimizer.active = true;
        optimizer.reset();
        msg("[unslop] toggled ON\n");
      }
      break;
  }
  return true;
}

// Dedicated audit-only plugin context. It installs no Hex-Rays lifecycle
// callback, so the ordinary Arxan, verified-jump, opaque, hash, and CFG
// mutation paths above cannot run while this mode is selected at init.
struct identity_audit_only_ctx_t : public plugmod_t
{
  struct audit_optblock_t : public optblock_t
  {
    qstring output_path;
    std::string run_id;
    FILE *output_file = nullptr;
    uint64_t sequence = 0;
    bool active = true;
    bool failed = false;
    std::set<ea_t> seen;
    std::map<ea_t, IdentityAuditResult> results;
    std::set<ea_t> write_errors;
    uint64_t error_count = 0;
    ea_t last_error_ea = BADADDR;
    const char *last_error_reason = "none";

    void mark_error(ea_t ea, const char *reason) noexcept
    {
      if (last_error_ea != ea) ++error_count;
      last_error_ea = ea;
      last_error_reason = reason;
      failed = true;
      active = false;
    }

    audit_optblock_t(const qstring &path) : output_path(path)
    {
      static std::atomic<uint64_t> next_nonce{0};
      std::ostringstream id;
      id << qgetpid() << '-' << (unsigned long long)qtime64()
         << '-' << ++next_nonce;
      run_id = id.str();
      // qfopen("wx") is not exclusive in the tested IDA 9.5 runtime. Use a
      // per-context filename and reject a preexisting path. This prevents
      // normal plugin contexts from sharing an output file; the parent
      // directory must be trusted because the existence check is not atomic.
      const std::string file_path = std::string(path.c_str()) + "." + run_id + ".jsonl";
      if (qfileexist(file_path.c_str()))
      {
        msg("[unslop-identity-audit] per-context output path already exists\n");
        return;
      }
      output_path = file_path.c_str();
      output_file = qfopen(output_path.c_str(), "wb");
      if (output_file == nullptr)
      {
        const error_t code = get_qerrno();
        msg("[unslop-identity-audit] private JSONL creation failed: qerrno=%d\n",
            int(code));
      }
    }
    ~audit_optblock_t()
    {
      if (output_file != nullptr && qfclose(output_file) != 0)
        msg("[unslop-identity-audit] JSONL close failed\n");
    }

    bool write_event(ea_t ea, const IdentityAuditResult &result)
    {
      uchar hash[32];
      const bool has_hash = retrieve_input_file_sha256(hash);
      std::ostringstream line;
      line << "{\"schema\":2,\"run_id\":\"" << run_id
           << "\",\"sequence\":" << ++sequence
           << ",\"entry_ea\":" << (unsigned long long)ea
           << ",\"sample_sha256\":";
      if (has_hash)
      {
        line << '"' << std::hex << std::setfill('0');
        for (uchar byte : hash) line << std::setw(2) << unsigned(byte);
        line << std::dec << '"';
      }
      else
        line << "null";
      line << ",\"status\":\"" << result.reason
           << "\",\"dispatcher_block\":" << result.dispatcher_block
           << ",\"dispatcher_ea\":";
      if (result.dispatcher_ea == BADADDR)
        line << "null";
      else
        line << (unsigned long long)result.dispatcher_ea;
      line << ",\"context_count\":" << result.contexts
           << ",\"cases\":[";
      for (size_t i = 0; i < result.cases.size(); ++i)
      {
        const auto &c = result.cases[i];
        if (i) line << ',';
        line << '[' << c.state << ',' << c.target_block << ','
             << (unsigned long long)c.target_ea << ']';
      }
      line << "],\"dispatch_contexts\":[";
      for (size_t i = 0; i < result.dispatch_contexts.size(); ++i)
      {
        const auto &c = result.dispatch_contexts[i];
        if (i) line << ',';
        line << '[' << c.context_id << ',' << c.state << ','
             << c.next_context_id << ',' << c.target_block << ','
             << (unsigned long long)c.target_ea << ']';
      }
      line << "]}\n";
      const std::string bytes = line.str();
      if (output_file == nullptr)
        return false;
      if (qfwrite(output_file, bytes.data(), bytes.size()) != ssize_t(bytes.size()))
        return false;
      return qflush(output_file) == 0;
    }

    virtual int idaapi func(mblock_t *block) override
    {
      if (!active || block == nullptr || block->mba == nullptr
        || block->mba->maturity != MMAT_GLBOPT1)
        return 0;
      mba_t *mba = block->mba;
      try
      {
        if (!seen.insert(mba->entry_ea).second)
          return 0; // one stable first-pass record per function and run_id
        IdentityAuditResult result = audit_identity_jtbl(mba);
        results[mba->entry_ea] = result;
        if (!write_event(mba->entry_ea, result))
        {
          mark_error(mba->entry_ea, "io_write_failed");
          try { write_errors.insert(mba->entry_ea); } catch (...) {}
          msg("[unslop-identity-audit] JSONL write failed at %a; audit disabled\n",
              mba->entry_ea);
        }
      }
      catch (...)
      {
        mark_error(mba->entry_ea, "callback_exception");
        try { write_errors.insert(mba->entry_ea); } catch (...) {}
        msg("[unslop-identity-audit] audit/serialization exception at %a; audit disabled\n",
            mba->entry_ea);
      }
      return 0;
    }
  } optimizer;

  bool installed = false;
  identity_audit_only_ctx_t(const qstring &path) : optimizer(path)
  {
    if (optimizer.output_file == nullptr)
    {
      msg("[unslop-identity-audit] output base must be in a trusted writable directory\n");
      return;
    }
    install_optblock_handler(&optimizer);
    installed = true;
    msg("[unslop-identity-audit] read-only mode; run_id=%s; output=%s\n",
        optimizer.run_id.c_str(), optimizer.output_path.c_str());
  }
  ~identity_audit_only_ctx_t()
  {
    if (installed) remove_optblock_handler(&optimizer);
    term_hexrays_plugin();
  }
  bool ready() const { return installed; }
  virtual bool idaapi run(size_t arg) override
  {
    if (arg == 1)
    {
      optimizer.active = false;
      msg("[unslop-identity-audit] disabled\n");
      return true;
    }
    if (arg == 2)
    {
      if (optimizer.failed)
      {
        msg("[unslop-identity-audit] cannot re-enable after a write/analysis failure\n");
        return false;
      }
      optimizer.active = true;
      msg("[unslop-identity-audit] enabled\n");
      return true;
    }
    if (arg == 3)
    {
      msg("[unslop-identity-audit] %s; run_id=%s; %d function(s); %llu error(s); last_error=%a:%s; 0 plugin edges\n",
          optimizer.active ? "ON" : "OFF", optimizer.run_id.c_str(),
          int(optimizer.results.size()), (unsigned long long)optimizer.error_count,
          optimizer.last_error_ea, optimizer.last_error_reason);
      return true;
    }
    if (arg == 4)
    {
      for (const auto &row : optimizer.results)
      {
        const IdentityAuditResult &r = row.second;
        msg("[unslop-identity-audit-report] {\"ea\":\"0x%llx\",\"status\":\"%s\",\"cases\":%d,\"contexts\":%d,\"edges\":0,\"write_error\":%d,\"callback_error\":%d}\n",
            (unsigned long long)row.first, r.reason.c_str(), int(r.cases.size()),
            r.contexts, optimizer.write_errors.count(row.first) ? 1 : 0,
            optimizer.last_error_ea == row.first ? 1 : 0);
      }
      if (optimizer.last_error_ea != BADADDR
        && optimizer.results.count(optimizer.last_error_ea) == 0)
        msg("[unslop-identity-audit-report] {\"ea\":\"0x%llx\",\"status\":\"%s\",\"cases\":0,\"contexts\":0,\"edges\":0,\"write_error\":1,\"callback_error\":1}\n",
            (unsigned long long)optimizer.last_error_ea,
            optimizer.last_error_reason);
      return true;
    }
    msg("[unslop-identity-audit] only actions 1, 2, 3, and 4 are available\n");
    return false;
  }
};

} // namespace unslop

//--------------------------------------------------------------------------
// The standalone native audit does not use Hex-Rays. If this plugin was built
// with a Hex-Rays SDK revision older than the installed decompiler, keep the
// normal optimizer disabled and allow only the explicitly enabled read-only
// action 40. No callback or optblock handler is installed in this mode.
struct promon_audit_only_ctx_t : public plugmod_t
{
  bool idaapi run(size_t arg) override
  {
    if ( arg != 40 )
    {
      msg("[unslop-promon32] audit-only mode accepts action 40 only\n");
      return false;
    }
    unslop::audit_promon_thumb_native();
    return true;
  }
};

//--------------------------------------------------------------------------
static plugmod_t *idaapi init()
{
  if ( !init_hexrays_plugin() )
  {
    qstring enabled;
    if ( qgetenv("UNSLOP_PROMON_THUMB_AUDIT", &enabled) && enabled == "1" )
    {
      msg("[unslop-promon32] Hex-Rays unavailable or incompatible; read-only audit mode\n");
      return new promon_audit_only_ctx_t;
    }
    return nullptr; // no compatible decompiler; no optimizer installed
  }

  // Initialize the debug-logging / diagnostics subsystem from the environment.
  unslop::log_init();

  qstring identity_audit;
  if ( qgetenv("UNSLOP_IDENTITY_AUDIT", &identity_audit) && identity_audit == "1" )
  {
    qstring path;
    if ( !qgetenv("UNSLOP_IDENTITY_AUDIT_FILE", &path) || path.empty()
      || !qisabspath(path.c_str()) )
    {
      msg("[unslop-identity-audit] set UNSLOP_IDENTITY_AUDIT_FILE to an absolute output base path\n");
      term_hexrays_plugin();
      return nullptr; // never fall through to the mutating context
    }
    auto *ctx = new unslop::identity_audit_only_ctx_t(path);
    if ( !ctx->ready() )
    {
      delete ctx;
      return nullptr; // per-context output creation failed; never enable normal mode
    }
    return ctx;
  }

  // FIX 3: read the block-count cap override once, at plugin init.
  qstring env;
  if ( qgetenv("UNSLOP_MAX_BLOCKS", &env) )
  {
    int v = atoi(env.c_str());
    if ( v > 0 )
      unslop::g_max_blocks = v;
  }

  const char *hxver = get_hexrays_version();
  msg("[unslop] Hex-Rays %s detected, Unslopper deflattener ready\n", hxver);
  auto *ctx = new unslop::plugin_ctx_t;
  if ( !ctx->callback_installed )
  {
    delete ctx;
    return nullptr;
  }
  return ctx;
}

//--------------------------------------------------------------------------
static const char comment[] =
  "Unslopper: microcode-level control-flow-flattening remover";
static const char help[] =
  "Unslopper removes control-flow flattening at the Hex-Rays microcode "
  "(mba_t) level.\n"
  "Run with argument 1 to disable, 2 to enable, 3 for status, or no "
  "argument to toggle.\n";

//--------------------------------------------------------------------------
//
//      PLUGIN DESCRIPTION BLOCK
//
//--------------------------------------------------------------------------
plugin_t PLUGIN =
{
  IDP_INTERFACE_VERSION,
  PLUGIN_MULTI,           // works with multiple idbs in parallel; visible in menu
  init,                   // initialize
  nullptr,                // terminate (must be nullptr for PLUGIN_MULTI)
  nullptr,                // run (must be nullptr for PLUGIN_MULTI)
  comment,                // long comment about the plugin
  help,                   // multiline help about the plugin
  "Unslopper",               // the preferred short name of the plugin
  "Ctrl-Shift-U",         // the preferred hotkey to run the plugin
};
