// Read-only global fold. See ro_global_fold.h for the threat model and
// ro_global_rules.h for the (offline-tested) decision rules.
#include "ro_global_fold.h"
#include "ro_global_rules.h"
#include "unslop_log.h"

#include <allins.hpp>
#include <bytes.hpp>
#include <fixup.hpp>
#include <funcs.hpp>
#include <ida.hpp>
#include <idp.hpp>
#include <segment.hpp>
#include <ua.hpp>
#include <xref.hpp>

#include <cstdlib>
#include <map>

namespace unslop {

bool ro_global_enabled()
{
  static int on = -1;
  if ( on < 0 )
  {
    qstring ev;
    on = (qgetenv("UNSLOP_NO_ROGLOBAL", &ev) && atoi(ev.c_str()) != 0) ? 0 : 1;
  }
  return on != 0;
}

//--------------------------------------------------------------------------
// IDB fact collection.
//--------------------------------------------------------------------------
static bool slot_in_initialized_data(ea_t ea)
{
  segment_t *seg = getseg(ea);
  if ( seg == nullptr || seg->type != SEG_DATA )
    return false;                  // SEG_BSS / SEG_XTRN / code / unknown
  if ( ea + 4 > seg->end_ea )
    return false;
  for ( int i = 0; i < 4; ++i )
    if ( !is_loaded(ea + i) )
      return false;
  return true;
}

static bool pair_has_fixup(ea_t ea)
{
  ea_t base = ea & ~ea_t(7);
  // A rebase/bind target overlapping the slot means dyld rewrites it.
  ea_t lo = base > 9 ? base - 9 : 0;  // next_fixup is exclusive
  for ( ea_t a = get_next_fixup_ea(lo); a != BADADDR && a < base + 8;
        a = get_next_fixup_ea(a) )
  {
    fixup_data_t fd;
    if ( !get_fixup(&fd, a) )
      return true;               // unreadable fixup: be conservative
    int sz = fd.calc_size();
    if ( sz <= 0 )
      sz = 8;
    if ( a + sz > base )
      return true;
  }
  return false;
}

static bool slot_item_ok(ea_t ea)
{
  ea_t base = ea & ~ea_t(7);
  ea_t head = get_item_head(ea);
  if ( head < base )
    return false;                  // part of a larger item (array/struct)
  return get_item_end(ea) <= base + 8;
}

static bool is_adrp_at(ea_t ea)
{
  if ( PH.id != PLFM_ARM )
    return false;
  insn_t insn;
  return decode_insn(&insn, ea) > 0 && insn.itype == ARM_adrp;
}

// Fold every xref to `byte` into the running summary.
static RoRefSummary add_refs_to(ea_t byte, const func_t *fn, RoRefSummary refs)
{
  xrefblk_t xb;
  for ( bool ok = xb.first_to(byte, XREF_ALL); ok && !refs.rejected; ok = xb.next_to() )
  {
    bool from_code = !xb.iscode && is_code(get_flags(xb.from))
                  && get_item_head(xb.from) == xb.from;
    func_t *src = from_code ? get_func(xb.from) : nullptr;
    RoRef r;
    r.from_code = from_code;
    r.same_func = src != nullptr && fn != nullptr && src->start_ea == fn->start_ea;
    int xtype = xb.iscode ? -1 : int(xb.type & XREF_MASK);
    r.kind = ro_classify_ref(xtype, from_code,
                             from_code && xtype == dr_O && is_adrp_at(xb.from));
    refs = ro_add_ref(refs, r);
  }
  return refs;
}

// Full ro_slot_ok verdict for one 4-byte slot as seen from `fn`.
static bool slot_ok(ea_t ea, const func_t *fn)
{
  RoSlotFacts facts;
  facts.initialized_data = slot_in_initialized_data(ea);
  facts.has_fixup = pair_has_fixup(ea);
  facts.item_ok = slot_item_ok(ea);
  if ( !facts.initialized_data || facts.has_fixup || !facts.item_ok )
    return false;

  // References to ANY byte of the slot count (a byte store to ea+1 must
  // reject the slot as surely as a dword store to ea).
  RoRefSummary refs;
  for ( ea_t byte = ea; byte < ea + 4 && !refs.rejected; ++byte )
    refs = add_refs_to(byte, fn, refs);
  return ro_slot_ok(facts, refs);
}

typedef std::map<ea_t, bool> slot_cache_t;

static bool cached_slot_ok(ea_t ea, const func_t *fn, slot_cache_t *cache)
{
  auto it = cache->find(ea);
  if ( it != cache->end() )
    return it->second;
  bool ok = slot_ok(ea, fn);
  (*cache)[ea] = ok;
  return ok;
}

static bool constant_load(ea_t ea, int size, const func_t *fn,
                          slot_cache_t *cache, uint64_t *value)
{
  if ( fn == nullptr || inf_is_be() || !ro_load_shape_ok(ea, size) )
    return false;
  // Every 4-byte slot the load touches, and each slot's pair partner.
  for ( ea_t a = ea_t(ro_slot_of(ea)); a < ea + size; a += 4 )
  {
    if ( !ro_pair_ok(cached_slot_ok(a, fn, cache),
                     cached_slot_ok(ea_t(ro_partner(a)), fn, cache)) )
      return false;
  }
  uint8_t buf[8];
  if ( get_bytes(buf, size, ea, GMB_READALL) != size )
    return false;
  *value = ro_value_le(buf, size);
  return true;
}

bool ro_global_constant(ea_t ea, int size, ea_t func_ea, uint64_t *value)
{
  slot_cache_t cache;
  return value != nullptr
      && constant_load(ea, size, get_func(func_ea), &cache, value);
}

//--------------------------------------------------------------------------
// Microcode rewrite.
//--------------------------------------------------------------------------
// `ldx seg, addr` whose address is a constant global: &dword_X or #imm.
// (Distant ADRP/LDR pairs can stay in this form instead of becoming mop_v.)
static bool ldx_const_addr(const minsn_t *ld, ea_t *ea)
{
  if ( ld == nullptr || ld->opcode != m_ldx )
    return false;
  const mop_t &a = ld->r;
  if ( a.t == mop_a && a.a != nullptr && a.a->t == mop_v )
  {
    *ea = a.a->g;
    return true;
  }
  if ( a.t == mop_n && a.nnn != nullptr )
  {
    *ea = ea_t(a.nnn->value);
    return true;
  }
  return false;
}

struct RoGlobalVisitor : public mop_visitor_t
{
  const func_t *fn;
  slot_cache_t *cache;
  int changed = 0;
  // Constant ldx sub-instructions found during the walk. Replaced only after
  // it, because replacing a mop_d frees the sub-tree being traversed. They are
  // pruned, so the recorded operands are never nested in one another.
  struct pending_t { mop_t *op; uint64_t value; };
  qvector<pending_t> pending;

  RoGlobalVisitor(const func_t *f, slot_cache_t *c) : fn(f), cache(c) {}

  int idaapi visit_mop(mop_t *op, const tinfo_t *, bool is_target) override
  {
    if ( op->t == mop_a )
    {
      prune = true;            // &global: an address, never a load
      return 0;
    }
    if ( is_target )
      return 0;
    uint64_t v;
    if ( op->t == mop_d )
    {
      ea_t ea;
      if ( ldx_const_addr(op->d, &ea) && op->d->d.size == op->size
        && constant_load(ea, op->size, fn, cache, &v) )
      {
        pending.push_back({ op, v });
        prune = true;
      }
      return 0;
    }
    if ( op->t != mop_v )
      return 0;
    if ( !constant_load(op->g, op->size, fn, cache, &v) )
      return 0;
    ea_t g = op->g;
    int size = op->size;
    op->make_number(v, size, g);
    DLOG(L_DEBUG, "ro-global: %a.%d -> 0x%llx", g, size, (unsigned long long)v);
    ++changed;
    return 0;
  }

  void apply_pending()
  {
    for ( const pending_t &p : pending )
    {
      int size = p.op->size;
      p.op->make_number(p.value, size);
      ++changed;
    }
    pending.clear();
  }
};

// A top-level `ldx seg, &global, dst` becomes `mov #value, dst`.
static bool fold_top_ldx(minsn_t *ins, const func_t *fn, slot_cache_t *cache)
{
  ea_t ea;
  uint64_t v;
  if ( !ldx_const_addr(ins, &ea) || ins->d.size <= 0
    || !constant_load(ea, ins->d.size, fn, cache, &v) )
    return false;
  ins->opcode = m_mov;
  ins->l.make_number(v, ins->d.size, ea);
  ins->r.erase();
  DLOG(L_DEBUG, "ro-global: ldx %a.%d -> 0x%llx", ea, ins->d.size, (unsigned long long)v);
  return true;
}

int fold_ro_global_loads(mba_t *mba)
{
  if ( mba == nullptr || !ro_global_enabled() )
    return 0;
  const func_t *fn = get_func(mba->entry_ea);
  if ( fn == nullptr )
    return 0;
  slot_cache_t cache;
  int total = 0;
  for ( int i = 0; i < mba->qty; ++i )
  {
    mblock_t *blk = mba->get_mblock(i);
    if ( blk == nullptr )
      continue;
    int changed = 0;
    for ( minsn_t *ins = blk->head; ins != nullptr; ins = ins->next )
    {
      if ( fold_top_ldx(ins, fn, &cache) )
        ++changed;
      RoGlobalVisitor v(fn, &cache);
      v.mba = mba;
      v.blk = blk;
      v.topins = ins;
      v.curins = ins;
      ins->for_all_ops(v);
      v.apply_pending();
      changed += v.changed;
    }
    if ( changed > 0 )
    {
      blk->mark_lists_dirty();
      total += changed;
    }
  }
  if ( total > 0 )
    DLOG(L_INFO, "ro-global: folded %d constant global load(s)", total);
  return total;
}

} // namespace unslop
