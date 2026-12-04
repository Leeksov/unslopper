// Frame-alias promotion. See frame_alias.h for the proof obligations.
#include "frame_alias.h"
#include "tbank_logic.h"
#include "unslop_log.h"

#include <algorithm>
#include <map>
#include <set>
#include <tuple>
#include <vector>

namespace unslop {
namespace {

thread_local int64_t g_exclude = INT64_MIN; // tracked by the caller

struct VarKey
{
  int kind = 0; // 1 = microregister, 2 = stack slot
  int64_t off = 0;
  int size = 0;
  bool operator<(const VarKey &o) const
  {
    return std::tie(kind, off, size) < std::tie(o.kind, o.off, o.size);
  }
  bool operator==(const VarKey &o) const
  {
    return kind == o.kind && off == o.off && size == o.size;
  }
};

bool var_of(const mop_t &m, VarKey *k)
{
  if (m.t == mop_r) { *k = {1, int64_t(m.r), m.size}; return true; }
  if (m.t == mop_S && m.s != nullptr) { *k = {2, int64_t(m.s->off), m.size}; return true; }
  return false;
}

bool overlaps(const VarKey &a, const VarKey &b)
{
  return a.kind == b.kind && a.off < b.off + b.size && b.off < a.off + a.size;
}

enum Role { R_VALUE, R_CMP, R_STX_ADDR, R_LDX_ADDR, R_DEF, R_ALIAS_SRC };

struct Use
{
  int blk = -1, idx = -1;
  minsn_t *top = nullptr;     // top-level instruction
  minsn_t *ldx = nullptr;     // nested ldx (when holder != nullptr)
  mop_t *holder = nullptr;    // operand that holds a nested ldx
  bool store = false;         // top-level stx
  bool copy = false;          // `mov %A, R` (coverage only, never rewritten)
  int size = 0;               // access width
};

struct Copy
{
  int blk = -1, idx = -1;
  minsn_t *ins = nullptr;
  mreg_t reg = mr_none;
};

struct Cand
{
  VarKey var;
  bool ok = true;             // structurally confined pointer variable
  bool promote = false;       // confined and every use covered by a def
  const char *why = "";      // first disqualification (diagnostics)
  ea_t why_ea = BADADDR;
  int64_t target = 0;         // S of `mov &S, A`
  bool target_set = false;
  std::vector<int64_t> all_targets;      // every alias source offset
  std::vector<std::pair<int, int>> defs; // (block, top-level index)
  std::vector<Use> uses;
  std::vector<Copy> copies;   // register copies of the pointer variable
  std::vector<Use> reg_uses;  // accesses through such a register copy
};

struct Analysis
{
  mba_t *mba = nullptr;
  std::map<VarKey, Cand> cands;
  std::vector<int64_t> escapes;       // offsets of escaping &S
  std::vector<int64_t> addr_taken;    // every &S offset seen in any role
  std::set<int64_t> boundaries;       // referenced stack offsets (object starts)
  std::multimap<VarKey, int64_t> alias_src; // candidate -> target offsets
  bool unsupported = false;
  mreg_t sp = mr_none;

  std::vector<int64_t> escaping() const
  {
    std::vector<int64_t> e;
    for (int64_t x : escapes)
      if (x != g_exclude) e.push_back(x);
    for (auto &kv : cands)
      if (!kv.second.ok)
        for (int64_t t : kv.second.all_targets)
          if (t != g_exclude) e.push_back(t);
    return e;
  }
  std::vector<tbank::Interval> intervals(mba_t *m) const
  {
    int64_t frame_end = int64_t(m->inargoff) - m->shadow_args;
    return tbank::escape_intervals(escaping(), boundaries, frame_end);
  }

  Cand *cand_overlapping(const VarKey &k, bool *exact)
  {
    for (auto &kv : cands)
      if (overlaps(kv.first, k))
      {
        *exact = kv.first == k;
        return &kv.second;
      }
    return nullptr;
  }

  void scan_mop(mop_t *m, Role role, int access, int b, int idx, minsn_t *top,
                minsn_t *owner)
  {
    switch (m->t)
    {
    case mop_a:
      if (m->a != nullptr && m->a->t == mop_S && m->a->s != nullptr)
      {
        int64_t off = m->a->s->off;
        // Comparisons and `&S - n` allocations expose no memory of S.
        if (role != R_CMP) addr_taken.push_back(off);
        boundaries.insert(off);
        // Direct addressing (`stx x, sel, &S`) and address comparisons do not
        // let the address flow anywhere. Alias sources are decided later.
        if (role != R_CMP && role != R_STX_ADDR && role != R_LDX_ADDR
          && role != R_ALIAS_SRC)
          escapes.push_back(off);
      }
      else if (m->a != nullptr && m->a->t == mop_r)
        mark_unsupported("register_address", top); // address of a register
      break;
    case mop_r:
      if (sp != mr_none && m->r <= sp && sp < m->r + m->size && role != R_DEF)
        mark_unsupported("stack_pointer", top); // raw stack pointer arithmetic
      [[fallthrough]];
    case mop_S:
    {
      VarKey k;
      if (!var_of(*m, &k)) break;
      if (k.kind == 2) boundaries.insert(k.off);
      bool exact = false;
      Cand *c = cand_overlapping(k, &exact);
      if (c == nullptr) break;
      if (exact && (role == R_STX_ADDR || role == R_LDX_ADDR) && access > 0)
      {
        Use u;
        u.blk = b; u.idx = idx; u.top = top; u.size = access;
        u.store = role == R_STX_ADDR;
        if (owner != top) { u.ldx = owner; } // nested ldx, holder set by caller
        c->uses.push_back(u);
      }
      else if (exact && role == R_DEF && top->opcode == m_mov
        && top->l.t == mop_a && top->l.a != nullptr && top->l.a->t == mop_S)
      {
        int64_t s = top->l.a->s->off;
        c->all_targets.push_back(s);
        if (c->target_set && c->target != s) { c->ok = false; c->why = "targets"; }
        c->target = s;
        c->target_set = true;
        c->defs.push_back({b, idx});
      }
      else if (exact && role == R_VALUE && owner == top && top->opcode == m_mov
        && m == &top->l && top->d.t == mop_r && top->d.size == 8)
      {
        Copy cp;
        cp.blk = b; cp.idx = idx; cp.ins = top; cp.reg = top->d.r;
        c->copies.push_back(cp);
        Use u;
        u.blk = b; u.idx = idx; u.top = top; u.copy = true;
        c->uses.push_back(u);
      }
      else
        { c->ok = false; c->why = "other_use"; c->why_ea = top->ea; } // any other read/write
      break;
    }
    case mop_d:
      if (m->d != nullptr) scan_insn(m->d, m, b, idx, top);
      break;
    case mop_f:
      if (m->f != nullptr)
        for (auto &arg : m->f->args)
          scan_mop(&arg, R_VALUE, 0, b, idx, top, owner);
      break;
    case mop_p:
      if (m->pair != nullptr)
      {
        scan_mop(&m->pair->lop, role == R_DEF ? R_DEF : R_VALUE, 0, b, idx, top, owner);
        scan_mop(&m->pair->hop, role == R_DEF ? R_DEF : R_VALUE, 0, b, idx, top, owner);
      }
      break;
    case mop_sc:
    {
      // Register-only scattered values (e.g. a 16-byte struct return in
      // registers) cannot touch the frame; stack pieces are not modelled.
      struct StackPiece : public scif_visitor_t
      {
        bool stack = false;
        int idaapi visit_scif_mop(const mop_t &r, int) override
        {
          if (r.t != mop_r) stack = true;
          return 0;
        }
      } pieces;
      m->for_all_scattered_submops(pieces);
      if (pieces.stack) mark_unsupported("scattered", top);
      break;
    }
    default:
      break;
    }
  }

  void mark_unsupported(const char *why, const minsn_t *top)
  {
    if (!unsupported)
      DLOG(L_DEBUG, "frame-alias: unsupported operand (%s) at %a", why, top->ea);
    unsupported = true;
  }

  // `holder` is the operand containing `ins` (nullptr for a top-level insn).
  void scan_insn(minsn_t *ins, mop_t *holder, int b, int idx, minsn_t *top)
  {
    mcode_t op = ins->opcode;
    bool cmp = is_mcode_jcond(op) || is_mcode_set(op);
    std::vector<std::pair<Cand *, size_t>> marks;
    for (auto &kv : cands) marks.push_back({&kv.second, kv.second.uses.size()});
    if (op == m_stx)
    {
      scan_mop(&ins->l, R_VALUE, 0, b, idx, top, ins);
      scan_mop(&ins->r, R_VALUE, 0, b, idx, top, ins);
      scan_mop(&ins->d, holder == nullptr ? R_STX_ADDR : R_VALUE, ins->l.size, b, idx, top, ins);
    }
    else if (op == m_ldx)
    {
      scan_mop(&ins->l, R_VALUE, 0, b, idx, top, ins);
      int width = holder != nullptr ? holder->size : ins->d.size;
      scan_mop(&ins->r, R_LDX_ADDR, width, b, idx, top, ins);
      if (holder == nullptr) scan_mop(&ins->d, R_DEF, 0, b, idx, top, ins);
    }
    else
    {
      Role lr = cmp ? R_CMP : R_VALUE;
      if (holder == nullptr && op == m_mov && ins->l.t == mop_a)
      {
        VarKey dk;
        if (var_of(ins->d, &dk) && cands.count(dk)) lr = R_ALIAS_SRC;
      }
      // `&S - n`: a dynamic stack allocation below S (Swift alloca). The
      // result addresses memory below the frame object, not S itself.
      if (op == m_sub && ins->l.t == mop_a && ins->l.a != nullptr && ins->l.a->t == mop_S)
        lr = R_CMP;
      scan_mop(&ins->l, lr, 0, b, idx, top, ins);
      scan_mop(&ins->r, cmp ? R_CMP : R_VALUE, 0, b, idx, top, ins);
      if (ins->d.t != mop_b && ins->d.t != mop_z)
        scan_mop(&ins->d, holder == nullptr ? R_DEF : R_VALUE, 0, b, idx, top, ins);
    }
    // Attach the holder to nested-ldx uses recorded by this instruction.
    if (holder != nullptr && op == m_ldx)
      for (auto &mk : marks)
        for (size_t i = mk.second; i < mk.first->uses.size(); ++i)
          if (mk.first->uses[i].ldx == ins) mk.first->uses[i].holder = holder;
  }
};

mreg_t stack_pointer_mreg()
{
  static mreg_t sp = mr_none;
  static bool init = false;
  if (!init)
  {
    init = true;
    int r = str2reg("SP");
    if (r < 0) r = str2reg("sp");
    if (r < 0) r = str2reg("rsp");
    if (r >= 0) sp = reg2mreg(r);
  }
  return sp;
}

// Occurrences of microregister `r` (8 bytes) inside one instruction tree.
struct RegOcc
{
  bool access = false;        // exact address operand of stx/ldx
  bool store = false;
  int size = 0;
  minsn_t *ldx = nullptr;     // nested ldx
  mop_t *holder = nullptr;
};
void reg_occ_mop(mop_t *m, mreg_t r, Role role, int access, minsn_t *owner, minsn_t *top,
                 std::vector<RegOcc> &out);
void reg_occ_insn(minsn_t *ins, mop_t *holder, mreg_t r, minsn_t *top, std::vector<RegOcc> &out)
{
  size_t first = out.size();
  if (ins->opcode == m_stx)
  {
    reg_occ_mop(&ins->l, r, R_VALUE, 0, ins, top, out);
    reg_occ_mop(&ins->r, r, R_VALUE, 0, ins, top, out);
    reg_occ_mop(&ins->d, r, holder == nullptr ? R_STX_ADDR : R_VALUE, ins->l.size, ins, top, out);
  }
  else if (ins->opcode == m_ldx)
  {
    reg_occ_mop(&ins->l, r, R_VALUE, 0, ins, top, out);
    reg_occ_mop(&ins->r, r, R_LDX_ADDR, holder != nullptr ? holder->size : ins->d.size, ins, top, out);
    if (holder != nullptr) reg_occ_mop(&ins->d, r, R_VALUE, 0, ins, top, out);
  }
  else
  {
    reg_occ_mop(&ins->l, r, R_VALUE, 0, ins, top, out);
    reg_occ_mop(&ins->r, r, R_VALUE, 0, ins, top, out);
    if (ins->d.t != mop_b && ins->d.t != mop_z)
      reg_occ_mop(&ins->d, r, holder == nullptr ? R_DEF : R_VALUE, 0, ins, top, out);
  }
  if (holder != nullptr && ins->opcode == m_ldx)
    for (size_t i = first; i < out.size(); ++i)
      if (out[i].ldx == ins) out[i].holder = holder;
}
void reg_occ_mop(mop_t *m, mreg_t r, Role role, int access, minsn_t *owner, minsn_t *top,
                 std::vector<RegOcc> &out)
{
  switch (m->t)
  {
  case mop_r:
    if (m->r < r + 8 && r < m->r + m->size && role != R_DEF)
    {
      RegOcc o;
      if (m->r == r && m->size == 8 && (role == R_STX_ADDR || role == R_LDX_ADDR) && access > 0)
      {
        o.access = true;
        o.store = role == R_STX_ADDR;
        o.size = access;
        if (owner != top) o.ldx = owner;
      }
      out.push_back(o);
    }
    break;
  case mop_d:
    if (m->d) reg_occ_insn(m->d, m, r, top, out);
    break;
  case mop_f:
    if (m->f) for (auto &a : m->f->args) reg_occ_mop(&a, r, R_VALUE, 0, owner, top, out);
    break;
  case mop_p:
    if (m->pair)
    {
      reg_occ_mop(&m->pair->lop, r, R_VALUE, 0, owner, top, out);
      reg_occ_mop(&m->pair->hop, r, R_VALUE, 0, owner, top, out);
    }
    break;
  case mop_a:
    if (m->a && m->a->t == mop_r) out.push_back(RegOcc{});
    break;
  default:
    break;
  }
}

bool defines_reg(mblock_t *blk, minsn_t *i, mreg_t r)
{
  return blk->build_def_list(*i, MAY_ACCESS | FULL_XDSU).has_any(r, 8);
}

// Forward from a copy: every use of the register before its redefinition
// must be a plain access. Returns false when the pointer may escape.
bool copy_is_confined(mba_t *mba, const Copy &cp, std::vector<Use> *uses)
{
  std::set<int> seen;
  std::vector<std::pair<int, minsn_t *>> work{{cp.blk, cp.ins->next}};
  int budget = 64;
  while (!work.empty())
  {
    auto [b, start] = work.back();
    work.pop_back();
    mblock_t *blk = mba->get_mblock(b);
    int idx = 0;
    minsn_t *i = blk->head;
    for (; i != nullptr && i != start; i = i->next) ++idx;
    bool killed = false;
    for (; i != nullptr; i = i->next, ++idx)
    {
      std::vector<RegOcc> occ;
      reg_occ_insn(i, nullptr, cp.reg, i, occ);
      for (auto &o : occ)
      {
        if (!o.access) return false;
        Use u;
        u.blk = b; u.idx = idx; u.top = i; u.size = o.size; u.store = o.store;
        u.ldx = o.ldx; u.holder = o.holder;
        uses->push_back(u);
      }
      if (defines_reg(blk, i, cp.reg)) { killed = true; break; }
    }
    if (killed) continue;
    for (int j = 0; j < blk->nsucc(); ++j)
    {
      int s = blk->succ(j);
      if (seen.insert(s).second)
      {
        if (--budget < 0) return false;
        work.push_back({s, mba->get_mblock(s)->head});
      }
    }
  }
  return true;
}

// Backward from an access through register r: every reaching definition
// must be one of `copies` (copies of a promotable pointer variable).
bool reaching_defs_are_copies(mba_t *mba, const Use &u, mreg_t r, const std::set<minsn_t *> &copies)
{
  std::set<int> seen;
  std::vector<std::pair<int, minsn_t *>> work; // (block, last insn to inspect)
  work.push_back({u.blk, u.top->prev});
  int budget = 64;
  while (!work.empty())
  {
    auto [b, from] = work.back();
    work.pop_back();
    mblock_t *blk = mba->get_mblock(b);
    bool found = false;
    for (minsn_t *i = from; i != nullptr; i = i->prev)
      if (defines_reg(blk, i, r))
      {
        if (!copies.count(i)) return false;
        found = true;
        break;
      }
    if (found) continue;
    if (b == 0 || blk->npred() == 0) return false; // reaches the entry undefined
    for (int j = 0; j < blk->npred(); ++j)
    {
      int p = blk->pred(j);
      if (seen.insert(p).second)
      {
        if (--budget < 0) return false;
        work.push_back({p, mba->get_mblock(p)->tail});
      }
    }
  }
  return true;
}

bool analyse(mba_t *mba, Analysis *an)
{
  an->mba = mba;
  an->sp = stack_pointer_mreg();
  // Phase 1: candidate pointer variables, i.e. targets of `mov &S, A`.
  for (int b = 0; b < mba->qty; ++b)
    for (minsn_t *i = mba->get_mblock(b)->head; i != nullptr; i = i->next)
    {
      VarKey k;
      if (i->opcode == m_mov && i->l.t == mop_a && i->l.a != nullptr
        && i->l.a->t == mop_S && i->d.size == 8 && var_of(i->d, &k))
        an->cands[k].var = k;
    }
  // Phase 2 (also run without candidates: it computes the escapes): classify every occurrence.
  for (int b = 0; b < mba->qty; ++b)
  {
    mblock_t *blk = mba->get_mblock(b);
    int idx = 0;
    for (minsn_t *i = blk->head; i != nullptr; i = i->next, ++idx)
    {
      an->scan_insn(i, nullptr, b, idx, i);
      // A register pointer must not be spoiled by anything else (calls...).
      for (auto &kv : an->cands)
      {
        Cand &c = kv.second;
        if (c.var.kind != 1 || !c.ok) continue;
        bool is_def = i->opcode == m_mov && i->l.t == mop_a && i->d.t == mop_r
                   && i->d.r == mreg_t(c.var.off) && i->d.size == c.var.size;
        if (is_def) continue;
        mlist_t defs = blk->build_def_list(*i, MAY_ACCESS | FULL_XDSU);
        if (defs.has_any(mreg_t(c.var.off), c.var.size)) { c.ok = false; c.why = "spoiled"; }
      }
    }
  }
  if (an->unsupported) return false;
  for (auto &kv : an->cands)
  {
    Cand &c = kv.second;
    if (!c.ok) continue;
    for (const Copy &cp : c.copies)
      if (!copy_is_confined(mba, cp, &c.reg_uses))
      {
        c.ok = false;
        c.why = "copy_escape";
        c.why_ea = cp.ins->ea;
        break;
      }
  }
  // Phase 3: fixpoint over escapes, aliasing and def coverage.
  std::vector<std::vector<int>> succ(mba->qty);
  for (int b = 0; b < mba->qty; ++b)
  {
    mblock_t *blk = mba->get_mblock(b);
    for (int j = 0; j < blk->nsucc(); ++j) succ[b].push_back(blk->succ(j));
  }
  // `ok` = confined: the address only flows into this variable, whose
  // every use is a plain access, so the target does not escape. Escapes are
  // the targets of non-confined candidates plus every other &S flow.
  for (bool changed = true; changed;)
  {
    changed = false;
    auto ivls = an->intervals(mba);
    for (auto &kv : an->cands)
    {
      Cand &c = kv.second;
      if (!c.ok) continue;
      bool bad = !c.target_set || c.defs.empty();
      if (!bad && c.var.kind == 2)
      {
        if (tbank::slot_in_intervals(c.var.off, c.var.size, ivls)
          || c.var.off + c.var.size > int64_t(mba->inargoff) - mba->shadow_args)
          bad = true;
        for (int64_t a : an->addr_taken)
          if (a >= c.var.off && a < c.var.off + c.var.size) bad = true;
      }
      if (bad) { c.ok = false; c.why = "aliased"; changed = true; }
    }
  }
  // Promotion additionally needs every use covered by a definition.
  for (auto &kv : an->cands)
  {
    Cand &c = kv.second;
    c.promote = c.ok;
    if (!c.ok) continue;
    std::set<int> def_blocks;
    for (auto &d : c.defs) def_blocks.insert(d.first);
    auto unc = tbank::uncovered_at_entry(succ, def_blocks, 0);
    for (const Use &u : c.uses)
    {
      if (!unc[u.blk]) continue;
      bool local = false;
      for (auto &d : c.defs)
        if (d.first == u.blk && d.second < u.idx) local = true;
      if (!local) { c.promote = false; break; }
    }
  }
  return true;
}

int64_t compute_min_escape(const Analysis &an)
{
  int64_t m = -1;
  auto note = [&](int64_t off) { if (m < 0 || off < m) m = off; };
  for (int64_t e : an.escapes) note(e);
  for (auto &kv : an.cands)
    if (!kv.second.ok)
      for (int64_t t : kv.second.all_targets) note(t);
  return m;
}

} // namespace

int promote_frame_aliases(mba_t *mba, bool apply, FrameAliasReport *report)
{
  FrameAliasReport local;
  FrameAliasReport &r = report != nullptr ? *report : local;
  r = FrameAliasReport{};
  if (mba == nullptr) return 0;
  Analysis an;
  if (!analyse(mba, &an))
  {
    // Unsupported operands: every slot is treated as aliased.
    r.min_escape = 0;
    r.escape_ivls.push_back({INT64_MIN / 2, INT64_MAX / 2});
    return 0;
  }
  r.candidates = int(an.cands.size());
  r.min_escape = compute_min_escape(an);
  for (auto &iv : an.intervals(mba)) r.escape_ivls.push_back({iv.lo, iv.hi});
  for (auto &kv : an.cands)
    if (kv.second.ok && !(apply && kv.second.promote) && kv.second.target != g_exclude)
    {
      int width = 0;
      for (auto &u : kv.second.uses) width = std::max(width, u.size);
      for (auto &u : kv.second.reg_uses) width = std::max(width, u.size);
      if (width > 0) r.confined.push_back({kv.second.target, width});
    }
  if (log_enabled(L_DEBUG))
  {
    for (auto &kv : an.cands)
      DLOG(L_DEBUG, "frame-alias: cand kind=%d off=0x%llx confined=%d promote=%d target=0x%llx defs=%d uses=%d why=%s@%a",
           kv.first.kind, (unsigned long long)kv.first.off, kv.second.ok ? 1 : 0, kv.second.promote ? 1 : 0,
           (unsigned long long)kv.second.target, int(kv.second.defs.size()),
           int(kv.second.uses.size()), kv.second.why, kv.second.why_ea);
    for (int64_t e : an.escapes)
      DLOG(L_DEBUG, "frame-alias: escape 0x%llx", (unsigned long long)e);
    for (auto &iv : r.escape_ivls)
      DLOG(L_DEBUG, "frame-alias: escape interval [0x%llx,0x%llx)",
           (unsigned long long)iv.first, (unsigned long long)iv.second);
  }
  if (!apply) return 0;
  std::set<int> dirty;
  for (auto &kv : an.cands)
  {
    Cand &c = kv.second;
    if (!c.promote) continue;
    ++r.promoted_vars;
    if (c.var.kind == 2) r.promoted_slots.push_back({c.var.off, c.var.size});
    std::set<minsn_t *> copy_set;
    for (auto &cp : c.copies) copy_set.insert(cp.ins);
    std::vector<Use> todo;
    for (Use &u : c.uses)
      if (!u.copy) todo.push_back(u);
    std::set<std::pair<minsn_t *, mop_t *>> queued;
    for (Use &u : c.reg_uses)
    {
      if (!queued.insert({u.top, u.holder}).second) continue;
      // Each access must see only copies of this pointer on every path.
      for (auto &cp : c.copies)
        if (reaching_defs_are_copies(mba, u, cp.reg, copy_set)) { todo.push_back(u); break; }
    }
    for (Use &u : todo)
    {
      mop_t slot;
      slot.make_stkvar(mba, sval_t(c.target));
      slot.size = u.size;
      if (u.holder != nullptr)
      {
        *u.holder = slot;
      }
      else if (u.store && u.top->opcode == m_stx)
      {
        u.top->opcode = m_mov;
        u.top->r.erase();
        u.top->d = slot;
      }
      else if (!u.store && u.top->opcode == m_ldx && u.ldx == nullptr)
      {
        u.top->opcode = m_mov;
        u.top->l = slot;
        u.top->r.erase();
      }
      else
        continue;
      ++r.rewritten;
      dirty.insert(u.blk);
    }
  }
  for (int b : dirty) mba->get_mblock(b)->mark_lists_dirty();
  if (r.rewritten > 0)
  {
    mba->mark_chains_dirty();
    DLOG(L_INFO, "frame-alias: %d/%d pointer variable(s) proven, %d access(es) promoted",
         r.promoted_vars, r.candidates, r.rewritten);
  }
  return r.rewritten;
}


namespace {
bool has_call(const mop_t &m);
bool has_call(const minsn_t &i)
{
  return i.opcode == m_call || i.opcode == m_icall || has_call(i.l) || has_call(i.r)
      || has_call(i.d);
}
bool has_call(const mop_t &m)
{
  if (m.t == mop_d && m.d) return has_call(*m.d);
  return m.t == mop_f;
}

struct Range { int64_t lo, hi; };

// Collect every stack location read by an operand tree. Address-of a slot
// outside a comparison counts as a read (it may be dereferenced later).
void reads_of(const mop_t &m, bool cmp, std::vector<Range> &out, bool *opaque)
{
  switch (m.t)
  {
  case mop_S:
    if (m.s) out.push_back({int64_t(m.s->off), int64_t(m.s->off) + m.size});
    break;
  case mop_a:
    if (m.a && m.a->t == mop_S && m.a->s && !cmp)
      out.push_back({int64_t(m.a->s->off), int64_t(m.a->s->off) + 1});
    break;
  case mop_d:
    if (m.d)
    {
      bool c = is_mcode_jcond(m.d->opcode) || is_mcode_set(m.d->opcode);
      reads_of(m.d->l, c, out, opaque);
      reads_of(m.d->r, c, out, opaque);
      reads_of(m.d->d, false, out, opaque);
    }
    break;
  case mop_f:
    if (m.f) for (auto &a : m.f->args) reads_of(a, false, out, opaque);
    break;
  case mop_p:
    if (m.pair)
    {
      reads_of(m.pair->lop, false, out, opaque);
      reads_of(m.pair->hop, false, out, opaque);
    }
    break;
  case mop_sc:
    *opaque = true;
    break;
  default:
    break;
  }
}
} // namespace

int drop_dead_frame_stores(mba_t *mba, const std::vector<std::pair<int64_t, int>> &scaffold)
{
  if (mba == nullptr) return 0;
  FrameAliasReport facts = frame_alias_facts(mba);
  std::vector<bool> reach(mba->qty, false);
  std::vector<int> work{0};
  reach[0] = true;
  while (!work.empty())
  {
    int b = work.back();
    work.pop_back();
    mblock_t *blk = mba->get_mblock(b);
    for (int j = 0; j < blk->nsucc(); ++j)
    {
      int s = blk->succ(j);
      if (s >= 0 && s < mba->qty && !reach[s]) { reach[s] = true; work.push_back(s); }
    }
  }
  std::vector<tbank::Interval> ivls;
  for (auto &iv : facts.escape_ivls) ivls.push_back({iv.first, iv.second});
  auto protected_slot = [&](int64_t lo, int64_t hi) {
    bool is_scaffold = false;
    for (auto &sc : scaffold)
      if (lo >= sc.first && hi <= sc.first + sc.second) is_scaffold = true;
    if (is_scaffold ? tbank::slot_in_intervals(lo, int(hi - lo), ivls)
                    : tbank::slot_may_alias(lo, int(hi - lo), facts.min_escape))
      return true;
    if (hi > int64_t(mba->inargoff) - mba->shadow_args) return true;
    for (auto &c : facts.confined)
      if (lo < c.first + c.second && c.first < hi) return true;
    return false;
  };
  int removed = 0;
  for (int round = 0; round < 4; ++round)
  {
    std::vector<Range> reads;
    bool opaque = false;
    for (int b = 0; b < mba->qty && !opaque; ++b)
    {
      if (!reach[b]) continue;
      for (minsn_t *i = mba->get_mblock(b)->head; i; i = i->next)
      {
        if (i->opcode == m_nop) continue;
        if (i->opcode == m_ext) { opaque = true; break; }
        bool c = is_mcode_jcond(i->opcode) || is_mcode_set(i->opcode);
        reads_of(i->l, c, reads, &opaque);
        reads_of(i->r, c, reads, &opaque);
        // A direct destination is a write; stx's d is an address (a read).
        if (i->opcode == m_stx || i->d.t != mop_S) reads_of(i->d, false, reads, &opaque);
      }
    }
    if (opaque) return removed;
    int now = 0;
    for (int b = 0; b < mba->qty; ++b)
    {
      if (!reach[b]) continue;
      mblock_t *blk = mba->get_mblock(b);
      bool touched = false;
      for (minsn_t *i = blk->head; i; i = i->next)
      {
        if (i->opcode == m_nop || i->opcode == m_stx || i->d.t != mop_S || i->d.s == nullptr
          || has_call(*i) || i->opcode == m_ext)
          continue;
        int64_t lo = i->d.s->off, hi = lo + i->d.size;
        if (protected_slot(lo, hi)) continue;
        bool live = false;
        for (auto &r : reads)
          if (r.lo < hi && lo < r.hi) { live = true; break; }
        if (live) continue;
        blk->make_nop(i);
        touched = true;
        ++now;
      }
      if (touched) blk->mark_lists_dirty();
    }
    removed += now;
    if (now == 0) break;
  }
  if (removed > 0)
  {
    mba->mark_chains_dirty();
    DLOG(L_INFO, "frame-alias: removed %d dead frame store(s)", removed);
  }
  return removed;
}

FrameAliasReport frame_alias_facts(mba_t *mba, int64_t tracked)
{
  FrameAliasReport r;
  g_exclude = tracked;
  promote_frame_aliases(mba, false, &r);
  g_exclude = INT64_MIN;
  return r;
}

} // namespace unslop
