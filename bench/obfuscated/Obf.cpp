// Out-of-tree LLVM-18 obfuscation pass plugin for maid's obfuscation bench.
// Transforms (each gated by an env var, read once):
//   MAID_OBF_SUBST   instruction substitution / linear MBA on integer add/sub/and/or/xor
//   MAID_OBF_BOGUS   bogus control flow guarded by an opaque-always-true predicate
//   MAID_OBF_FLATTEN control-flow flattening (switch dispatcher over the blocks)
// MAID_OBF_SEED seeds the (deterministic) randomness. Correctness is preserved: the bogus
// side of every opaque branch is never taken, and flattening demotes SSA to stack first.
#include "llvm/IR/PassManager.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/Instructions.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"
#include "llvm/Transforms/Utils/Local.h"
#include <cstdlib>
#include <random>
#include <vector>

using namespace llvm;

namespace {

static uint64_t g_seed() {
  const char *s = getenv("MAID_OBF_SEED");
  return s ? strtoull(s, nullptr, 10) : 0x9e3779b97f4a7c15ULL;
}
static bool on(const char *k) { const char *v = getenv(k); return v && v[0] == '1'; }

// A volatile global whose value the optimizer cannot know: the basis for opaque predicates.
static GlobalVariable *opaqueGlobal(Module &M) {
  static const char *NM = "__maid_obf_x";
  if (auto *g = M.getGlobalVariable(NM)) return g;
  Type *i32 = Type::getInt32Ty(M.getContext());
  auto *g = new GlobalVariable(M, i32, false, GlobalValue::InternalLinkage,
                               ConstantInt::get(i32, 0), NM);
  return g;
}

// Returns an i1 that is always true but opaque: ((x*(x+1)) & 1) == 0, x loaded volatile.
static Value *opaqueTrue(IRBuilder<> &B, Module &M) {
  Type *i32 = Type::getInt32Ty(M.getContext());
  Value *x = B.CreateLoad(i32, opaqueGlobal(M), true, "ox");
  Value *x1 = B.CreateAdd(x, ConstantInt::get(i32, 1));
  Value *p = B.CreateMul(x, x1);
  Value *lo = B.CreateAnd(p, ConstantInt::get(i32, 1));
  return B.CreateICmpEQ(lo, ConstantInt::get(i32, 0), "opq");
}

// ---- instruction substitution (linear MBA) --------------------------------
static bool substitute(Function &F, std::mt19937_64 &rng) {
  bool changed = false;
  std::vector<BinaryOperator *> work;
  for (auto &BB : F)
    for (auto &I : BB)
      if (auto *bo = dyn_cast<BinaryOperator>(&I))
        if (bo->getType()->isIntegerTy() && bo->getType()->getIntegerBitWidth() >= 8)
          work.push_back(bo);
  for (auto *bo : work) {
    IRBuilder<> B(bo);
    Value *a = bo->getOperand(0), *b = bo->getOperand(1), *r = nullptr;
    Type *T = bo->getType();
    switch (bo->getOpcode()) {
    case Instruction::Add: // a+b = (a^b) + 2*(a&b)
      r = B.CreateAdd(B.CreateXor(a, b), B.CreateShl(B.CreateAnd(a, b), ConstantInt::get(T, 1)));
      break;
    case Instruction::Sub: // a-b = (a^b) - 2*(~a & b)
      r = B.CreateSub(B.CreateXor(a, b),
                      B.CreateShl(B.CreateAnd(B.CreateNot(a), b), ConstantInt::get(T, 1)));
      break;
    case Instruction::And: // a&b = (~a | b) - ~a
      r = B.CreateSub(B.CreateOr(B.CreateNot(a), b), B.CreateNot(a));
      break;
    case Instruction::Or: // a|b = (a^b) + (a&b)
      r = B.CreateAdd(B.CreateXor(a, b), B.CreateAnd(a, b));
      break;
    case Instruction::Xor: // a^b = (a|b) - (a&b)
      r = B.CreateSub(B.CreateOr(a, b), B.CreateAnd(a, b));
      break;
    default:
      break;
    }
    if (r) { bo->replaceAllUsesWith(r); bo->eraseFromParent(); changed = true; }
  }
  return changed;
}

// ---- bogus control flow ---------------------------------------------------
static bool bogus(Function &F, Module &M, std::mt19937_64 &rng) {
  std::vector<BasicBlock *> blocks;
  for (auto &BB : F)
    if (!BB.isEntryBlock() && !isa<LandingPadInst>(BB.getFirstNonPHI()))
      blocks.push_back(&BB);
  bool changed = false;
  for (auto *BB : blocks) {
    if (BB->getTerminator() == nullptr) continue;
    // Split off the body after the PHIs; guard it with an opaque-true predicate.
    Instruction *first = BB->getFirstNonPHI();
    if (!first || isa<SwitchInst>(first)) continue;
    BasicBlock *body = BB->splitBasicBlock(first, BB->getName() + ".body");
    // BB now ends in an unconditional branch to body. Replace with opaque branch.
    BB->getTerminator()->eraseFromParent();
    IRBuilder<> B(BB);
    Value *cond = opaqueTrue(B, M);
    // Bogus block: junk, then jump to body (never reached since cond is always true).
    BasicBlock *junk = BasicBlock::Create(F.getContext(), BB->getName() + ".bogus", &F, body);
    IRBuilder<> JB(junk);
    Type *i32 = Type::getInt32Ty(F.getContext());
    Value *j = JB.CreateLoad(i32, opaqueGlobal(M), true);
    j = JB.CreateMul(j, ConstantInt::get(i32, (int)(rng() | 1)));
    JB.CreateStore(j, opaqueGlobal(M), true);
    JB.CreateBr(body);
    B.CreateCondBr(cond, body, junk);
    changed = true;
  }
  return changed;
}

// ---- control-flow flattening ----------------------------------------------
static bool flatten(Function &F, Module &M, std::mt19937_64 &rng) {
  std::vector<BasicBlock *> orig;
  for (auto &BB : F) orig.push_back(&BB);
  if (orig.size() < 2) return false;
  for (auto *BB : orig)
    if (BB->isEHPad() || isa<InvokeInst>(BB->getTerminator())) return false;

  // Demote SSA so each block is self-contained through memory.
  std::vector<Instruction *> regs;
  std::vector<PHINode *> phis;
  for (auto *BB : orig) {
    for (auto &I : *BB) {
      if (auto *p = dyn_cast<PHINode>(&I)) { phis.push_back(p); continue; }
      if (I.isUsedOutsideOfBlock(BB) && !isa<AllocaInst>(&I)) regs.push_back(&I);
    }
  }
  for (auto *I : regs) DemoteRegToStack(*I, false, F.getEntryBlock().getTerminator());
  for (auto *p : phis) DemotePHIToStack(p, F.getEntryBlock().getTerminator());

  // Recollect blocks after demotion; split entry so it joins the switch.
  BasicBlock *entry = &F.getEntryBlock();
  if (auto *bi = dyn_cast<BranchInst>(entry->getTerminator()))
    if (bi->isConditional()) {
      BasicBlock *tail = entry->splitBasicBlock(bi->getIterator(), "entry.tail");
      (void)tail;
    }
  std::vector<BasicBlock *> body;
  for (auto &BB : F)
    if (&BB != entry) body.push_back(&BB);
  if (body.empty()) return false;

  Type *i32 = Type::getInt32Ty(F.getContext());
  IRBuilder<> EB(entry->getTerminator());
  AllocaInst *sw = EB.CreateAlloca(i32, nullptr, "swVar");
  // Assign each body block a distinct id.
  std::vector<uint32_t> ids;
  for (size_t i = 0; i < body.size(); i++) ids.push_back((uint32_t)rng());
  for (size_t i = 0; i < ids.size(); i++)
    for (size_t j = 0; j < i; j++)
      if (ids[i] == ids[j]) { ids[i]++; j = (size_t)-1; }

  BasicBlock *firstBody = entry->getSingleSuccessor();
  uint32_t firstId = 0;
  for (size_t i = 0; i < body.size(); i++) if (body[i] == firstBody) firstId = ids[i];
  EB.CreateStore(ConstantInt::get(i32, firstId), sw);

  // Dispatcher loop.
  BasicBlock *disp = BasicBlock::Create(F.getContext(), "dispatch", &F, firstBody);
  entry->getTerminator()->eraseFromParent();
  IRBuilder<> DB(entry);
  DB.CreateBr(disp);
  IRBuilder<> DIB(disp);
  Value *cur = DIB.CreateLoad(i32, sw, "cur");
  BasicBlock *deflt = BasicBlock::Create(F.getContext(), "dflt", &F);
  IRBuilder<> DFB(deflt);
  DFB.CreateBr(disp);
  SwitchInst *si = DIB.CreateSwitch(cur, deflt, body.size());
  for (size_t i = 0; i < body.size(); i++) si->addCase(cast<ConstantInt>(ConstantInt::get(i32, ids[i])), body[i]);

  auto idOf = [&](BasicBlock *b) -> uint32_t {
    for (size_t i = 0; i < body.size(); i++) if (body[i] == b) return ids[i];
    return 0;
  };
  // Rewrite terminators to set the next state and return to the dispatcher.
  for (auto *BB : body) {
    Instruction *t = BB->getTerminator();
    if (auto *bi = dyn_cast<BranchInst>(t)) {
      if (bi->isUnconditional()) {
        BasicBlock *d = bi->getSuccessor(0);
        IRBuilder<> B(bi);
        B.CreateStore(ConstantInt::get(i32, idOf(d)), sw);
        B.CreateBr(disp);
        bi->eraseFromParent();
      } else {
        BasicBlock *tb = bi->getSuccessor(0), *fb = bi->getSuccessor(1);
        IRBuilder<> B(bi);
        Value *nx = B.CreateSelect(bi->getCondition(), ConstantInt::get(i32, idOf(tb)),
                                   ConstantInt::get(i32, idOf(fb)));
        B.CreateStore(nx, sw);
        B.CreateBr(disp);
        bi->eraseFromParent();
      }
    }
    // return / unreachable / switch: leave as-is.
  }
  return true;
}

struct ObfPass : PassInfoMixin<ObfPass> {
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    std::mt19937_64 rng(g_seed());
    bool doSub = on("MAID_OBF_SUBST"), doBog = on("MAID_OBF_BOGUS"), doFlat = on("MAID_OBF_FLATTEN");
    for (auto &F : M) {
      if (F.isDeclaration() || F.getName().starts_with("__maid")) continue;
      std::mt19937_64 fr(g_seed() ^ std::hash<std::string>{}(F.getName().str()));
      if (doSub) substitute(F, fr);
      if (doBog) bogus(F, M, fr);
      if (doFlat) flatten(F, M, fr);
      if (doSub) substitute(F, fr); // catch MBA introduced by bogus/flatten
    }
    return PreservedAnalyses::none();
  }
  static bool isRequired() { return true; }
};

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "MaidObf", "0.1", [](PassBuilder &PB) {
            PB.registerOptimizerLastEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel) { MPM.addPass(ObfPass()); });
          }};
}
