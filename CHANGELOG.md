# Changelog

Changes in this fork, on top of upstream GDATAAdvancedAnalytics/de4dotEx.

## [3.10.2-loxyB4A] - 2026-09-21

### Changed
- Version bump only; no functional change since 3.10.1-loxyB4A.
- The CflowConstantsInliner exception-handler fix from this fork has been submitted upstream
  (GDATAAdvancedAnalytics/de4dotEx PR #41). If it is merged, drop the local commit on the next rebase.

## [3.10.1-loxyB4A] - 2026-09-21

Rebased onto upstream 3.10.0. Upstream's 3.9.0/3.10.0 .NET Reactor work (CoreCLR string-resource
decryption, MethodsDecrypter mode 0 / 7.5.0.0, newer cflow) supersedes this fork's earlier
split-keystream decrypter, which has been dropped. What remains are the fixes upstream does not have,
all scoped to the `dr4` (.NET Reactor 4.x) deobfuscator.

### Fixed
- **CflowConstantsInliner no longer corrupts exception handlers / branch targets.**
  `InlineAllConstants` replaced whole `Instruction` objects (`instrs[i] = Instruction.CreateLdcI4(...)`).
  When the original `ldsfld`/`ldfld` was an exception-handler boundary (`HandlerEnd`) or branch target,
  that reference was left pointing at a detached instruction and `InstructionListParser` threw
  `KeyNotFoundException`, aborting deobfuscation of the whole assembly. The constant is now written in
  place (`OpCode`/`Operand`), preserving instruction identity.
- **Decoy key arrays no longer break key/IV lookup.**
  Key/IV extraction took the *first* `newarr 32` / `newarr 16` in the decrypter method. Newer builds
  place decoy RVA-initialized arrays (`dup; ldtoken; call InitializeArray` feeding a `List<byte>`) ahead
  of the real element-by-element key. Key and IV are now taken from the first `newarr` of the right size
  that fully resolves, with a local-tracking literal scan as fallback. Applied to the V1/V2 path and to
  the V4/V5 decrypters.
- **Methods-data header re-sync.**
  The methods decrypter skips leading header ints by counting `BinaryReader` pop calls in the decrypter.
  When those `ReadInt32` calls are hidden behind proxy wrappers the count is too low, so the method count
  was read as the patch count, garbage was patched into the image, and the parse died with
  `DataReaderException: Invalid argument value`. For the DNR 4.0+ (non-jitter) layout the parser now
  verifies that the header it read yields an entry list consuming the data exactly to its end, and if not,
  searches for the header size that does. Runs only when the normal parse fails, so upstream's
  `popCallsCount == 1` and `mode == 0` CoreCLR paths are untouched.

### Added
- **Opaque-predicate folding for key extraction.** Where a key is guarded by boolean-decrypter predicates
  and by parameterless "always returns a constant" methods that Reactor's cflow does not fold, a stronger
  per-method pass (`DeepDeobfuscateMethod`) folds those predicates — recursively cleaning and emulating
  each callee — so the branches collapse and the key becomes readable. The boolean decrypter/inliner is
  initialized before string decryption so it is available at that point. Plumbed to the V4/V5 decrypters
  via `StringDecrypter.DeepDeobfuscator` → `EncryptedResource.DeepDeobfuscator`; unset elsewhere, so
  other obfuscators are unaffected.
- **Never-written-field opaque-predicate folding and removal** (`--dr4-fold-predicates`, default on).
  Reactor injects, per class, a self-typed static field plus a `static bool M() => field == null;`
  predicate threaded through control flow. The field is written only by anti-tamper init that de4dot
  removes, so afterwards it is never written and the predicate is a permanent constant. The pass computes
  the never-written static fields, folds those predicates to their constant (cflow then collapses the
  fake branches), and removes the dead predicate methods and state fields — only when non-public,
  provably constant, and unreferenced anywhere. Disable with `--dr4-fold-predicates false`.

### Validated
- 55 .NET Reactor protected assemblies.
- Upstream 3.10.0 for comparison: fails two of them (one with a key failure and a crash, one
  with a key failure). Both pass here.
