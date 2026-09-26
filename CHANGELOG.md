# Changelog

This fork tracks upstream [GDATAAdvancedAnalytics/de4dotEx](https://github.com/GDATAAdvancedAnalytics/de4dotEx).

Fork releases use the upstream version they are based on plus a patch bump and the `-loxyB4A` tag, so
`3.10.2-loxyB4A` means "upstream 3.10.0 + this fork's changes". Sections below are split into **this
fork's changes** and, for context, **what upstream changed** in the releases we rebased onto.

---

## Why this fork over upstream

This fork is a **strict superset** of upstream 3.10.0: nothing upstream does is removed, disabled or
reimplemented, so anything that works upstream works here. The differences are a small set of targeted changes to the
`dr4` (and one to the ConfuserEx) deobfuscator, and they matter in these specific ways.

**1. It handles samples upstream still fails on.** Measured at the time of the rebase over a 55-sample
corpus of .NET Reactor protected assemblies, same command line (the corpus has since grown to 57, all
of which pass here):

| | assemblies processed | saved | crashes | key failures |
|---|---|---|---|---|
| Upstream 3.10.0 | 55 | 53 | 2 | 2 |
| This fork | 55 | **55** | **0** | **0** |

The two upstream failures are a protected assembly whose encrypted method bodies use a decoy key array
and a proxied-`ReadInt32` header (upstream aborts before writing output), and one whose resource key is
guarded by opaque predicates (upstream crashes on it through the CflowConstantsInliner bug; with only
that crash fixed it still reports a key failure).

**2. One of the fixes is a general crash, not a version quirk.** The CflowConstantsInliner
instruction-identity bug aborts deobfuscation of the *entire assembly* whenever an inlined constant
field happens to sit on an exception-handler boundary or branch target. It is not tied to a particular
Reactor version — any sample can hit it. It has been submitted upstream as PR #41; if merged, this
advantage disappears (by design).

**3. The header parser validates instead of special-casing.** Upstream resolves methods-data header
drift by adding per-version special cases to a heuristic that counts `BinaryReader` pop calls
(`popCallsCount == 1`, `mode == 0`, …). That heuristic breaks whenever those calls are hidden behind
proxy wrappers. This fork instead *checks* that the header it parsed yields an entry list consuming the
data exactly to its end, and only searches for a different header size when that check fails — so it
adapts to layouts nobody has catalogued yet. It is additive: it never runs when the normal parse
succeeds, leaving upstream’s CoreCLR paths untouched.

**4. Materially more readable output.** Reactor leaves behind per-class `static bool M() => field ==
null` predicates whose backing field is never written after de4dot strips the anti-tamper init, plus the
fake branches around them. Upstream leaves these in place; this fork folds and removes them. Measured,
same assemblies, `--dr4-fold-predicates` off vs on:

| assembly | predicate bodies (off → on) | decompiled lines (off → on) |
|---|---|---|
| large framework assembly | 206 → **0** | 14,340 → 12,905 |
| smaller assembly | 20 → **0** | 2,169 → 2,026 |

Removal is restricted to provably dead code (non-public, provably constant, unreferenced anywhere), and
the public API surface of the output is byte-identical with the pass off vs on — only obfuscator
plumbing is deleted. It can be turned off with `--dr4-fold-predicates false`.

### Where upstream is ahead

Worth being clear about the scope: upstream is the source of essentially all functionality here,
including the .NET Reactor CoreCLR work in 3.9.0 that made this fork’s original split-keystream
decrypter redundant, the Babel .NET and ConfuserEx fixes, the VM opcode support, and the .NET 10
retarget. This fork carries a small set of targeted changes on top and is rebased onto upstream rather than
diverging from it. The right long-term outcome is for these to land upstream and the delta to shrink to
nothing.

---

## [3.10.8-loxyB4A] - 2026-09-26

### Fixed

- **VM devirtualization on builds whose interpreter is itself flattened.** The devirtualizer maps each
  virtual opcode by matching its handler in the VM interpreter against known shapes. On some builds the
  interpreter is flattened with an accumulator-driven state machine (`ldloc A; ldc; add; stloc S` into
  `ldloc S; switch`) that the regular cflow pass cannot resolve, so every handler arrives scattered
  across dispatch states with bookkeeping spliced into it, and almost nothing matches. On the sample
  that prompted this, 26 of 176 handlers matched, so all 26 virtualized methods were skipped and 9,291
  "Unknown virtual opcode" warnings were logged.

  A new `StateMachineUnflattener` undoes this form first. The accumulator and state locals are only
  ever written by those idioms, so their values can be computed exactly along real control flow; each
  edge into a dispatcher then has one known destination and is pointed straight at it. It works
  entirely in place - only branch operands change, and the bookkeeping becomes nops - so the
  interpreter's exception handlers stay valid, and it is all or nothing: a local with any use outside
  the idioms is treated as program data, and unless every reachable edge resolves to one destination
  inside the same exception-handling region the method is left untouched. Matched handlers go from
  26 to 109; the method the string decrypter depends on is among those that now devirtualize.

- **String decryption on those builds.** With its init method devirtualized, the string decrypter no
  longer fails - it succeeds and produces noise, because it finds its keystream by pattern and the
  pattern now matches the wrong code. The string table is now validated (length-prefixed UTF-16
  records laid end to end) before it is used. When it does not validate, the decrypter is run under
  the dispatch evaluator instead and the one array that does validate is taken; if none does, string
  decryption is turned off with a warning, as before. A table that parses end to end as UTF-16
  records does not come from the wrong path by accident, so nothing is accepted on trust.

- **Embedded resources** on the same builds: the resource decrypter is only found through a string
  that is itself encrypted, so it was never reached before. It now is, and is decrypted by the
  evaluator.

### Added

- **Framework bridge in the dispatch evaluator.** The string table is protected with real .NET
  crypto: the code hashes its own PE sections, verifies the hash against an RSA signature, and only
  then AES-decrypts the table through a `CryptoStream`. None of that is IL in the module, so the
  evaluator now executes an explicit allow-list of framework types for real on the values it has
  computed - symmetric ciphers, hashes, RSA verification, `CryptoStream`, `MemoryStream`,
  `BinaryReader`, encodings, `BitConverter`. **Nothing from the module is ever executed**, only
  framework code. The one file-system allowance is read-only access to the module's own file, which
  is what the integrity check hashes; RSA keys are ephemeral so no key container is written.

  Anything the bridge cannot run leaves every object involved marked untrustworthy. This matters: a
  skipped `FromXmlString` would otherwise leave a random key in the RSA object, and the later
  `VerifyHash` would return a confidently wrong `false`. That exact failure occurred during
  development and was caught by this rule.

- The evaluator also tracks string values, opens resources by the name actually passed (a decrypter
  can read a different resource from the one it was located through), keeps boxed values and casts,
  answers `Assembly.Location`, `Assembly.EntryPoint` and `File.Exists` for the module being processed,
  and can be given concrete values for an int argument when a caller-side validator decides which run
  to keep.

### Validated

- The same 168 assemblies: **166 outputs byte-for-byte identical to 3.10.7**; the one that differs is
  the sample this targets. All 167 outputs pass IL validation, and error lines are unchanged (the
  pre-existing Agile_NET crash, identical before and after).
- On that sample: 890 -> 12,166 `ldstr` (1,661 -> 161,011 characters); the 4,303+ "could not find all
  arguments" warnings go to zero; output grows from 3.95 MB to 6.19 MB; 0 errors, IL valid, with and
  without renaming. Spot-checked strings are real application text. Unknown-opcode warnings go from
  9,291 to 84.
- Cost: that sample now takes about 18 s instead of about 5 s, almost all of it spent evaluating the
  decrypters it could not previously get through.

### Known gaps

- 22 of the 26 virtualized methods on that sample are still skipped: 10 virtual opcodes (84
  occurrences) still do not match a known handler shape.

---
## [3.10.7-loxyB4A] - 2026-09-26

### Changed

- **The dispatch evaluator now runs static constructors lazily**, the way the CLR does, instead of only
  seeding the decrypter's own type. Without this, reading a static field of any other type returned that
  field's default value - a value the running program would never see - so a decrypter that consults one
  would get a wrong answer with no indication anything was wrong. Reference-typed arrays, the remaining
  `BinaryReader` scalar reads (`ReadByte` through `ReadUInt64`), and `MemoryStream` over a tracked buffer
  are modelled too, so a run reaches further before it has to stop.

### Validated

- The same 168 assemblies as 3.10.6: **all 167 outputs are byte-for-byte identical to 3.10.6** and none
  differ. This is a fidelity and reach change, not a behaviour change on anything in the corpus.

### Not fixed: string decryption on flattened V4 builds

- Pointing the evaluator at the string decrypter as well was tried and **reverted**. It can be wired in,
  and on the sample that motivated it the string decrypter does then initialise where it previously
  failed - but the buffer the run produces is not actually decrypted (entropy 7.999, no readable text),
  and nothing at that layer can tell a correct blob from an incorrect one. The methods path has the
  layout guard added in 3.10.5 to catch exactly this; the string path has no equivalent, so a wrong blob
  would be accepted and every decrypted string would be silently wrong. Guarding on an all-zero or
  unchanged-from-ciphertext buffer was not sufficient - the buffer is neither.

  Reporting "Could not find emulate method" and decrypting nothing is the better outcome, so that is
  what it still does. Making this work needs the evaluator to get through the decrypt loop inside the
  init helper, which it does not currently reach.

---
## [3.10.6-loxyB4A] - 2026-09-25

### Added

- **Partial evaluator for flattened .NET Reactor decrypters** (`DispatchEvaluator`). Newer builds turn
  the resource decrypter into a ~600-state switch dispatch driven by an arithmetic state variable, with
  the dispatch header re-reading a static bool that one of the states latches. Key bytes are written to
  the same index several times with different values from different states, so which write survives
  depends on execution order and no amount of pattern matching over the IL can recover it - on the
  sample that prompted this, 23 of the 32 key indices were written more than once (one of them five
  times) and 65 writes were computed rather than literal. The state machine now gets run instead: a
  bounded interpreter tracks integers, 64-bit values, doubles, primitive arrays, element references,
  static fields and in-module object instances, follows branches whose condition is known, and stops as
  soon as anything cannot be determined.

  Where the run reaches the decryption loop it produces the plaintext outright, which is stronger than
  recovering a key: no keystream function to locate, no guess about which decrypter variant the build
  is. Otherwise it falls back to handing back the key and IV arrays. Modelled precisely, because the
  decrypters depend on them: `IntPtr.Size` and `Environment.Is64Bit*` (both bitnesses are tried, since
  an AnyCPU image does not pin it down), the assembly's public key token, `GetManifestResourceStream`
  and `BinaryReader`, `RuntimeHelpers.InitializeArray`, `Array.Reverse`, `Array.Copy`,
  `Buffer.BlockCopy`, and the `Marshal.Copy` overloads that read rather than write their array.

  Nothing is guessed. An unmodelled opcode falls back to its declared stack effect with an Unknown
  result, an array handed to something uninterpretable is marked untrustworthy, and an indeterminate
  branch stops the run - so a partly-understood decrypter yields nothing rather than a plausible wrong
  key. An all-zero buffer is rejected for the same reason. The run is bounded by a step count and a
  60-second wall clock.

  This is a **fallback**: it runs only where the existing extraction has already failed, so samples that
  work today take exactly the path they take today.

### Validated

- 168 assemblies (54 .NET Reactor-protected), each run under both 3.10.5-loxyB4A and this build:

  |                      | 3.10.5 | 3.10.6 |
  |----------------------|--------|--------|
  | saved                | 166    | 167    |
  | key failures         | 1      | 0      |
  | error lines          | 51     | 28     |

  **166 of the outputs are byte-for-byte identical between the two builds, and none differ.** The only
  change is the one assembly 3.10.5 could not decrypt at all, which now produces output. All 167 outputs
  pass an IL validity scan (no null-operand calls, no references to removed methods, no dangling
  property/event accessors).
- On that assembly the decrypted methods blob goes from indistinguishable-from-random (entropy 7.999,
  rejected by the layout guard added in 3.10.5) to structured data (entropy 6.151) that parses, and the
  output grows from 2.2 MB with method decryption skipped to 3.95 MB with it applied, with 0 errors.
- The one assembly that still fails to load does so identically under both builds: a pre-existing
  `NullReferenceException` in the Agile_NET detector, unrelated to this work.

### Known gaps

- The string decrypter on that same assembly still reports "Could not find emulate method", and its VM
  devirtualizer reports unknown virtual opcodes. Both predate this change and are untouched by it.

---
## [3.10.5-loxyB4A] - 2026-09-24

### Fixed
- **Key/IV now read correctly out of switch-dispatch decrypters.** On some builds the decrypter method is
  a large switch-dispatch state machine whose key and IV arrays are filled across the flattened control
  flow, guarded by constant opaque predicates. Emulating that body linearly mixes bytes written in
  different states, so the extracted key was wrong and the decrypted methods blob was noise - the sizes
  read from it were garbage, which threw out of the dnlib reader and aborted the run. The predicates are
  now folded and the dispatch collapsed before the arrays are read: the deep deobfuscator is invoked on
  the decrypter method in the V1/V2 key path (as the V4/V5 decrypters already did), is handed to the
  methods decrypter too, and tolerates running before `DeobfuscateBegin` has created the boolean inliner
  (the methods decrypter runs earlier in the pipeline).

### Added
- **Validation of the decrypted methods data before it is used.** `MethodsDecrypter.Find()` locates the
  decrypter heuristically and can latch onto an unrelated method; patching the image with noise corrupts
  it. If the parsed header does not yield an entry list that consumes the data exactly - for the old
  token+rva, the non-jitter, or the jitter-hooked layout - de4dot now logs and continues without method
  decryption rather than crashing. This is a loud fallback, not a fix: it does not trigger on any sample
  in the corpus.

### Validated
- On an affected sample this is the difference between producing nothing and decrypting it: methods and
  strings both decrypt, output grows 2.6 MB -> 5.8 MB, and decompiles to 147k lines instead of 82k, with
  0 errors.
- Corpus of 57 .NET Reactor protected assemblies: all save, 0 key failures, 0 crashes, 0 errors, and every
  output passes an IL validity scan (no null-operand calls, no references to removed methods, no dangling
  property/event accessors).

## [3.10.4-loxyB4A] - 2026-09-21

### Fixed
- **ConfuserEx: switch-block crashes in `ControlFlowFixer`.** Two separate problems, both reachable on
  real input:
  - *Off-by-one bounds check.* `if (targets.Count < switchCaseIndex)` let `switchCaseIndex ==
    targets.Count` through, so the following `targets[switchCaseIndex]` threw
    `ArgumentOutOfRangeException`. Negative indices were not checked either. Now
    `switchCaseIndex < 0 || switchCaseIndex >= targets.Count`.
  - *Raw exceptions aborted the whole run.* A switch block not matching the expected ConfuserEx shape
    threw `Exception("CRITICAL ERROR: ...")`, which escaped the per-method cflow pass and aborted
    deobfuscation of the entire file. `DeobfuscateSwitchBlock` already knows how to give up on blocks it
    cannot process, so `ProcessHardcodedSwitch`/`ProcessBlock`/`ProcessTernaryBlock` now return `bool`
    and feed that path; the affected method is left in its original, still-valid form.

  Every check in those methods runs before the block is mutated, so a failure leaves nothing
  half-written. A ternary block rewrites its two source blocks in sequence, so on failure it is marked
  processed to ensure it is not retried and rewritten twice. Input that already worked never hit these
  paths, so its behaviour is unchanged by construction.

### Validated
- The reported failing case (ConfuserEx deobfuscator selected explicitly on a sample it could not
  process) now runs to completion: exit 0, 0 errors, output written and structurally valid. Previously
  it aborted with `CRITICAL ERROR: STACK VALUE UNKNOWN`.
- 56-sample corpus unchanged: all save, 0 crashes, 0 key failures, 0 errors, all outputs pass IL
  validation.
- Caveat: this repository ships no ConfuserEx test samples, so no genuine ConfuserEx binary was
  regression-tested; the no-change argument for working input is structural rather than empirical.

## [3.10.3-loxyB4A] - 2026-09-21

### Fixed
- **Init-call trampolines no longer leave dangling calls (invalid IL).** .NET Reactor does not always call
  its init methods directly from `.cctor` or the entry point - it can route the call through a small
  `<Module>` trampoline. de4dot removed the init method’s whole type but only stripped calls to it from the
  entry point and from methods literally named `.cctor`, so the trampoline’s call survived and was written
  as `call null`. That is invalid IL in a method reachable from the module initializer, so the output would
  not load. `AddCctorInitCallToBeRemovedDeep` now also strips the call from the methods the cctors call,
  mirroring what `AddEntryPointCallToBeRemoved` already does for the entry point.
- **Metadata token obfuscator type is only removed when unreferenced.** A `<Module>` wrapper that forwards
  its argument cannot be rewritten by `MetadataTokenObfuscator` (the token is not a constant), so removing
  the type unconditionally left the same kind of dangling call. The decision now happens in
  `DeobfuscateEnd` behind `IsTypeCalled`, mirroring the existing decrypter-type handling.

### Validated
- 56-sample corpus of .NET Reactor protected assemblies: all save, 0 crashes, 0 key failures, and 0 errors
  of any kind. Every output passes an IL validity scan (no null-operand calls, no references to removed
  methods). Before the fix the affected sample produced invalid IL; the rest of the corpus was unaffected,
  as the bug only triggers where Reactor uses these trampolines.

## [3.10.2-loxyB4A] - 2026-09-21

### Changed
- Version bump only; no functional change since `3.10.1-loxyB4A`.
- The CflowConstantsInliner exception-handler fix below has been submitted upstream
  (GDATAAdvancedAnalytics/de4dotEx PR #41). If it is merged, drop the local commit on the next rebase.

---

## [3.10.1-loxyB4A] - 2026-09-21

Rebased from upstream 3.8.0 onto **upstream 3.10.0**. Upstream's own .NET Reactor work in 3.9.0
(CoreCLR string-resource decryption, MethodsDecrypter mode 0 / 7.5.0.0, newer call-based cflow)
supersedes this fork's earlier split-keystream decrypter, which was **dropped** in the rebase — it is
no longer needed, and its `DecrypterV5` name also collided with the `DecrypterV5` upstream added.

What remains below are the fixes upstream does not have. All are scoped to the `dr4`
(.NET Reactor 4.x) deobfuscator.

### Fixed
- **CflowConstantsInliner no longer corrupts exception handlers / branch targets.**
  `InlineAllConstants` replaced whole `Instruction` objects (`instrs[i] = Instruction.CreateLdcI4(...)`).
  When the original `ldsfld`/`ldfld` was an exception-handler boundary (`HandlerEnd`) or branch target,
  that reference was left pointing at a detached instruction and `InstructionListParser` threw
  `KeyNotFoundException`, aborting deobfuscation of the whole assembly. The constant is now written in
  place (`OpCode`/`Operand`), preserving instruction identity.
- **Decoy key arrays no longer break key/IV lookup.**
  Key/IV extraction took the *first* `newarr 32` / `newarr 16` in the decrypter method. Some builds place
  decoy RVA-initialized arrays (`dup; ldtoken; call InitializeArray` feeding a `List<byte>`) ahead of the
  real element-by-element key. Key and IV are now taken from the first `newarr` of the right size that
  fully resolves, with a local-tracking literal scan as fallback. Applied to the V1/V2 path and to the
  V4/V5 decrypters.
- **Methods-data header re-sync.**
  The methods decrypter skips leading header ints by counting `BinaryReader` pop calls in the decrypter.
  When those `ReadInt32` calls are hidden behind proxy wrappers the count is too low, so the method count
  was read as the patch count, garbage was patched into the image, and the parse died with
  `DataReaderException: Invalid argument value`. For the DNR 4.0+ (non-jitter) layout the parser now
  verifies that the header it read yields an entry list consuming the data exactly to its end, and if not,
  searches for the header size that does. It runs only when the normal parse fails, so upstream's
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
- 51 .NET Reactor-protected assemblies from one package, plus 3 related assemblies and one additional
  protected sample: all save, 0 crashes, 0 key failures.
- Upstream 3.10.0 for comparison fails 2 of those (one with a key failure plus crash, one with a key
  failure); both pass with this fork's changes.

---

## Upstream releases this fork is based on

Listed for context — these are upstream's changes, not this fork's.

### Upstream [3.10.0]
- Target .NET 10 runtime (build moved from `net8.0` to `net10.0`; `net48` solution unchanged).
- Babel .NET: fix string decryption for some versions.
- Babel .NET: fix constants decryption for modern versions.
- Babel .NET: support a binary that had Babel applied twice in a row.
- Fix net48 build.

### Upstream [3.9.0]
- .NET Reactor: add support for string resource decryption in CoreCLR samples.
- .NET Reactor: fix MethodsDecrypter mode 0 for CoreCLR samples.
- .NET Reactor: fix MethodsDecrypter for 7.5.0.0.
- .NET Reactor: fix resource decryption for newer versions.
- .NET Reactor: fix newer/different call-based cflow obfuscation.
- .NET Reactor: fix rare CalculateMagic issue during resource decryption.
- .NET Reactor: fix proxy decryption CalculateMagic for some 6.x versions.
- .NET Reactor: add support for endfilter and endfinally VM opcodes.
- .NET Reactor: fix rare issue with detecting conv VM opcodes.
- .NET Reactor: fix rare exception in CflowDeobfuscator.
- ConfuserEx: fix lzma method detection for some Confuser.Core samples.
- PrintNewTokens: lower log level to VeryVerbose.
- Fix a bunch of long-standing warnings; CI updates; fix net48 build.

---

## Superseded fork history (pre-rebase, based on upstream 3.8.0)

These fork releases predate the rebase and are kept for reference only. Their headline feature (a
split-method keystream string decrypter, `DecrypterV5`) was dropped once upstream 3.9.0 covered the same
samples.

- **3.9.1-loxyB4A** — methods decrypter: decoy key arrays and header re-sync (both carried forward above).
- **3.9.0-loxyB4A** — split-method keystream string decryption; CflowConstantsInliner instruction-identity
  fix (carried forward above); opaque-predicate folding (carried forward above).
