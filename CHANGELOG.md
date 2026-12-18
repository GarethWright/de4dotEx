# Changelog

This fork tracks upstream [GDATAAdvancedAnalytics/de4dotEx](https://github.com/GDATAAdvancedAnalytics/de4dotEx).

Fork releases carry the `-loxyB4A` tag. When upstream releases a new version, the next fork release takes
that version number, so `3.11.0-loxyB4A` means "everything in upstream 3.11.0 + this fork's changes".
Fork releases in between bump the patch number, so `3.10.2-loxyB4A` means "upstream 3.10.0 + this fork's
changes". Sections below are split into **this fork's changes** and, for context, **what upstream
changed** in the releases we rebased onto.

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

**5. It devirtualizes .NET Reactor's register VM.** Newer Reactor builds can move method bodies into a
register-based VM, which is a different design from the stack VM that upstream's `dr4` devirtualizer
handles. Upstream 3.12.0 leaves these methods as calls into the VM interpreter. This fork lifts them
back to CIL, including their exception handlers, and inlines the VM's call stubs. When nothing else
needs the VM runtime and its program resource, it removes them too. Methods it cannot lift are left
unchanged, with a warning that gives the reason.

### Where upstream is ahead

Worth being clear about the scope: upstream is the source of essentially all functionality here,
including the .NET Reactor CoreCLR work in 3.9.0 that made this fork’s original split-keystream
decrypter redundant, the Babel .NET and ConfuserEx fixes, the VM opcode support, and the .NET 10
retarget. This fork carries a small set of targeted changes on top and is rebased onto upstream rather than
diverging from it. The right long-term outcome is for these to land upstream and the delta to shrink to
nothing.

---

## [3.12.1-loxyB4A] - 2026-12-18

Fork patch release on top of upstream 3.12.0.

### Added

- **.NET Reactor: devirtualization of the register-based VM.** Newer builds can protect methods
  with a register VM. It has 64-bit and object registers and three-address instructions, encrypts
  branch targets, and calls external code through generated stub methods. de4dot now finds the VM's
  registration call by evaluating the static constructor, decrypts and parses the VM program
  resource, and lifts each virtualized method back to CIL. The lifted methods include try/catch/finally
  regions, which are rebuilt from the VM's protected ranges and shuffled code layout.
  - The resource keys come from the program's own header and are checked against its checksum, so
    nothing build-specific is hard-coded.
  - Stub calls are inlined, so lifted code calls the real targets directly. Stubs left unused are
    removed.
  - When every method is lifted, the registration call, the VM program resource and the VM runtime
    types are removed. Runtime types that other protector code still uses are kept.
  - If a method cannot be lifted, it is left untouched with a warning that names the method and the
    reason. Examples are exception filters, by-ref arguments and managed-reference opcodes. The VM
    runtime is then kept.
  - Controlled by the existing `--dr4-devirtualize` option, which is on by default.

### Fixed

- **.NET Reactor: encrypted method bodies with a runtime-encoded header.** Some builds no longer store
  the methods-data header as plain integers: the runtime reads it through a small reader class that
  permutes and XOR-masks each field. When the plain header fails its sanity check, the header is now
  decoded by running the runtime's own reader method in the dispatch evaluator. It is used only if
  exactly one patch-count candidate and entry layout fits the data exactly. Both entry layouts are
  tried, because the version heuristic can pick the wrong one for these builds.
- **.NET Reactor: resource decrypters whose keystream step was folded away.** When a build's keystream
  step overwrites its input with constants before mixing, cflow cleanup correctly reduces the step to
  `sum + C`, and the V2/V3 resource decrypters could no longer find it ("Could not initialize
  decrypter"). Both now fall back to the method's original IL. The step found there is used only if it
  has no branches and emulates to a fully known value.
- **.NET Reactor: crash in the resource-decrypter pattern search** when a candidate start index was not
  found (`-1` was used as an index).

---

## [3.12.0-loxyB4A] - 2026-12-13

Version aligned with upstream 3.12.0. Every upstream change up to that release is included.

### Changed (from upstream)

- **Code from the input file is no longer run unless you ask for it.** Babel .NET constant arrays,
  Eazfuscator.NET and ILProtector dynamic decryption, and dynamic method decryption (e.g. Agile .NET
  when static decryption fails) now stop with an error unless `--unsafe-code-execution` is passed.
  None of this fork's additions run code from the input file: the Babel devirtualizer only reads the
  runtime's IL, and the .NET Reactor evaluator only calls an allow-list of framework crypto, stream
  and encoding types. No assembly in the corpus needs the flag.
- Embedded assemblies are only written inside the output directory, and never overwrite a file.
- The MCP server authenticates its HTTP API.
- Babel .NET methods-decrypter detection no longer requires a `Hashtable` field (upstream PR #48).
  3.11.0 left this out; it is in upstream now, and it changes no output in the corpus.

### Fixed

- **Upstream 3.12.0's `conv.u` emulation changed and removed ordinary code.** The emulator treated
  `conv.u` as a 64-bit no-op. Two things followed:
  - The constant folder rewrote `ldc.i4 N; conv.u` as `ldc.i8 N`, which changes the value's stack type
    from native int to int64. This affected `stackalloc` sizes, `nuint` locals and `Span` constructors
    in 29 corpus assemblies, including Newtonsoft.Json and ZstdSharp.
  - Range checks such as `(ulong)(nuint)x == x` looked always true, so their error branches were
    deleted. On a 32-bit process that check can fail.

  `conv.u` of an int64 is now only known where 32-bit and 64-bit processes agree: the low 32 bits, plus
  each high bit that is known to be 0. The constant folder no longer replaces a native-sized
  conversion with an `ldc`. The emulator still tracks the value, so the rest of upstream's emulator
  work is unchanged.
- The array-size check from 3.10.x is kept in upstream's reworked `newarr` emulation, which now also
  takes 64-bit sizes. A size that is not fully known still gives an unknown array rather than an empty
  one.
- The Babel .NET public-key resource key fix from 3.11.0 is kept over upstream's version of PR #48.
  Upstream's version decrypts with an all-zero key when the assembly has no public key.

### Validated

- The 170-assembly corpus, with the same command line as 3.11.1: every assembly saves, no errors are
  logged, exit codes match and every output is IL-valid. 169 outputs are byte-identical to 3.11.1,
  including all 259 restored methods in the Babel sample. The other output is ZstdSharp, where one
  method loses a branch that can never be taken: `nuint v = 0; if (v != 0) ...`. Without the fixes
  above, 29 outputs differed.
- Both builds (.NET 10 and .NET Framework 4.8) succeed, and so does the MCP server.

---

## [3.11.1-loxyB4A] - 2026-10-14

### Added

- **Babel .NET virtualized methods are restored.** Babel's code virtualization replaces a method's body
  with a stub that packs the arguments and calls a dispatcher, which reads the method from an encrypted
  resource and runs it as a `DynamicMethod`. The resource holds a small metadata image and one record
  per method (signature, max stack, locals, exception clauses and IL), with every opcode replaced by a
  per-build number and 32-bit operands XORed with a key derived from the method's name. de4dot now
  reverses that translation, so each body comes back exactly. Nothing is tied to a particular build: the
  runtime's types are found by what they do, the opcode table is recovered by emulating the runtime's own
  opcode writer for every input, the record key and name-hash seed are read from their IL constants, and
  the operand kinds are classified by what each case of the emitter's switch calls. Anything that cannot
  be recovered is logged and that stub is left as it was. Once no stub calls the dispatcher, the
  virtualization runtime types and the code resource are removed.

### Fixed

- **Babel .NET output was full of opaque predicates.** Decompiled code showed `|| 1 == 0`, `&& 0 == 0`,
  `|| false` and `? true : false` throughout, both in ordinary methods and in devirtualized ones. Babel
  computes the constant in one block and branches on it in another (`<cond>; brtrue A; ldc.i4.1;
  J: brtrue T ... A: ldc.i4.0; br J`), so de4dot's folder, which looks at one block at a time, never saw
  it. A new cflow pass, ConstantJoinCflowDeobfuscator, copies such a join block (side-effect-free stack
  operations ending in a conditional branch or switch) into each predecessor that pushes the constants,
  but only when that decides the branch; the existing folder then turns the copy into a plain jump. Only
  Babel enables it: run for every obfuscator it would also rewrite ordinary compiler output (66 of the
  corpus's other outputs change).

### Validated

- On the Babel sample: all 259 virtualized methods are restored (3.11.0 left 259 dispatcher stubs) and
  27 runtime types plus the code resource are removed. Decompiled files containing opaque predicates go
  from 250 to 1, and that one `? true : false` comes from the compiler's own pattern-matching code. IL
  instructions drop from 98,739 to 86,789. Every method body is stack-consistent, and the decompiled
  diffs that were checked are equivalent.
- PEVerify reports one error that 3.11.0 did not, in a restored body (3.11.0 only had its stub): a
  property getter uses `ldflda` on a readonly `Nullable<DateTime>` field to call `HasValue` and `Value`
  ("Cannot change initonly field outside its .ctor"). The restored body is exact. Babel's record stores
  those two instructions under a different virtual opcode from the method's `ldfld`s, and the runtime's
  own opcode writer emits `0x7C` (`ldflda`) for it. It is also what the C# compiler emits: Roslyn uses
  `ldflda` for `HasValue`/`Value` on a readonly nullable field, for .NET Framework 4.8 and .NET 10 alike,
  and PEVerify reports the same error on that output. The opaque-predicate pass adds no PEVerify errors.
  All other errors are the same as in 3.11.0 and come from references that are not next to the sample.
- The 170-assembly corpus, with the same command line as 3.11.0: the other 169 outputs are byte-identical,
  logs match, and exit codes match. With this command line `Microsoft.EntityFrameworkCore.dll` fails with
  "Interface method already initialized" in 3.11.0 as well.
- Both builds (.NET 10 and .NET Framework 4.8) succeed.

---

## [3.11.0-loxyB4A] - 2026-10-12

Version aligned with upstream 3.11.0. Every upstream change up to that release is included.

### Fixed

- **Babel .NET resources whose key is taken from the strong-name public key failed to decrypt**
  ("Specified key is not a valid size"). When the resource header's key offset is 64 or more, the
  AES key is not in the header but read from the assembly's public key. de4dot now reads it from
  there. If the assembly has no public key, or the key would run past its end, de4dot stops with an
  error that says so instead of decrypting with a wrong key; a truncated key in the header is reported
  too. Based on upstream PR #48 (Deltafox79); that PR's looser MethodsDecrypter detection is not
  needed for this and is not included.
- **Agile .NET detection threw on methods without a body** (upstream #47, closes #42). Assemblies
  that failed to save because of it now deobfuscate.

### Validated

- The 170-assembly corpus, now including a Babel .NET sample that uses a public-key resource key:
  every assembly saves, no errors are logged, and every output is IL-valid. The new sample saves and
  its resources decrypt; the other 169 outputs are byte-identical to 3.10.16.
- A copy of that sample with its public key removed fails with the new error message rather than an
  unrelated exception.
- Both builds (.NET 10 and .NET Framework 4.8) succeed.

---

## [3.10.16-loxyB4A] - 2026-10-05

### Fixed

- **.NET Reactor's "readable" generated names were kept.** Some builds rename everything to compounds of
  dictionary words - `TransactionCompressor`, `SyncCentralGenerator(PassiveMatcher ident)`,
  `m_ChooserFunction` - which pass every validity check, so de4dot treated them as genuine and the output
  read like code that had not been renamed at all. The dictionary is now learnt from names the protector
  certainly generated: its own runtime types (the VM, the decrypters and the other types removed during
  deobfuscation), their nested types and members. A type, method, field, property or event name made up
  entirely of two or more of those words is renamed as obfuscated; an argument name is renamed if it is
  one of the protector's argument names and is used almost only in methods whose names are generated
  (so common names like `value` in genuine code are kept). Nothing is learnt unless the protector's own
  names are word compounds. `--dr4-readable-names false` turns it off.

### Validated

- On the two samples that use this naming, genuine names survive - bundled libraries
  (`System.Net.FtpClient`, `Megaget`, `WPFTagControl`, `Amazon.S3`), plugin forms, converters and
  views - while generated ones get de4dot's usual names (`Form4`, `Control9`, `Stream0`, `method_5`).
  Both outputs are IL-valid and decompile without errors. Some generated argument names stay, where the
  same name also appears in genuine-looking methods; that is the conservative side.
- The other 53 .NET Reactor protected assemblies in the corpus, with renaming on: byte-identical to
  3.10.15; the detector does not activate on them.
- One sample also embeds XAML, which de4dot already warns about: with more of its types renamed, a
  renamed type that BAML refers to by name would no longer resolve at run time. Use `--dont-rename`
  (or `--dr4-readable-names false`) when the output has to run rather than be read.

---

## [3.10.15-loxyB4A] - 2026-10-04

### Added

- **Handlers with no matching rule are resolved by stack shape and typed usage.** In 3.10.14 a handler
  that no rule fitted was simply reported. Now its candidates are every CIL opcode whose stack behaviour
  and operand type fit it, and each is tried in every method that uses the handler. A candidate is
  taken only if it is the one whose bodies are valid *and type-check* everywhere; the decision is
  logged as a warning and marked in the report as semantically unverified. Anything that leaves more
  than one candidate standing stays unresolved and reported.
- **A coarse type-flow check** (TypeFlowCheck) for those trials: the evaluation stack is tracked as CIL's
  stack categories (int32, int64, native int, float, object reference, managed pointer) and every
  instruction, call, field or local store and return must receive what it accepts. It compares
  categories only, never class hierarchies; on all 59 methods devirtualized from the two VM samples it
  reports nothing.
- Rules for `cpblk` and `initblk` (a routine typed as their CIL operands: two addresses and a size, or
  an address, a byte and a size), `ldobj` (the popped value must be a reference), and `unbox.any`
  (unwraps a popped object as the operand's type, without a reference, an instance or a type test).

### Fixed

- `cgt.un` was not inferred. Its handler tests references with an inequality helper and numbers with
  an unsigned greater-than helper, because `cgt.un` on object references is CIL's `!=`; the analysis
  stopped at two candidate helpers. That pairing now identifies `cgt.un`.
- A `typeof(X).Module` built with a plain `ldtoken` was read as a type constant.

### Validated

- With the rule for an opcode withheld, one at a time, for 20 opcodes the virtualized code uses
  (17 actually used by a handler): 8 are recovered correctly by shape and typed usage alone (`ldstr`,
  `stfld`, `stsfld`, `newarr`, `newobj`, `ldc.i4`, `dup`, `pop`), 9 stay unresolved and are reported
  (where more than one opcode stays type-consistent, e.g. `add`/`sub`), and none is mapped wrongly.
- Unresolved handlers per build go from 16 to 11: 7 throw-only stubs and 4 with no single CIL meaning
  (a lock-guarded dictionary pair, an untyped dereference, and a fused compare-and-branch); none is used
  by either sample.
- The same 168 assemblies: outputs byte-identical to 3.10.14 and IL-valid; both builds succeed.

---
## [3.10.14-loxyB4A] - 2026-10-04

### Changed

- **VM opcodes are inferred from what each handler does, instead of matched against a catalogue of
  handler shapes.** Upstream recognises a handler by its exact instruction sequence, and earlier releases
  of this fork added per-opcode semantic patterns written against the samples at hand; both fail on the
  next build that arranges its handlers differently. The VM's structure is now worked out from the
  handlers themselves - the operand field, the evaluation stack and which of its methods push, pop, peek
  or count (by whether they change its state), and the instruction pointer - and each handler is
  described by its behaviour:
  - its stack effect on every path that completes (error paths excluded),
  - its operand's type and everything the operand flows into: a field, method, type or string token, a
    constant, the instruction pointer, a local or argument slot, a reference to a slot, a switch table,
  - the framework operations it performs and whether a reflection target is null (static),
  - the helper that produces its result and the primitive operation that helper performs on the values'
    own fields (`!clt` on two int32s is `bge`; `add.ovf.un` on uint32s is `add.ovf.un`), with operand
    order, negation and the branch polarity taken into account,
  - flag writes, a non-virtual versus virtual invoke, null pushes, thrown values and references.

  One rule per CIL opcode then states what any implementation of that opcode must do, from the opcode's
  CIL semantics, and every candidate must also agree with the stack behaviour and operand type dnlib gives
  the opcode. Nothing refers to a particular build. The per-opcode semantic patterns added in 3.10.9 and
  3.10.13 are removed. Upstream's instruction-sequence patterns stay as a second opinion: where both
  answer they must agree (a disagreement leaves the handler unresolved and is reported), and a pattern
  that inference cannot confirm is used but reported as unverified.

### Added

- **Usage-based disambiguation.** A handler that several opcodes fit is tried with each candidate in
  every method that uses it, and the one candidate that builds valid bodies everywhere is taken.
- **The VM report** (`<output>.drvm.txt`). Written when a VM opcode used by virtualized code cannot be
  resolved (or always, with `--dr4-vm-report`), and the affected methods are left virtualized. For each
  handler: the decision and its source, the inferred behaviour, candidates and why they were rejected,
  how often and where the virtualized code uses it with instruction contexts (tokens shown as the
  members they name), the handler's IL and its result helper's implementations - enough to add the
  missing rule without re-running the sample.

### Validated

- Both VM samples (two different builds of this VM): inference agrees with every mapping the
  instruction patterns produce (137 handlers each) with no conflicts, and resolves 23 more per build that
  no pattern covers. With the instruction patterns switched off entirely, inference alone reproduces both
  outputs byte-for-byte.
- With one rule withheld to simulate an unknown opcode, the run warns, leaves the affected methods
  virtualized and writes the report; with an extra wrong candidate injected, usage-based disambiguation
  rejects it (inconsistent evaluation stack) and settles the right one.
- The same 168 assemblies: all outputs byte-identical to 3.10.13 and IL-valid; error lines unchanged.
  The .NET 10 and .NET Framework builds both succeed.

### Known gaps

- Two builds of one VM family are what the rules have been checked against. A different VM design (no
  value classes with helpers, say) would show up as unresolved handlers in the report rather than as
  wrong code, and would need rules extended from it.
- 16 handlers per build are unresolved; none is used by the virtualized code of either sample. Seven
  only throw (stubs for opcodes the VM does not support); the others - three-operand stores through
  references, type-token handlers that neither box nor test, a two-operand handler writing the
  instruction pointer - have no rule yet and would be reported if a sample used them.

---
## [3.10.13-loxyB4A] - 2026-10-04

### Fixed

- **Encrypted methods skipped when the jitter is hooked and the header is longer than expected.** The
  methods-data header re-sync (3.10.1) only ran when the jitter was not hooked or the parsed mode was 1.
  A header with extra leading ints is mis-read, and so is the mode, so the re-sync was skipped exactly
  when it was needed; method decryption was abandoned and the run later crashed in the renamer
  (`Could not find property method`). The current parse is now judged by the layout its own mode
  selects, and the re-sync runs whenever that does not validate.
- **VM stack not recognised when the interpreter's fields are declared `object`.** Some builds declare
  the interpreter's stack and arrays as `object` until de4dot restores field types, so the stack's
  pushes and pops went uncounted and behaviour-based handler recognition failed. The stack is now
  identified by the receiver of the push/pop calls, and the interpreter's arrays by being the array
  operand of an `ldelem`/`stelem`, judged by the field's definition.
- **Empty VM handlers carrying a type token were all treated as `constrained.`.** Prefixes and casts are
  both empty handlers. Each one is now classified by how the module's virtualized code uses it: a type
  token always directly before a `callvirt` is `constrained.`; a type token anywhere else is a cast,
  emitted as `unbox.any T` (which on a reference type is `castclass T`). Mixed use is left undecided.
- `ldind` is lowered to the concrete `ldind.X`/`ldobj` from the address type, as `stind` already was.

### Added

- VM handler recognition for `ldsfld`, `stsfld`, `newarr`, `newobj`, `starg`, `ldvirtftn`, `ldind`,
  `cgt`/`clt` (and unsigned forms), `conv.i`/`conv.u` and the overflow-checked `conv.ovf.i[.un]`/
  `conv.ovf.u[.un]`, and typed element loads whose element type is a constant in the handler. These are
  **interim**: they are written per opcode against this VM family and are to be replaced by a general
  handler inference engine.

### Validated

- A new corpus sample (protected application, jitter-hooked methods, VM-virtualized string decrypter)
  went from a crash to: methods decrypted, all 33 virtualized methods devirtualized, ~22,000 strings
  decrypted, 0 errors, valid IL, and a full decompile with no decompiler errors.
- The other 167 outputs are byte-identical to 3.10.12, including the other VM sample, where no
  previously mapped handler changed; all 168 pass IL validation.

---
## [3.10.12-loxyB4A] - 2026-09-28

### Added (from upstream)

- **.NET Reactor: Brotli-compressed resources** (upstream PR #44, open). The resource resolver now tries
  raw, QuickLZ, deflate and Brotli in turn and accepts the first result dnlib loads as a managed module,
  instead of trusting a header check. The .NET Framework build gains a `BrotliSharpLib` dependency.
- **Babel .NET fixes** (upstream PR #43, merged): another double-obfuscation guard, and missing
  opcodes in the MethodCallInliner emulator.

### Fixed (from upstream)

- **.NET Reactor: key scan stops at the first same-sized array** (upstream PR #45, open). An unrelated
  byte array of the key's size allocated before the real key broke key recovery; the scan now continues
  to the first array that can be fully recovered. In this fork it affects the Reactor 3.x key finder;
  the 4.x resource path already scans past decoy arrays (3.10.1).
- **.NET Reactor: resource-resolver type removed while still in use** (upstream PR #46, open). If
  application code still calls resolver methods other than its initializer, the type is kept instead
  of leaving a dangling reference that dnlib refuses to write.

### Fixed

- **The .NET Framework build failed to compile** since 3.10.6: the dispatch evaluator called
  `OperatingSystem.IsWindows()`, which only exists on .NET 5+. The .NET 10 build was unaffected.

### Validated

- The same 168 assemblies: all 167 outputs byte-identical to 3.10.11, error lines unchanged. No corpus
  sample exercises these upstream fixes; they rest on the PR authors' samples. Both the .NET 10 and
  .NET Framework builds succeed.

---
## [3.10.11-loxyB4A] - 2026-09-28

### Fixed

- **.NET Reactor cflow folded real boolean calls as if they were opaque predicates**, deleting live
  checks. `DotNetReactorCflowDeobfuscator` and `DotNetReactorCflowDeobfuscator2` (upstream code) replace
  `call bool M(); brX` with a constant whenever the surrounding shape matches, and assume `M` returns
  `true` unless its second-to-last instruction is `ldc.i4.0`. Nothing checked that `M` was actually a
  constant. Once `MergeBlocks` joins a state-machine store (`ldc; stloc`) with a genuine
  `call bool M(); brX`, the shape matches ordinary code, and the call and the branch it guards
  disappear. A method is now only folded if it can be nothing but a constant: static, parameterless,
  returning bool, straight-line, with no calls, no stores and a single `ret`.

  Every change on the corpus restores code; nothing is removed anywhere. Examples: a CLI's
  `if (!AuthService.IsLoggedIn()) return;` before it attaches a bearer token, a licence-tier
  `IsOldCustomer()` check, and an application's `IsDemo()` gate. Each had been folded to `true`, so
  the output read as if the check did not exist.

### Validated

- The same 168 assemblies: 164 of the 167 outputs are byte-identical to 3.10.10. The 3 that differ only gain
  operations (4 methods; each restored call targets a method with real runtime logic); all outputs pass IL validation;
  error lines unchanged.

---
## [3.10.10-loxyB4A] - 2026-09-26

### Fixed

- **De4dot's instruction emulator treated `new T[<unknown>]` as an empty array** - silently corrupting
  ordinary, unobfuscated code. `Emulate_Newarr` accepted any `Int32Value` whose `Value` was in range,
  but an *unknown* value is stored as `Value == 0` with all bits marked invalid, so an array of unknown
  size became a known zero-length array; `ldlen` on it then answered 0 and constant folding substituted
  it. `Stelem`/`Ldelem` already required `AllBitsValid()`; `Newarr` now does too. The code is upstream
  (de4dotEx), so every earlier build of this fork and upstream is affected.

  This was found while validating the change below, and it is not specific to obfuscated code: de4dot
  runs its cflow over every assembly. On its own the fix changes **21 of the 168 corpus outputs, 20 of
  them clean libraries**. Checked against each library's original input, it restores `x.Length` in
  about **155 methods across 20 assemblies** (97 in BouncyCastle alone) and a folded branch in 3 more,
  and makes nothing worse anywhere. For example, in BouncyCastle's DTLS record layer every build so far
  produced `SendDatagram(sender, array, 0, 0)` where the original is
  `SendDatagram(sender, array, 0, array.Length)`. Where it hit a branch instead, reachable code was
  deleted outright.

### Added

- **Module-wide state-machine unflattening** (`--dr4-unflatten`, default on). `StateMachineUnflattener`
  (3.10.8), previously applied only to the VM interpreter, now runs over every method after
  devirtualization and constant inlining and before the regular cflow pass. Each result must still have
  a consistent evaluation stack, or the method is put back exactly as it was.

### Validated

- Two runs over the same 168 assemblies, so each change is visible on its own: the emulator fix alone
  (above), then both together. The second is byte-identical to the first everywhere except the one
  sample that uses this flattening; all 167 outputs pass IL validation; error lines unchanged.
- On that sample, 2,553 methods are unflattened and none needed restoring. Decompiled: 238,437 ->
  98,741 lines; `switch` statements 3,478 -> 222; state-machine arithmetic 13,236 lines -> 473; `goto`
  10,014 -> 482; `while (true)` 5,804 -> 271. The string decrypter now finds its keystream on its own
  from the unflattened code, and its table passes validation directly.
- **Semantics were checked method by method, not just structure.** Per method, the multiset of real
  operations (calls, object creation, field access, string loads) was compared against the raw
  decrypted body with cflow disabled. With the emulator fix in place, only two methods differ between
  the flattened and unflattened builds: `BuildFactory`, where the existing cflow reduces the whole
  method to nothing on the flattened form and unflattening keeps all 15 operations (a second
  pre-existing failure, fixed by this), and the protector's own methods decrypter, which loses a decoy
  state. That check is also what found the emulator bug: an unflattened method briefly lost a
  reachable call, traced through the pipeline to `BlockCflowDeobfuscator` resolving a length
  comparison against a phantom zero.

### Known gaps

- Only one corpus sample uses this flattening, so the unflattener's semantic validation rests on that
  sample's 2,553 methods. 473 lines of state arithmetic remain in it, in methods where the all-or-
  nothing analysis could not resolve every edge and left the method unchanged.
- The same comparison shows de4dot's regular cflow removing a few real operations (calls, field
  accesses, string loads) from clean libraries independently of the emulator fix - 16 methods in
  BouncyCastle, 21 in SharpCompress, 3 in Npgsql. Some may be legitimately dead; not investigated here.

---
## [3.10.9-loxyB4A] - 2026-09-26

### Added

- **VM opcodes recognised by what the handler does.** Upstream's handler patterns are whole
  instruction sequences, and the set only covered the opcodes its samples used. On the sample that
  prompted this, 10 opcodes had no pattern at all - `ldfld`, `ldflda`, `ldsflda`, `isinst`, `ldftn`,
  `ldelem.ref`, `stind`, `ldloca`, `box`, `stobj` - blocking 22 of 26 virtualized methods. New
  patterns (`PatternsSemantic.cs`) key on what cannot be renamed: the reflection and framework calls a
  handler makes (`ResolveField` + `GetValue`, `IsAssignableFrom`, `GetFunctionPointer`,
  `Array.GetValue`, `Activator.CreateInstance`), and its use of the VM stack - pops, pushes, and
  whether what it pops is a *reference holder* (the VM's form of a managed pointer). `ldloca` and
  `ldarga` share one handler shape and are told apart by which interpreter array the holder refers to,
  compared against the handlers already mapped to `ldloc` and `ldarg`. `ldobj` and `initobj` are
  recognised the same way.

  A handler that matches patterns for different opcodes is now left unmapped instead of taking
  whichever matched last. The opcode mapping for the sample was diffed before and after: no
  previously mapped handler changed.

- **Lowering for folded opcodes.** The VM folds every `stind` variant into one handler and implements
  `ldelem.ref` generically; the concrete opcode (`stind.i4`, `stobj T`, `ldelem.u1`, `ldelem T`, ...)
  is chosen from the type behind the address or array, found by walking back to the instruction that
  produced it. That walk replaces upstream's stelem one, which gave up at any call (`Varpop`) and
  required the array to come from a local; it now also follows `dup`, the array-initializer idiom.
  Upstream's result is unchanged wherever it previously succeeded.

- **`constrained.` recovered.** Every prefix in this VM is an empty handler, the same shape as `nop`,
  so upstream mapped them all to `nop` - harmless for prefixes without an operand, but it dropped
  `constrained. T`. An empty-handler instruction carrying a type token directly before a `callvirt`
  (the only place `constrained.` can appear) is now emitted as that prefix.

- **Exact types for struct and reference locals.** The VM only records coarse local types, and a
  struct local came out as `object` - so `ldloca; stobj Guid` stored a struct into an object-typed
  slot, which decompiles but is not type-safe IL. The real type is now inferred from how the local's
  address is used (stored to, loaded from or initialised as T, `this` for a method of T, passed as a
  `T&` argument, the target of `constrained. T`), and a reference-typed local is retyped when every
  store into it has one exact static type. A local is only retyped when all uses agree.

- **A validation gate before any body is installed.** Every operand must be of the kind its opcode
  requires and the evaluation stack must be consistent on every path (dnlib's `MaxStackCalculator`);
  otherwise the method stays virtualized. Before this, an operand of the wrong kind could reach the
  writer and fail the whole file. The gate is what caught the dropped `constrained.`.

### Validated

- On the sample: **26 of 26 virtualized methods devirtualized** (4 in 3.10.8), 0 unknown opcodes (84),
  0 refused, 0 errors. With every method devirtualized the VM runtime itself is removed: 22,893
  decompiled lines gone and nothing left referencing it, where 11 files called into it before. Net of
  that, about 9,800 lines of application code were recovered from bytecode; strings go from 12,166 to
  12,352. Decompiled, the recovered methods read as the original code - for example an Authenticode
  check (`WinVerifyTrust` with `WINTRUST_ACTION_GENERIC_VERIFY_V2`) with its `using` block intact,
  which only appears when both the struct typing and the `constrained.` are right. No unsafe
  pointer-casts of locals remain in the decompiled output (4 before the typing work).
- The same 168 assemblies: **166 outputs byte-for-byte identical to 3.10.8**; the one that differs is
  the sample. All 167 outputs pass IL validation; error lines unchanged (the pre-existing Agile_NET
  crash).

### Known gaps

- **Only one sample in the corpus uses this VM**, so the new patterns and lowering are validated on
  that one. What protects other samples is that every step refuses rather than guesses: the
  ambiguity guard, the body gate, and type inference that only acts on agreement. Two behaviour
  changes can affect other VM samples: a handler matching patterns for two different opcodes is now
  left unmapped (upstream took the last), and a body that fails the gate is no longer installed.
  Both trade a wrong result for an unfinished one.
- No handler has been identified as `unbox.any`, so none is mapped: an earlier reading took the
  `stobj` handler for it, which the reference-holder test corrected. 50 handlers remain unmapped;
  none is used by the sample's virtualized methods.
- Ordinary (non-virtualized) methods on this sample still contain accumulator-style flattening, as do
  devirtualized bodies whose code was flattened before it was virtualized. `StateMachineUnflattener`
  handles that form but is only applied to the VM interpreter; applying it module-wide is a separate
  change that would alter every sample using the form.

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
