/*
    Copyright (C) 2011-2015 de4dot@gmail.com

    This file is part of de4dot.

    de4dot is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    de4dot is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with de4dot.  If not, see <http://www.gnu.org/licenses/>.
*/

using System;
using System.Collections.Generic;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4 {
	// Partial evaluator for .NET Reactor decrypter methods whose key/IV arrays are built across a
	// flattened switch dispatch.
	//
	// The pattern extraction in EncryptedResource reads the arrays out of the IL directly, which works
	// while each element is written once. Newer builds defeat that: the decrypter is a ~600-state
	// dispatch loop driven by an arithmetic state variable, individual indices are written several times
	// with different values in different states, and the dispatch header re-reads a static bool that one
	// of the states latches, so which write lands last depends on execution order. Scanning cannot
	// recover that; the state machine has to be run.
	//
	// So run it, abstractly: interpret the method tracking integers, primitive arrays and static
	// primitive fields, follow branches whose condition is known, and stop as soon as something cannot
	// be determined. Anything not modelled becomes Unknown rather than a guess, and an array passed to a
	// method that cannot be interpreted is poisoned, so a partially-understood run yields no array at
	// all instead of a plausible wrong one. The caller only accepts arrays that came out fully written.
	//
	// This is a fallback: it runs only when the normal extraction has already failed, so samples that
	// work today keep taking exactly the path they take today.
	partial class DispatchEvaluator {
		// Neither a value nor CLR null: "this could be anything". Distinct from null so that reference
		// comparisons against null (the opaque predicate DNR leans on) still fold.
		sealed class UnknownValue {
			public static readonly UnknownValue Instance = new UnknownValue();
			UnknownValue() { }
			public override string ToString() => "<unknown>";
		}

		// A tracked primitive array. Set[] records which elements have a known value, so an array that
		// was only partly built is never handed back as if it were complete.
		sealed class ArrayValue {
			public ElementType ElemType;
			public int[] Elems;
			public bool[] Set;
			public bool Poisoned;
			public int Length => Elems.Length;

			// How many elements have a known value. Kept as a counter because the plaintext buffer is
			// written element by element and rescanning it on every write would be quadratic.
			public int SetCount;

			// The contents at the moment the array stopped being trustworthy. The decrypters hand the
			// finished buffer to something that cannot be interpreted - typically wrapping it in a
			// stream - which poisons it, and without this the completed plaintext would be thrown away
			// at the very last step.
			public int[] LastGood;

			public void MarkSet(int index, int value) {
				if (!Set[index]) {
					Set[index] = true;
					SetCount++;
				}
				Elems[index] = value;
			}

			public void MarkUnset(int index) {
				if (Set[index]) {
					Set[index] = false;
					SetCount--;
				}
			}

			// Called before the array is poisoned, so a finished buffer survives being handed off.
			public void KeepIfComplete() {
				if (!Poisoned && SetCount == Length && Length > 0)
					LastGood = (int[])Elems.Clone();
			}

			public ArrayValue(ElementType elemType, int length) {
				ElemType = elemType;
				Elems = new int[length];
				Set = new bool[length];
			}

			public bool IsComplete => !Poisoned && SetCount == Length;

			// The best known contents: the live array if it is still trustworthy, otherwise whatever it
			// held when it was last complete.
			public int[] BestContents => IsComplete ? Elems : LastGood;
		}

		// The result of Assembly.GetName(). The decrypters only ever ask about the assembly they are
		// running inside, so one marker for "this assembly's name" is enough; it exists to give
		// GetPublicKeyToken() something to answer from.
		sealed class AssemblyNameValue {
			public static readonly AssemblyNameValue Instance = new AssemblyNameValue();
			AssemblyNameValue() { }
		}

		// The encrypted resource, as the decrypter sees it. Reactor reads its payload back out of
		// its own assembly through Assembly.GetManifestResourceStream and a BinaryReader, so the
		// bytes are handed to the evaluator up front and those two are answered from them. With the
		// payload readable the decryption loop itself becomes evaluable, which is the whole point:
		// the plaintext comes out of running the decrypter rather than out of reconstructing what it
		// would have computed.
		sealed class StreamValue {
			public readonly byte[] Data;
			// The same bytes as a real stream, for framework calls (see DispatchEvaluator.Host). Both
			// sides move the one position.
			public readonly System.IO.MemoryStream Real;
			public long Position {
				get => Real.Position;
				set => Real.Position = value;
			}
			// Set when a call that may have moved or consumed the stream could not be followed.
			public bool Poisoned;
			public StreamValue(byte[] data) {
				Data = data;
				Real = new System.IO.MemoryStream(data, false);
			}
		}

		sealed class BinaryReaderValue {
			public StreamValue Stream;
			// A real reader over the same stream, created the first time a framework call needs one.
			public System.IO.BinaryReader Host;
			public BinaryReaderValue(StreamValue stream) => Stream = stream;
		}

		// An instance of a type defined in this module. Reactor puts the resource plumbing on small
		// nested helper classes, so without instance state their methods return Unknown and the run
		// stops before it reaches the payload. Only fields are modelled - enough for these helpers,
		// which are plain holders.
		sealed class ObjectValue {
			public TypeDef Type;
			public readonly Dictionary<FieldDef, object> Fields = new Dictionary<FieldDef, object>();
			public ObjectValue(TypeDef type) => Type = type;
		}

		// The result of `ldelema`: a reference to one element of a tracked array. Treating it as
		// opaque would mean poisoning the array on every such load, which is what the decrypters do
		// to their output buffer, so the writes through it are followed instead.
		sealed class ElementRefValue {
			public ArrayValue Array;
			public int Index;
			public ElementRefValue(ArrayValue array, int index) {
				Array = array;
				Index = index;
			}
		}

		// An array of references. Not merged with ArrayValue because the element values are
		// arbitrary tracked objects rather than integers, and none of the byte-level machinery
		// (InitializeArray, block copies, element refs) applies. Reactor keeps its per-type helper
		// tables in these, and reaching the payload means reading one.
		sealed class RefArrayValue {
			public readonly object[] Items;
			public RefArrayValue(int length) {
				Items = new object[length];
				for (int i = 0; i < length; i++)
					Items[i] = null;
			}
		}

		// A string with a known value. Only a few things look at the contents - resource names above
		// all, since a decrypter can read a different resource from the one it was found through -
		// and everything else treats it as an opaque live reference.
		sealed class StringValue {
			public readonly string Value;
			public StringValue(string value) => Value = value;
		}

		// A non-null reference whose only relevant property is that it exists - for example the
		// assembly's entry point, which the decrypters only ever compare with null.
		sealed class OpaqueValue {
			public readonly string What;
			public OpaqueValue(string what) => What = what;
		}

		// The result of `ldtoken <field>`, so InitializeArray can find the RVA data.
		sealed class FieldTokenValue {
			public FieldDef Field;
			public FieldTokenValue(FieldDef field) => Field = field;
		}

		enum RunResult {
			Completed,	// hit a ret
			Aborted,	// hit something indeterminate; caller decides what that means
		}

		// The decrypter walks its whole payload, so the step count scales with the resource: a few
		// hundred KB is tens of millions of steps. The step cap only stops a runaway loop; the time
		// limit is what actually bounds a hopeless run, so a large sample cannot hang a de4dot run.
		const int MAX_STEPS = 400000000;
		const int MAX_MILLISECONDS = 60000;
		const int MAX_DEPTH = 12;
		const int MAX_STACK = 512;
		const int MAX_ARRAY_LENGTH = 8000000;

		readonly ModuleDefMD module;
		readonly int pointerSize;
		readonly byte[] resourceData;
		readonly Dictionary<FieldDef, object> statics = new Dictionary<FieldDef, object>();
		readonly List<ArrayValue> createdArrays = new List<ArrayValue>();
		int steps;
		readonly System.Diagnostics.Stopwatch clock = System.Diagnostics.Stopwatch.StartNew();
		// Instruction -> index, kept per method: a callee inside the decryption loop is entered once
		// per block of payload, and rebuilding the map each time dominates everything else.
		readonly Dictionary<MethodDef, Dictionary<Instruction, int>> indexMaps =
			new Dictionary<MethodDef, Dictionary<Instruction, int>>();
		// Where the run stopped, for -vv. Only the first stop is interesting: later ones are
		// consequences of it.
		string abortReason;
		// Set only by RunReader: lets newobj build instances of the module's value types. They are
		// modelled as references, which is wrong once a struct is copied and one copy is written, so the
		// decrypter runs keep refusing them; a reader helper only builds a struct and returns it.
		bool allowValueTypeObjects;

		DispatchEvaluator(ModuleDefMD module, int pointerSize, byte[] resourceData) {
			this.module = module;
			this.pointerSize = pointerSize;
			this.resourceData = resourceData;
		}

		// Interpret `method` and return every primitive array it fully built, in creation order.
		// Returns null if nothing usable came out.
		//
		// IntPtr.Size is a real fork in these decrypters (they branch between an x86 and an x64 path) and
		// an AnyCPU image does not pin it down, so both are tried and the first that yields complete
		// arrays wins. Nothing is mutated, so re-running is free of side effects.
		public static List<byte[]> Evaluate(ModuleDefMD module, MethodDef method, byte[] resourceData = null) =>
			Evaluate(module, method, resourceData, null, null);

		// As above, with concrete values for the method's int parameters (null entries stay Unknown),
		// and a caller-supplied test for which run to keep. Some decrypters take a different path
		// depending on an argument; trying a value is only sound because `accept` validates the
		// result, so a wrong path is rejected rather than trusted.
		public static List<byte[]> Evaluate(ModuleDefMD module, MethodDef method, byte[] resourceData,
			int?[] intArgs, Func<List<byte[]>, bool> accept) {
			if (module == null || method == null || !method.HasBody)
				return null;
			foreach (int pointerSize in new[] { 8, 4 }) {
				var result = new DispatchEvaluator(module, pointerSize, resourceData).EvaluateOnce(method, intArgs);
				if (result != null && result.Count > 0 && (accept == null || accept(result)))
					return result;
			}
			return null;
		}

		// Runs one of the runtime's own reader helpers over `data`: `readerCtor` wraps a Stream (the
		// runtime's reader class), and `reader` takes such a wrapper and returns an object whose instance
		// fields are all Int32. Returns those fields in declaration order, plus how many bytes were read,
		// or null if any of it could not be determined.
		public static int[] RunReader(ModuleDefMD module, MethodDef readerCtor, MethodDef reader, byte[] data, out long bytesRead) {
			bytesRead = 0;
			if (module == null || readerCtor?.DeclaringType == null || reader == null || !reader.HasBody || data == null)
				return null;
			var ev = new DispatchEvaluator(module, 8, null) { allowValueTypeObjects = true };
			try {
				var stream = new StreamValue(data);
				var wrapper = new ObjectValue(readerCtor.DeclaringType);
				if (readerCtor.HasBody && ev.Run(readerCtor, new object[] { wrapper, stream }, 1, out _) != RunResult.Completed)
					return null;
				if (ev.Run(reader, new object[] { wrapper }, 1, out object result) != RunResult.Completed || stream.Poisoned)
					return null;
				if (result is not ObjectValue obj)
					return null;
				var fields = obj.Type.Fields.Where(f => !f.IsStatic).ToList();
				if (fields.Count == 0)
					return null;
				var values = new int[fields.Count];
				for (int i = 0; i < values.Length; i++) {
					if (fields[i].FieldType.ElementType != ElementType.I4 || !obj.Fields.TryGetValue(fields[i], out object v) || v is not int iv)
						return null;
					values[i] = iv;
				}
				bytesRead = stream.Position;
				return values;
			}
			catch (Exception ex) when (ex is InvalidOperationException || ex is ArgumentException || ex is NullReferenceException ||
				ex is IndexOutOfRangeException || ex is InvalidCastException || ex is System.IO.IOException) {
				return null;
			}
		}

		List<byte[]> EvaluateOnce(MethodDef method, int?[] intArgs) {
			try {
				// Seed the static fields the decrypter reads. A cctor that does not run to completion
				// leaves the rest of the type's statics indeterminate rather than at their default value,
				// which would be a guess.
				if (method.DeclaringType != null) {
					cctorsRun.Add(method.DeclaringType);
					var cctor = method.DeclaringType.FindStaticConstructor();
					if (cctor != null && cctor != method && cctor.HasBody) {
						if (Run(cctor, Array.Empty<object>(), 1, out _) == RunResult.Aborted)
							MarkRemainingStaticsUnknown(method.DeclaringType);
					}
				}

				var args = new object[method.Parameters.Count];
				for (int i = 0; i < args.Length; i++) {
					int? given = intArgs != null && i < intArgs.Length ? intArgs[i] : null;
					args[i] = given.HasValue && method.Parameters[i].Type.ElementType == ElementType.I4
						? (object)given.Value : UnknownValue.Instance;
				}
				Run(method, args, 1, out _);
				if (hostRefusals.Count > 0)
					Logger.vv("DNR dispatch evaluator: framework calls refused: {0}", string.Join(" | ", hostRefusals));
				Logger.vv("DNR dispatch evaluator (pointer size {0}): steps={1} arrays={2} stop: {3}",
					pointerSize, steps, createdArrays.Count, abortReason ?? "ran to completion");
			}
			catch {
				// Fall through to whatever was completed before the failure.
			}

			var arrays = new List<byte[]>();
			foreach (var arr in createdArrays) {
				if (arr.Length == 0)
					continue;
				if (arr.ElemType != ElementType.U1 && arr.ElemType != ElementType.I1)
					continue;
				var contents = arr.BestContents;
				if (contents == null)
					continue;
				var bytes = new byte[arr.Length];
				for (int i = 0; i < bytes.Length; i++)
					bytes[i] = (byte)contents[i];
				arrays.Add(bytes);
			}
			return arrays.Count > 0 ? arrays : null;
		}

		void MarkRemainingStaticsUnknown(TypeDef type) {
			if (type == null)
				return;
			foreach (var field in type.Fields) {
				if (field.IsStatic && !statics.ContainsKey(field))
					statics[field] = UnknownValue.Instance;
			}
		}

		// The last instructions actually executed before the run stopped. The static neighbours of the
		// stop are useless in a flattened method - every state is somewhere else in the body - so keep
		// a ring of what really ran. References only; formatting happens once, on abort.
		const int TRACE_SIZE = 24;
		readonly Instruction[] trace = new Instruction[TRACE_SIZE];
		int traceNext;

		RunResult Abort(MethodDef method, Instruction instr, string why) {
			if (abortReason == null) {
				var recent = new System.Text.StringBuilder();
				for (int i = 0; i < TRACE_SIZE; i++) {
					var traced = trace[(traceNext + i) % TRACE_SIZE];
					if (traced == null)
						continue;
					recent.AppendFormat("IL_{0:X4} {1} {2} | ", traced.Offset, traced.OpCode.Name,
						traced.Operand is Instruction ? "<target>" : traced.Operand);
				}
				abortReason = string.Format("{0} at IL_{1:X4} ({2}) in {3}{4}trace: {5}", why,
					instr?.Offset ?? 0, instr?.OpCode?.Name ?? "?", method, System.Environment.NewLine, recent);
			}
			return RunResult.Aborted;
		}

		RunResult Run(MethodDef method, object[] args, int depth, out object returnValue) {
			returnValue = UnknownValue.Instance;
			if (depth > MAX_DEPTH || method == null || !method.HasBody || method.Body.Instructions.Count == 0)
				return RunResult.Aborted;

			var instrs = method.Body.Instructions;
			if (!indexMaps.TryGetValue(method, out var indexOf)) {
				indexOf = new Dictionary<Instruction, int>(instrs.Count);
				for (int i = 0; i < instrs.Count; i++)
					indexOf[instrs[i]] = i;
				indexMaps[method] = indexOf;
			}

			// Entering a cctor counts as having run it, whether it was reached through EnsureCctorRun or
			// called directly, so a static read inside it does not start the cctor again.
			if (method.IsStaticConstructor && method.DeclaringType != null)
				cctorsRun.Add(method.DeclaringType);

			var locals = new object[method.Body.Variables.Count];
			for (int i = 0; i < locals.Length; i++)
				locals[i] = DefaultValue(method.Body.Variables[i].Type);
			var stack = new List<object>();

			int pc = 0;
			while (pc >= 0 && pc < instrs.Count) {
				if (++steps > MAX_STEPS || stack.Count > MAX_STACK)
					return Abort(method, instrs[pc], "budget exhausted");
				if ((steps & 0xFFFFF) == 0 && clock.ElapsedMilliseconds > MAX_MILLISECONDS)
					return Abort(method, instrs[pc], "time limit reached");

				var instr = instrs[pc];
				var code = instr.OpCode.Code;
				trace[traceNext] = instr;
				traceNext = (traceNext + 1) % TRACE_SIZE;

				// `leave` is how a protected region is exited on the normal path (the decrypter and its
				// cctor both wrap work in try/catch). Following it is right as long as no finally or fault
				// handler would run on the way out, which is not modelled.
				if (code == Code.Leave || code == Code.Leave_S) {
					var leaveTarget = instr.Operand as Instruction;
					if (!CrossesNoFinally(method, indexOf, pc, leaveTarget))
						return Abort(method, instr, "leave crosses a finally/fault handler");
					stack.Clear();
					if (!Jump(leaveTarget, indexOf, ref pc))
						return Abort(method, instr, "unresolved leave target");
					continue;
				}

				// Branches first: an indeterminate condition is where the evaluation has to stop, because
				// continuing down either arm would be inventing an execution the program may not perform.
				if (instr.OpCode.FlowControl == FlowControl.Branch ||
				    instr.OpCode.FlowControl == FlowControl.Cond_Branch) {
					if (!TryBranch(instr, code, stack, indexOf, ref pc))
						return Abort(method, instr, "indeterminate branch");
					continue;
				}

				switch (code) {
				case Code.Nop:
				case Code.Break:
					break;

				case Code.Ret:
					if (method.MethodSig != null && method.MethodSig.RetType != null &&
					    method.MethodSig.RetType.ElementType != ElementType.Void)
						returnValue = Pop(stack);
					return RunResult.Completed;

				case Code.Dup: {
					var value = Peek(stack);
					Push(stack, value);
					break;
				}
				case Code.Pop:
					Pop(stack);
					break;

				case Code.Ldnull:
					Push(stack, null);
					break;

				case Code.Ldstr:
					Push(stack, instr.Operand is string literal ? (object)new StringValue(literal) : UnknownValue.Instance);
					break;

				case Code.Ldtoken: {
					var field = (instr.Operand as IField).ResolveFieldDef();
					Push(stack, field != null ? (object)new FieldTokenValue(field) : UnknownValue.Instance);
					break;
				}

				case Code.Sizeof: {
					var type = (instr.Operand as ITypeDefOrRef)?.FullName;
					Push(stack, type == "System.IntPtr" || type == "System.UIntPtr"
						? (object)pointerSize : UnknownValue.Instance);
					break;
				}

				case Code.Ldarg:
				case Code.Ldarg_S:
				case Code.Ldarg_0:
				case Code.Ldarg_1:
				case Code.Ldarg_2:
				case Code.Ldarg_3: {
					int index = GetArgIndex(instr, method);
					Push(stack, index >= 0 && index < args.Length ? args[index] : UnknownValue.Instance);
					break;
				}
				case Code.Starg:
				case Code.Starg_S: {
					int index = GetArgIndex(instr, method);
					var value = Pop(stack);
					if (index >= 0 && index < args.Length)
						args[index] = value;
					break;
				}

				case Code.Ldloc:
				case Code.Ldloc_S:
				case Code.Ldloc_0:
				case Code.Ldloc_1:
				case Code.Ldloc_2:
				case Code.Ldloc_3: {
					int index = GetLocalIndex(instr, method);
					Push(stack, index >= 0 && index < locals.Length ? locals[index] : UnknownValue.Instance);
					break;
				}
				case Code.Stloc:
				case Code.Stloc_S:
				case Code.Stloc_0:
				case Code.Stloc_1:
				case Code.Stloc_2:
				case Code.Stloc_3: {
					int index = GetLocalIndex(instr, method);
					var value = Pop(stack);
					if (index >= 0 && index < locals.Length)
						locals[index] = value;
						break;
				}

				// Taking an address means something else can write through it, so give up on tracking
				// whatever it points at rather than trusting a value that may be stale.
				case Code.Ldloca:
				case Code.Ldloca_S: {
					int index = GetLocalIndex(instr, method);
					if (index >= 0 && index < locals.Length) {
						Poison(locals[index]);
						locals[index] = UnknownValue.Instance;
					}
					Push(stack, UnknownValue.Instance);
					break;
				}
				case Code.Ldarga:
				case Code.Ldarga_S: {
					int index = GetArgIndex(instr, method);
					if (index >= 0 && index < args.Length) {
						Poison(args[index]);
						args[index] = UnknownValue.Instance;
					}
					Push(stack, UnknownValue.Instance);
					break;
				}
				case Code.Ldsflda:
				case Code.Ldflda:
				case Code.Ldelema: {
					if (code == Code.Ldsflda) {
						var field = (instr.Operand as IField).ResolveFieldDef();
						if (field != null) {
							Poison(GetStatic(field));
							statics[field] = UnknownValue.Instance;
						}
					}
					else if (code == Code.Ldelema) {
						var index = Pop(stack);
						var target = Pop(stack);
						if (target is ArrayValue arr && !arr.Poisoned && index is int i && i >= 0 && i < arr.Length) {
							Push(stack, new ElementRefValue(arr, i));
							break;
						}
						Poison(target);
					}
					else
						Pop(stack);
					Push(stack, UnknownValue.Instance);
					break;
				}

				case Code.Ldsfld: {
					var field = (instr.Operand as IField).ResolveFieldDef();
					if (field != null)
						EnsureCctorRun(field.DeclaringType, depth);
					Push(stack, field != null ? GetStatic(field) : UnknownValue.Instance);
					break;
				}
				case Code.Stsfld: {
					var field = (instr.Operand as IField).ResolveFieldDef();
					var value = Pop(stack);
					if (field != null)
						statics[field] = value;
					break;
				}
				case Code.Ldfld: {
					var target = Pop(stack);
					var field = (instr.Operand as IField).ResolveFieldDef();
					if (target is ObjectValue obj && field != null)
						Push(stack, obj.Fields.TryGetValue(field, out object held) ? held : DefaultValue(field.FieldSig?.Type));
					else
						Push(stack, UnknownValue.Instance);
					break;
				}
				case Code.Stfld: {
					var value = Pop(stack);
					var target = Pop(stack);
					var field = (instr.Operand as IField).ResolveFieldDef();
					if (target is ObjectValue obj && field != null)
						obj.Fields[field] = value;
					break;
				}

				case Code.Newarr: {
					var length = Pop(stack);
					var elemType = (instr.Operand as ITypeDefOrRef).ToTypeSig().RemovePinnedAndModifiers()?.ElementType ?? ElementType.End;
					// The plaintext buffer is as large as the encrypted payload, so the cap has to clear a
					// whole resource, not just a key. It exists only to stop a bogus length allocating
					// without bound; a tracked element costs five bytes.
					if (length is int size && size >= 0 && size <= MAX_ARRAY_LENGTH && IsTrackedElementType(elemType)) {
						var arr = new ArrayValue(elemType, size);
						createdArrays.Add(arr);
						Push(stack, arr);
					}
					else if (length is int refSize && refSize >= 0 && refSize <= MAX_ARRAY_LENGTH && IsReferenceElementType(elemType))
						Push(stack, new RefArrayValue(refSize));
					else
						Push(stack, UnknownValue.Instance);
					break;
				}

				case Code.Ldlen: {
					var target = Pop(stack);
					if (target is RefArrayValue refArray) {
						Push(stack, refArray.Items.Length);
						break;
					}
					Push(stack, target is ArrayValue arr2 && !arr2.Poisoned ? (object)arr2.Length : UnknownValue.Instance);
					break;
				}

				case Code.Stelem_Ref: {
					var value = Pop(stack);
					var index = Pop(stack);
					var target = Pop(stack);
					if (target is RefArrayValue refArray && index is int i && i >= 0 && i < refArray.Items.Length)
						refArray.Items[i] = value;
					break;
				}

				case Code.Ldelem_Ref: {
					var index = Pop(stack);
					var target = Pop(stack);
					if (target is RefArrayValue refArray && index is int i && i >= 0 && i < refArray.Items.Length)
						Push(stack, refArray.Items[i]);
					else
						Push(stack, UnknownValue.Instance);
					break;
				}

				case Code.Stelem_I1:
				case Code.Stelem_I2:
				case Code.Stelem_I4:
				case Code.Stelem: {
					var value = Pop(stack);
					var index = Pop(stack);
					var target = Pop(stack);
					if (target is ArrayValue arr && !arr.Poisoned) {
						if (index is int i && value is int v && i >= 0 && i < arr.Length) {
							arr.MarkSet(i, Truncate(arr.ElemType, v));
						}
						else {
							// An unknown index or value could have landed anywhere in the array.
							arr.KeepIfComplete();
							arr.Poisoned = true;
						}
					}
					break;
				}

				case Code.Ldelem_U1:
				case Code.Ldelem_I1:
				case Code.Ldelem_U2:
				case Code.Ldelem_I2:
				case Code.Ldelem_U4:
				case Code.Ldelem_I4:
				case Code.Ldelem: {
					var index = Pop(stack);
					var target = Pop(stack);
					if (target is ArrayValue arr && !arr.Poisoned && index is int i &&
					    i >= 0 && i < arr.Length && arr.Set[i])
						Push(stack, SignExtend(code, arr.Elems[i]));
					else
						Push(stack, UnknownValue.Instance);
					break;
				}

				case Code.Call:
				case Code.Callvirt:
				case Code.Newobj:
					if (!EmulateCall(instr, code, stack, depth))
						return Abort(method, instr, "uninterpretable call");
					break;

				default:
					if (instr.IsLdcI4()) {
						Push(stack, instr.GetLdcI4Value());
						break;
					}
					if (code == Code.Ldc_I8) {
						Push(stack, (long)instr.Operand);
						break;
					}
					if (code == Code.Ldc_R4) {
						Push(stack, (double)(float)instr.Operand);
						break;
					}
					if (code == Code.Ldc_R8) {
						Push(stack, (double)instr.Operand);
						break;
					}
					if (EmulateSimple(code, stack))
						break;
					// Not modelled precisely. Rather than stop, apply the opcode's declared stack effect and
					// call the result Unknown, poisoning whatever it was handed in case it wrote to it. That
					// is always weaker than the truth, never a guess. Control flow is excluded: inventing a
					// path is exactly what must not happen.
					if (instr.OpCode.FlowControl != FlowControl.Next && instr.OpCode.FlowControl != FlowControl.Meta)
						return Abort(method, instr, "unmodelled control flow");
					if (!ApplyDeclaredStackEffect(instr, stack))
						return Abort(method, instr, "unmodelled opcode");
					break;
				}

				pc++;
			}
			return RunResult.Aborted;
		}

		// Arithmetic, bitwise, conversions and comparisons over known integers. Anything with an unknown
		// operand yields Unknown; anything not modelled aborts the run.
		bool EmulateSimple(Code code, List<object> stack) {
			switch (code) {
			case Code.Add: case Code.Add_Ovf: case Code.Add_Ovf_Un:
			case Code.Sub: case Code.Sub_Ovf: case Code.Sub_Ovf_Un:
			case Code.Mul: case Code.Mul_Ovf: case Code.Mul_Ovf_Un:
			case Code.Div: case Code.Div_Un:
			case Code.Rem: case Code.Rem_Un:
			case Code.And: case Code.Or: case Code.Xor:
			case Code.Shl: case Code.Shr: case Code.Shr_Un:
			case Code.Ceq: case Code.Cgt: case Code.Cgt_Un:
			case Code.Clt: case Code.Clt_Un: {
				var right = Pop(stack);
				var left = Pop(stack);
				Push(stack, BinaryOp(code, left, right));
				return true;
			}

			case Code.Neg: {
				var value = Pop(stack);
				Push(stack, value is int i ? (object)unchecked(-i) : value is long l ? (object)unchecked(-l) : UnknownValue.Instance);
				return true;
			}
			case Code.Not: {
				var value = Pop(stack);
				Push(stack, value is int i ? (object)(~i) : value is long l ? (object)(~l) : UnknownValue.Instance);
				return true;
			}

			case Code.Conv_I1: case Code.Conv_U1:
			case Code.Conv_I2: case Code.Conv_U2:
			case Code.Conv_I4: case Code.Conv_U4: {
				var value = Pop(stack);
				if (value is long l)
					value = unchecked((int)l);
				else if (value is double d)
					value = code == Code.Conv_U4 ? unchecked((int)(uint)d) : unchecked((int)d);
				Push(stack, value is int i ? (object)ConvertTo(code, i) : UnknownValue.Instance);
				return true;
			}
			// A native int is whatever the assumed bitness says it is; track it as 64-bit either way,
			// which is exact for both since the narrower value fits.
			case Code.Conv_I: case Code.Conv_U:
			case Code.Conv_I8: case Code.Conv_U8: {
				var value = Pop(stack);
				if (value is int i)
					Push(stack, code == Code.Conv_U8 || code == Code.Conv_U ? (object)(long)(uint)i : (long)i);
				else if (value is long l)
					Push(stack, l);
				else if (value is double d)
					Push(stack, code == Code.Conv_U8 || code == Code.Conv_U ? unchecked((long)(ulong)d) : unchecked((long)d));
				else
					Push(stack, UnknownValue.Instance);
				return true;
			}
			// The decrypters round integers through a double (conv.r.un; conv.r8; conv.u4) as an
			// obfuscated identity, so the conversions have to be exact rather than Unknown.
			case Code.Conv_R_Un: {
				var value = Pop(stack);
				if (value is int i)
					Push(stack, (double)(uint)i);
				else if (value is long l)
					Push(stack, (double)(ulong)l);
				else
					Push(stack, UnknownValue.Instance);
				return true;
			}
			case Code.Conv_R4: case Code.Conv_R8: {
				var value = Pop(stack);
				double? converted = value is int i ? i : value is long l ? l : value is double d ? d : (double?)null;
				if (converted == null)
					Push(stack, UnknownValue.Instance);
				else
					Push(stack, code == Code.Conv_R4 ? (double)(float)converted.Value : converted.Value);
				return true;
			}

			// A cast that would fail throws, which is not followed, so on the path being evaluated it
			// succeeded and the reference is unchanged.
			case Code.Castclass: {
				var value = Pop(stack);
				Push(stack, value == null || IsLiveReference(value) ? value : UnknownValue.Instance);
				return true;
			}
			case Code.Box: {
				var value = Pop(stack);
				Push(stack, value is UnknownValue ? value : IsLiveReference(value) || value == null ? value : new BoxedValue(value));
				return true;
			}
			case Code.Unbox_Any: {
				var value = Pop(stack);
				Push(stack, value is BoxedValue boxed ? boxed.Inner : IsLiveReference(value) ? value : UnknownValue.Instance);
				return true;
			}
			case Code.Isinst:
			case Code.Unbox:
				Pop(stack);
				Push(stack, UnknownValue.Instance);
				return true;

			case Code.Ldind_I1: case Code.Ldind_U1:
			case Code.Ldind_I2: case Code.Ldind_U2:
			case Code.Ldind_I4: case Code.Ldind_U4: {
				var address = Pop(stack);
				if (address is ElementRefValue elemRef && !elemRef.Array.Poisoned && elemRef.Array.Set[elemRef.Index])
					Push(stack, elemRef.Array.Elems[elemRef.Index]);
				else
					Push(stack, UnknownValue.Instance);
				return true;
			}
			case Code.Ldind_I8: case Code.Ldind_I:
			case Code.Ldind_R4: case Code.Ldind_R8: case Code.Ldind_Ref:
				Pop(stack);
				Push(stack, UnknownValue.Instance);
				return true;

			case Code.Stind_I1: case Code.Stind_I2: case Code.Stind_I4: {
				var value = Pop(stack);
				var address = Pop(stack);
				if (address is ElementRefValue elemRef && !elemRef.Array.Poisoned) {
					if (value is int written) {
						elemRef.Array.MarkSet(elemRef.Index, Truncate(elemRef.Array.ElemType, written));
					}
					else
						elemRef.Array.MarkUnset(elemRef.Index);
				}
				return true;
			}
			case Code.Stind_I8: case Code.Stind_I:
			case Code.Stind_R4: case Code.Stind_R8: case Code.Stind_Ref: {
				Pop(stack);
				var address = Pop(stack);
				// A wider store through a byte element reaches its neighbours too; give up on the array.
				if (address is ElementRefValue elemRef) {
					elemRef.Array.KeepIfComplete();
					elemRef.Array.Poisoned = true;
				}
				return true;
			}

			case Code.Constrained:
			case Code.Volatile:
			case Code.Readonly:
			case Code.Unaligned:
			case Code.Tailcall:
				return true;

			default:
				// Unmodelled: exception handling, indirect calls, pointer arithmetic, ldftn, and so on.
				return false;
			}
		}

		// Pop and push what the opcode says it does, with Unknown results. Returns false when the
		// effect is not statically known (a "pop everything" opcode), which has to stop the run.
		bool ApplyDeclaredStackEffect(Instruction instr, List<object> stack) {
			instr.CalculateStackUsage(out int pushes, out int pops);
			if (pops < 0 || pushes < 0 || pops > stack.Count)
				return false;
			for (int i = 0; i < pops; i++)
				Poison(Pop(stack));
			for (int i = 0; i < pushes; i++)
				Push(stack, UnknownValue.Instance);
			return true;
		}

		object BinaryOp(Code code, object left, object right) {
			if (code == Code.Ceq) {
				// Reference comparisons against null are the shape DNR's opaque predicates use, so fold
				// them even though the operands are not integers.
				if (left == null && right == null)
					return 1;
				if (left == null && IsLiveReference(right) || right == null && IsLiveReference(left))
					return 0;
			}
			// Floating point arithmetic, for the round-trip idiom above.
			if (left is double || right is double) {
				double? leftValue = left is double ld ? ld : left is int li ? li : left is long ll2 ? ll2 : (double?)null;
				double? rightValue = right is double rd ? rd : right is int ri ? ri : right is long rl2 ? rl2 : (double?)null;
				if (leftValue == null || rightValue == null)
					return UnknownValue.Instance;
				return BinaryOpDouble(code, leftValue.Value, rightValue.Value);
			}
			// An operand of either width is fine; the result follows the wider one, as in the CLR.
			if ((left is long || right is long) && (left is long || left is int) && (right is long || right is int))
				return BinaryOp64(code, left is long ll ? ll : (int)left, right is long rl ? rl : (int)right);
			if (!(left is int a) || !(right is int b))
				return UnknownValue.Instance;
			switch (code) {
			case Code.Add: case Code.Add_Ovf: case Code.Add_Ovf_Un: return unchecked(a + b);
			case Code.Sub: case Code.Sub_Ovf: case Code.Sub_Ovf_Un: return unchecked(a - b);
			case Code.Mul: case Code.Mul_Ovf: case Code.Mul_Ovf_Un: return unchecked(a * b);
			case Code.Div:
				if (b == 0 || (a == int.MinValue && b == -1))
					return UnknownValue.Instance;
				return a / b;
			case Code.Div_Un:
				if (b == 0)
					return UnknownValue.Instance;
				return unchecked((int)((uint)a / (uint)b));
			case Code.Rem:
				if (b == 0 || (a == int.MinValue && b == -1))
					return UnknownValue.Instance;
				return a % b;
			case Code.Rem_Un:
				if (b == 0)
					return UnknownValue.Instance;
				return unchecked((int)((uint)a % (uint)b));
			case Code.And: return a & b;
			case Code.Or: return a | b;
			case Code.Xor: return a ^ b;
			case Code.Shl: return unchecked(a << (b & 31));
			case Code.Shr: return unchecked(a >> (b & 31));
			case Code.Shr_Un: return unchecked((int)((uint)a >> (b & 31)));
			case Code.Ceq: return a == b ? 1 : 0;
			case Code.Cgt: return a > b ? 1 : 0;
			case Code.Cgt_Un: return (uint)a > (uint)b ? 1 : 0;
			case Code.Clt: return a < b ? 1 : 0;
			case Code.Clt_Un: return (uint)a < (uint)b ? 1 : 0;
			default: return UnknownValue.Instance;
			}
		}

		static bool IsLiveReference(object value) =>
			value is ArrayValue || value is RefArrayValue || value is ObjectValue || value is StringValue ||
			value is HostValue || value is BoxedValue || value is StreamValue || value is BinaryReaderValue || value is OpaqueValue;

		static object BinaryOpDouble(Code code, double a, double b) {
			switch (code) {
			case Code.Add: return a + b;
			case Code.Sub: return a - b;
			case Code.Mul: return a * b;
			case Code.Div: return a / b;
			case Code.Rem: return a % b;
			case Code.Ceq: return a == b ? 1 : 0;
			case Code.Cgt: case Code.Cgt_Un: return a > b ? 1 : 0;
			case Code.Clt: case Code.Clt_Un: return a < b ? 1 : 0;
			default: return UnknownValue.Instance;
			}
		}

		static object BinaryOp64(Code code, long a, long b) {
			switch (code) {
			case Code.Add: case Code.Add_Ovf: case Code.Add_Ovf_Un: return unchecked(a + b);
			case Code.Sub: case Code.Sub_Ovf: case Code.Sub_Ovf_Un: return unchecked(a - b);
			case Code.Mul: case Code.Mul_Ovf: case Code.Mul_Ovf_Un: return unchecked(a * b);
			case Code.Div:
				return b == 0 || (a == long.MinValue && b == -1) ? UnknownValue.Instance : (object)(a / b);
			case Code.Div_Un:
				return b == 0 ? UnknownValue.Instance : (object)unchecked((long)((ulong)a / (ulong)b));
			case Code.Rem:
				return b == 0 || (a == long.MinValue && b == -1) ? UnknownValue.Instance : (object)(a % b);
			case Code.Rem_Un:
				return b == 0 ? UnknownValue.Instance : (object)unchecked((long)((ulong)a % (ulong)b));
			case Code.And: return a & b;
			case Code.Or: return a | b;
			case Code.Xor: return a ^ b;
			case Code.Shl: return unchecked(a << (int)(b & 63));
			case Code.Shr: return unchecked(a >> (int)(b & 63));
			case Code.Shr_Un: return unchecked((long)((ulong)a >> (int)(b & 63)));
			case Code.Ceq: return a == b ? 1 : 0;
			case Code.Cgt: return a > b ? 1 : 0;
			case Code.Cgt_Un: return (ulong)a > (ulong)b ? 1 : 0;
			case Code.Clt: return a < b ? 1 : 0;
			case Code.Clt_Un: return (ulong)a < (ulong)b ? 1 : 0;
			default: return UnknownValue.Instance;
			}
		}

		// Returns false when the branch cannot be resolved, which ends the run.
		bool TryBranch(Instruction instr, Code code, List<object> stack, Dictionary<Instruction, int> indexOf, ref int pc) {
			switch (code) {
			case Code.Br:
			case Code.Br_S:
				return Jump(instr.Operand as Instruction, indexOf, ref pc);

			case Code.Switch: {
				var value = Pop(stack);
				if (!(value is int index))
					return false;
				var targets = instr.Operand as IList<Instruction>;
				if (targets == null)
					return false;
				if (index < 0 || index >= targets.Count) {
					pc++;			// out of range: falls through, per ECMA-335
					return true;
				}
				return Jump(targets[index], indexOf, ref pc);
			}

			case Code.Brtrue: case Code.Brtrue_S:
			case Code.Brfalse: case Code.Brfalse_S: {
				var value = Pop(stack);
				bool isTrue;
				if (value is int i)
					isTrue = i != 0;
				else if (value is long l)
					isTrue = l != 0;
				else if (value == null)
					isTrue = false;
				else if (IsLiveReference(value))
					isTrue = true;		// a tracked object is a live reference
				else
					return false;
				bool take = code == Code.Brtrue || code == Code.Brtrue_S ? isTrue : !isTrue;
				if (!take) {
					pc++;
					return true;
				}
				return Jump(instr.Operand as Instruction, indexOf, ref pc);
			}

			default: {
				Code compare;
				bool negate = false;
				switch (code) {
				case Code.Beq: case Code.Beq_S: compare = Code.Ceq; break;
				case Code.Bne_Un: case Code.Bne_Un_S: compare = Code.Ceq; negate = true; break;
				case Code.Bgt: case Code.Bgt_S: compare = Code.Cgt; break;
				case Code.Bgt_Un: case Code.Bgt_Un_S: compare = Code.Cgt_Un; break;
				case Code.Blt: case Code.Blt_S: compare = Code.Clt; break;
				case Code.Blt_Un: case Code.Blt_Un_S: compare = Code.Clt_Un; break;
				case Code.Ble: case Code.Ble_S: compare = Code.Cgt; negate = true; break;
				case Code.Ble_Un: case Code.Ble_Un_S: compare = Code.Cgt_Un; negate = true; break;
				case Code.Bge: case Code.Bge_S: compare = Code.Clt; negate = true; break;
				case Code.Bge_Un: case Code.Bge_Un_S: compare = Code.Clt_Un; negate = true; break;
				default: return false;		// leave/endfinally/endfilter/throw: not modelled
				}
				var right = Pop(stack);
				var left = Pop(stack);
				if (!(BinaryOp(compare, left, right) is int result))
					return false;
				bool take = negate ? result == 0 : result != 0;
				if (!take) {
					pc++;
					return true;
				}
				return Jump(instr.Operand as Instruction, indexOf, ref pc);
			}
			}
		}

		// True when leaving `from` for `target` does not exit a try that has a finally or fault
		// handler. Those handlers run on the way out and can write to tracked state, so a leave that
		// crosses one cannot be followed as a plain branch.
		static bool CrossesNoFinally(MethodDef method, Dictionary<Instruction, int> indexOf, int from, Instruction target) {
			if (target == null || !indexOf.TryGetValue(target, out int to))
				return false;
			foreach (var handler in method.Body.ExceptionHandlers) {
				if (handler.HandlerType != ExceptionHandlerType.Finally &&
					handler.HandlerType != ExceptionHandlerType.Fault)
					continue;
				if (handler.TryStart == null || !indexOf.TryGetValue(handler.TryStart, out int tryStart))
					return false;
				int tryEnd = handler.TryEnd == null ? int.MaxValue
					: indexOf.TryGetValue(handler.TryEnd, out int end) ? end : int.MaxValue;
				bool fromInside = from >= tryStart && from < tryEnd;
				bool toInside = to >= tryStart && to < tryEnd;
				if (fromInside && !toInside)
					return false;
			}
			return true;
		}

		static bool Jump(Instruction target, Dictionary<Instruction, int> indexOf, ref int pc) {
			if (target == null || !indexOf.TryGetValue(target, out int index))
				return false;
			pc = index;
			return true;
		}

		// Returns false only when the run cannot continue at all. A call that cannot be interpreted is
		// not fatal: its result becomes Unknown and any array it was handed is poisoned, because it may
		// have written to it.
		bool EmulateCall(Instruction instr, Code code, List<object> stack, int depth) {
			var called = instr.Operand as IMethod;
			if (called == null)
				return false;
			var sig = called.MethodSig;
			if (sig == null)
				return false;

			int argCount = sig.Params.Count;
			if (sig.HasThis && code != Code.Newobj)
				argCount++;
			if (stack.Count < argCount)
				return false;

			var args = new object[argCount];
			for (int i = argCount - 1; i >= 0; i--)
				args[i] = Pop(stack);

			bool hasReturnValue = code == Code.Newobj ||
				(sig.RetType != null && sig.RetType.ElementType != ElementType.Void);

			if (code == Code.Newobj) {
				if (called.DeclaringType?.FullName == "System.IO.BinaryReader" && args.Length >= 1 && args[0] is StreamValue) {
					Push(stack, new BinaryReaderValue(args[0] as StreamValue));
					return true;
				}
				// A MemoryStream over a tracked array is readable, so following it keeps the run alive
				// instead of poisoning the buffer that was just handed to it.
				// Any other MemoryStream constructor - notably the empty, writable one a CryptoStream decrypts
				// into - is left to the framework bridge below.
				if (called.DeclaringType?.FullName == "System.IO.MemoryStream" && args.Length == 1 &&
				    args[0] is ArrayValue backing && !backing.Poisoned && backing.SetCount == backing.Length) {
					var bytes = new byte[backing.Length];
					for (int i = 0; i < bytes.Length; i++)
						bytes[i] = (byte)backing.Elems[i];
					Push(stack, new StreamValue(bytes));
					return true;
				}
				var ctor = called.ResolveMethodDef();
				if (ctor != null && ctor.Module == module && ctor.DeclaringType != null && (allowValueTypeObjects || !ctor.DeclaringType.IsValueType)) {
					var instance = new ObjectValue(ctor.DeclaringType);
					var ctorArgs = new object[args.Length + 1];
					ctorArgs[0] = instance;
					Array.Copy(args, 0, ctorArgs, 1, args.Length);
					if (ctor.HasBody && Run(ctor, ctorArgs, depth + 1, out _) == RunResult.Aborted) {
						// The object may be half-built; anything it was handed may have been written to.
						foreach (var arg in args)
							Poison(arg);
					}
					Push(stack, instance);
					return true;
				}
			}
			else {
				// Calls on a live framework object go straight to the framework; the hand-written models
				// below only understand the evaluator's own stream and reader values.
				bool onHostObject = false;
				foreach (var arg in args) {
					if (arg is HostValue)
						onHostObject = true;
				}
				if (!onHostObject && TryEmulateKnownCall(called, args, out object knownResult, out bool knownPushes)) {
					if (knownPushes)
						Push(stack, knownResult);
					return true;
				}

				var target = called.ResolveMethodDef();
				if (target != null && target.HasBody && target.Module == module) {
					if (Run(target, args, depth + 1, out object returnValue) == RunResult.Completed) {
						if (hasReturnValue)
							Push(stack, returnValue);
						return true;
					}
					// The callee stopped early; it may have half-written anything it was given.
					foreach (var arg in args)
						Poison(arg);
					if (hasReturnValue)
						Push(stack, UnknownValue.Instance);
					return true;
				}
			}

			if (TryHostCall(called, code == Code.Newobj, args, out object hostResult)) {
				if (hasReturnValue)
					Push(stack, hostResult);
				return true;
			}

			foreach (var arg in args)
				Poison(arg);
			if (hasReturnValue)
				Push(stack, UnknownValue.Instance);
			return true;
		}

		// BCL members the decrypters depend on. Everything else stays Unknown.
		bool TryEmulateKnownCall(IMethod called, object[] args, out object result, out bool pushes) {
			result = UnknownValue.Instance;
			pushes = true;
			// A stream whose position can no longer be trusted answers nothing.
			foreach (var arg in args) {
				if (arg is StreamValue { Poisoned: true } || arg is BinaryReaderValue { Stream.Poisoned: true })
					return false;
			}
			switch (called.DeclaringType?.FullName + "::" + called.Name) {
			case "System.IntPtr::get_Size":
			case "System.UIntPtr::get_Size":
				result = pointerSize;
				return true;

			case "System.Environment::get_Is64BitProcess":
			case "System.Environment::get_Is64BitOperatingSystem":
				result = pointerSize == 8 ? 1 : 0;
				return true;

			// DNR mixes the assembly's public key token into the IV (see UsesPublicKeyToken) and checks
			// for its presence to pick a path. Both are answerable from the module being processed.
			// This assumes the assembly under inspection is the one being deobfuscated, which is what
			// these decrypters do; an unsigned assembly yields an empty token, not null, as at runtime.
			// The payload the decrypter is about to read is the resource this EncryptedResource already
			// located, so answer from it whichever overload is used and whatever name is passed.
			case "System.Reflection.Assembly::GetManifestResourceStream": {
				// Open the resource that is actually named when the name is known: a decrypter can read
				// a different resource from the one it was located through. Only when the name itself is
				// unknown fall back to the payload this evaluation was handed.
				var named = args.Length == 2 && args[1] is StringValue resourceName ? FindResource(resourceName.Value) : null;
				if (named != null)
					result = new StreamValue(named);
				else if (!(args.Length == 2 && args[1] is StringValue) && resourceData != null)
					result = new StreamValue(resourceData);
				return true;
			}

			// Integrity probes. De4dot is run over a file on disk, which is also the normal way the
			// program runs, so answer them as that case: the assembly has a location, and it exists.
			case "System.Reflection.Assembly::get_Location":
				result = new StringValue(module.Location ?? string.Empty);
				return true;

			case "System.String::get_Length":
				if (args.Length == 1 && args[0] is StringValue lengthOfString)
					result = lengthOfString.Value.Length;
				return true;

			case "System.IO.File::Exists":
				if (args.Length == 1 && args[0] is StringValue path && !string.IsNullOrEmpty(module.Location) &&
					string.Equals(path.Value, module.Location, StringComparison.OrdinalIgnoreCase))
					result = 1;
				return true;

			case "System.IO.Stream::get_Length":
				if (args.Length == 1 && args[0] is StreamValue lengthOf)
					result = (long)lengthOf.Data.Length;
				return true;

			case "System.IO.Stream::get_Position":
				if (args.Length == 1 && args[0] is StreamValue positionOf)
					result = positionOf.Position;
				return true;

			case "System.IO.Stream::set_Position":
				pushes = false;
				if (args.Length == 2 && args[0] is StreamValue seekIn && args[1] is long newPosition)
					seekIn.Position = newPosition;
				return true;

			case "System.IO.BinaryReader::get_BaseStream":
				if (args.Length == 1 && args[0] is BinaryReaderValue baseStreamOf)
					result = baseStreamOf.Stream;
				return true;

			// The string decrypter reads its payload a field at a time rather than in one block, so
			// the scalar reads matter as much as ReadBytes. All little-endian, as on every platform
			// this runs on.
			case "System.IO.BinaryReader::ReadByte":
			case "System.IO.BinaryReader::ReadSByte":
			case "System.IO.BinaryReader::ReadBoolean":
			case "System.IO.BinaryReader::ReadInt16":
			case "System.IO.BinaryReader::ReadUInt16":
			case "System.IO.BinaryReader::ReadInt32":
			case "System.IO.BinaryReader::ReadUInt32":
			case "System.IO.BinaryReader::ReadInt64":
			case "System.IO.BinaryReader::ReadUInt64":
				if (args.Length == 1 && args[0] is BinaryReaderValue scalarReader && scalarReader.Stream != null)
					result = ReadScalar(scalarReader.Stream, called.Name);
				return true;

			case "System.IO.BinaryReader::ReadBytes":
				if (args.Length == 2 && args[0] is BinaryReaderValue readFrom && args[1] is int count &&
					count >= 0 && readFrom.Stream != null) {
					var stream = readFrom.Stream;
					long available = stream.Data.Length - stream.Position;
					int taken = (int)Math.Min(count, Math.Max(0, available));
					var read = new ArrayValue(ElementType.U1, taken);
					for (int i = 0; i < taken; i++) {
						read.MarkSet(i, stream.Data[stream.Position + i]);
					}
					stream.Position += taken;
					result = read;
				}
				return true;

			// Whether the assembly is an executable. Answerable from the module, and like GetName it
			// assumes the assembly being asked about is the one being deobfuscated.
			case "System.Reflection.Assembly::get_EntryPoint":
				result = module.EntryPoint != null ? new OpaqueValue("entry point") : null;
				return true;

			// Reference comparisons between reflection objects. Only decidable when both sides are null
			// or values this evaluator created, where reference identity is exact.
			case "System.Reflection.MethodInfo::op_Equality":
			case "System.Reflection.MethodBase::op_Equality":
			case "System.Reflection.Assembly::op_Equality":
			case "System.Type::op_Equality":
			case "System.Reflection.MethodInfo::op_Inequality":
			case "System.Reflection.MethodBase::op_Inequality":
			case "System.Reflection.Assembly::op_Inequality":
			case "System.Type::op_Inequality":
				if (args.Length == 2 && (args[0] == null || IsLiveReference(args[0])) && (args[1] == null || IsLiveReference(args[1]))) {
					bool same = ReferenceEquals(args[0], args[1]);
					result = called.Name.String == "op_Equality" ? (same ? 1 : 0) : (same ? 0 : 1);
				}
				return true;

			case "System.Reflection.Assembly::GetName":
				result = AssemblyNameValue.Instance;
				return true;

			case "System.Reflection.AssemblyName::GetPublicKeyToken":
				if (args.Length == 1 && ReferenceEquals(args[0], AssemblyNameValue.Instance)) {
					var pkt = module.Assembly?.PublicKeyToken?.Data ?? Array.Empty<byte>();
					var tokenArray = new ArrayValue(ElementType.U1, pkt.Length);
					for (int i = 0; i < pkt.Length; i++) {
						tokenArray.MarkSet(i, pkt[i]);
					}
					result = tokenArray;
				}
				return true;

			case "System.Runtime.CompilerServices.RuntimeHelpers::InitializeArray":
				pushes = false;
				if (args.Length == 2 && args[0] is ArrayValue arr && args[1] is FieldTokenValue token)
					InitializeArray(arr, token.Field);
				else
					Poison(args.Length > 0 ? args[0] : null);
				return true;

			// Marshal.Copy has two shapes: with the array first it is the source and is only read, with
			// the array second it is the destination and is written. Poisoning the source shape would
			// throw away the key array, which the decrypter copies out to unmanaged memory in passing.
			case "System.Runtime.InteropServices.Marshal::Copy":
				pushes = false;
				if (!(called.MethodSig.Params.Count == 4 && called.MethodSig.Params[0] is SZArraySig)) {
					foreach (var arg in args)
						Poison(arg);
				}
				return true;

			// Block copies between two tracked arrays are worth modelling exactly: the decrypters move
			// key material around with them, and poisoning would end the run.
			case "System.Buffer::BlockCopy":
				pushes = false;
				if (args.Length == 5 && args[0] is ArrayValue blockFrom && args[1] is int blockFromOffset &&
					args[2] is ArrayValue blockTo && args[3] is int blockToOffset && args[4] is int blockCount &&
					ElementSize(blockFrom.ElemType) == 1 && ElementSize(blockTo.ElemType) == 1) {
					CopyElements(blockFrom, blockFromOffset, blockTo, blockToOffset, blockCount);
				}
				else if (args.Length == 5)
					Poison(args[2]);
				return true;

			case "System.Array::Copy":
				pushes = false;
				if (args.Length == 3 && args[0] is ArrayValue copyFrom && args[1] is ArrayValue copyTo &&
					args[2] is int copyCount)
					CopyElements(copyFrom, 0, copyTo, 0, copyCount);
				else if (args.Length == 5 && args[0] is ArrayValue copyFrom5 && args[1] is int copyFromIndex &&
					args[2] is ArrayValue copyTo5 && args[3] is int copyToIndex && args[4] is int copyCount5)
					CopyElements(copyFrom5, copyFromIndex, copyTo5, copyToIndex, copyCount5);
				else if (args.Length >= 3)
					Poison(args.Length == 3 ? args[1] : args[2]);
				return true;

			case "System.Array::Reverse":
				pushes = false;
				if (args.Length == 1 && args[0] is ArrayValue toReverse && !toReverse.Poisoned) {
					Array.Reverse(toReverse.Elems);
					Array.Reverse(toReverse.Set);		// SetCount is unchanged by a reversal
				}
				else
					Poison(args.Length > 0 ? args[0] : null);
				return true;

			default:
				return false;
			}
		}

		// Copy between two tracked arrays, carrying across which elements are known. Anything out of
		// range poisons the destination rather than silently copying less.
		// One scalar read, advancing the stream. Returns Unknown at end of stream rather than a
		// zero, because the real call would have thrown and the run must not continue as if it had
		// not.
		static object ReadScalar(StreamValue stream, UTF8String name) {
			int width;
			switch (name) {
			case "ReadByte": case "ReadSByte": case "ReadBoolean": width = 1; break;
			case "ReadInt16": case "ReadUInt16": width = 2; break;
			case "ReadInt32": case "ReadUInt32": width = 4; break;
			case "ReadInt64": case "ReadUInt64": width = 8; break;
			default: return UnknownValue.Instance;
			}
			if (stream.Position < 0 || stream.Position + width > stream.Data.Length)
				return UnknownValue.Instance;
			ulong raw = 0;
			for (int i = 0; i < width; i++)
				raw |= (ulong)stream.Data[stream.Position + i] << (i * 8);
			stream.Position += width;
			switch (name) {
			case "ReadSByte": return (int)(sbyte)raw;
			case "ReadByte": case "ReadBoolean": return (int)(byte)raw;
			case "ReadInt16": return (int)(short)raw;
			case "ReadUInt16": return (int)(ushort)raw;
			case "ReadInt32": case "ReadUInt32": return unchecked((int)(uint)raw);
			default: return unchecked((long)raw);
			}
		}

		byte[] FindResource(string name) {
			foreach (var resource in module.Resources) {
				if (resource is EmbeddedResource embedded && embedded.Name == name)
					return embedded.CreateReader().ToArray();
			}
			return null;
		}

		static void CopyElements(ArrayValue from, int fromIndex, ArrayValue to, int toIndex, int count) {
			if (from.Poisoned || count < 0 || fromIndex < 0 || toIndex < 0 ||
				fromIndex + count > from.Length || toIndex + count > to.Length) {
				to.KeepIfComplete();
				to.Poisoned = true;
				return;
			}
			for (int i = 0; i < count; i++) {
				if (from.Set[fromIndex + i])
					to.MarkSet(toIndex + i, Truncate(to.ElemType, from.Elems[fromIndex + i]));
				else
					to.MarkUnset(toIndex + i);
			}
		}

		static void InitializeArray(ArrayValue arr, FieldDef field) {
			var data = field?.InitialValue;
			int elemSize = ElementSize(arr.ElemType);
			if (data == null || elemSize == 0 || data.Length < arr.Length * elemSize) {
				arr.Poisoned = true;
				return;
			}
			for (int i = 0; i < arr.Length; i++) {
				int value = 0;
				for (int b = 0; b < elemSize; b++)
					value |= data[i * elemSize + b] << (b * 8);
				arr.MarkSet(i, Truncate(arr.ElemType, value));
			}
		}

		// Types whose cctor has been run (or is running). The CLR runs a cctor on first access to
		// the type, and Reactor spreads its tables across several types, so without this a static
		// read returns the default value instead of what the cctor put there - which reads as null
		// and stops the run.
		readonly HashSet<TypeDef> cctorsRun = new HashSet<TypeDef>();

		void EnsureCctorRun(TypeDef type, int depth) {
			if (type == null || !cctorsRun.Add(type))
				return;
			var cctor = type.FindStaticConstructor();
			if (cctor == null || !cctor.HasBody)
				return;
			if (Run(cctor, Array.Empty<object>(), depth + 1, out _) == RunResult.Aborted)
				MarkRemainingStaticsUnknown(type);
		}

		object GetStatic(FieldDef field) {
			if (statics.TryGetValue(field, out object value))
				return value;
			return DefaultValue(field.FieldSig?.Type);
		}

		void Poison(object value) {
			switch (value) {
			case HostValue host:
				host.Poisoned = true;
				return;
			case StreamValue stream:
				stream.Poisoned = true;
				return;
			case BinaryReaderValue reader:
				if (reader.Stream != null)
					reader.Stream.Poisoned = true;
				return;
			}
			if (value is ElementRefValue elemRef)
				value = elemRef.Array;
			if (value is ArrayValue arr) {
				arr.KeepIfComplete();
				arr.Poisoned = true;
			}
		}

		static object DefaultValue(TypeSig type) {
			switch (type.RemovePinnedAndModifiers()?.ElementType ?? ElementType.End) {
			case ElementType.Boolean:
			case ElementType.Char:
			case ElementType.I1:
			case ElementType.U1:
			case ElementType.I2:
			case ElementType.U2:
			case ElementType.I4:
			case ElementType.U4:
				return 0;
			case ElementType.I8:
			case ElementType.U8:
				return 0L;
			case ElementType.Class:
			case ElementType.Object:
			case ElementType.String:
			case ElementType.Array:
			case ElementType.SZArray:
				return null;
			default:
				// 64-bit integers, floats, structs and pointers are not tracked.
				return UnknownValue.Instance;
			}
		}

		static bool IsReferenceElementType(ElementType elemType) {
			switch (elemType) {
			case ElementType.Class:
			case ElementType.Object:
			case ElementType.String:
			case ElementType.SZArray:
			case ElementType.Array:
				return true;
			default:
				return false;
			}
		}

		static bool IsTrackedElementType(ElementType elemType) {
			switch (elemType) {
			case ElementType.I1:
			case ElementType.U1:
			case ElementType.I2:
			case ElementType.U2:
			case ElementType.I4:
			case ElementType.U4:
			case ElementType.Boolean:
			case ElementType.Char:
				return true;
			default:
				return false;
			}
		}

		static int ElementSize(ElementType elemType) {
			switch (elemType) {
			case ElementType.I1:
			case ElementType.U1:
			case ElementType.Boolean:
				return 1;
			case ElementType.I2:
			case ElementType.U2:
			case ElementType.Char:
				return 2;
			case ElementType.I4:
			case ElementType.U4:
				return 4;
			default:
				return 0;
			}
		}

		static int Truncate(ElementType elemType, int value) {
			switch (elemType) {
			case ElementType.I1: return (sbyte)value;
			case ElementType.U1:
			case ElementType.Boolean: return (byte)value;
			case ElementType.I2: return (short)value;
			case ElementType.U2:
			case ElementType.Char: return (ushort)value;
			default: return value;
			}
		}

		// Returns int, not object: a value loaded from an array is an I4 on the evaluation stack, and
		// boxing it as byte/short here would make every later `is int` test fail and turn the value
		// Unknown for no reason.
		static int SignExtend(Code code, int value) {
			switch (code) {
			case Code.Ldelem_I1: return (sbyte)value;
			case Code.Ldelem_U1: return (byte)value;
			case Code.Ldelem_I2: return (short)value;
			case Code.Ldelem_U2: return (ushort)value;
			default: return value;
			}
		}

		static int ConvertTo(Code code, int value) {
			switch (code) {
			case Code.Conv_I1: return (sbyte)value;
			case Code.Conv_U1: return (byte)value;
			case Code.Conv_I2: return (short)value;
			case Code.Conv_U2: return (ushort)value;
			default: return value;
			}
		}

		static int GetArgIndex(Instruction instr, MethodDef method) {
			switch (instr.OpCode.Code) {
			case Code.Ldarg_0: return 0;
			case Code.Ldarg_1: return 1;
			case Code.Ldarg_2: return 2;
			case Code.Ldarg_3: return 3;
			}
			if (instr.Operand is Parameter parameter)
				return parameter.Index;
			return -1;
		}

		static int GetLocalIndex(Instruction instr, MethodDef method) {
			switch (instr.OpCode.Code) {
			case Code.Ldloc_0: case Code.Stloc_0: return 0;
			case Code.Ldloc_1: case Code.Stloc_1: return 1;
			case Code.Ldloc_2: case Code.Stloc_2: return 2;
			case Code.Ldloc_3: case Code.Stloc_3: return 3;
			}
			var local = instr.Operand as Local;
			return local?.Index ?? -1;
		}

		static void Push(List<object> stack, object value) => stack.Add(value);

		static object Pop(List<object> stack) {
			if (stack.Count == 0)
				return UnknownValue.Instance;
			var value = stack[stack.Count - 1];
			stack.RemoveAt(stack.Count - 1);
			return value;
		}

		static object Peek(List<object> stack) => stack.Count == 0 ? UnknownValue.Instance : stack[stack.Count - 1];
	}
}
