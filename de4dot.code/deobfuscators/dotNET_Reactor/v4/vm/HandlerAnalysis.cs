/*
    Copyright (C) 2011-2020 de4dot@gmail.com
                  2025-2026 G DATA Advanced Analytics GmbH

    This file is part of de4dotEx.

    de4dotEx is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    de4dotEx is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with de4dotEx.  If not, see <http://www.gnu.org/licenses/>.
*/

using System;
using System.Collections.Generic;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4.vm;

#nullable enable

// Describes what each VM handler does, independently of how a particular build names or arranges
// it, so that the opcode can be inferred from behaviour (HandlerInference) rather than matched against
// a catalogue of known handler shapes.
//
// The VM's own structure is found from the handlers first (VmModel): the interpreter field holding the
// current instruction's operand, the evaluation stack and its push/pop/peek/count methods, and the
// field holding the instruction pointer. Each handler is then described (HandlerEffect) by
//   - its stack effect on every path that completes (paths ending in `throw` are error paths),
//   - its operand: the type it is unboxed as and everything the operand value flows into,
//   - the framework operations it performs and whether a reflection target is null (static),
//   - the helper that produces its result (the value pushed, or the condition a branch is taken on),
//     and the primitive IL operations that helper's implementations reach,
//   - whether it writes the instruction pointer, and on which outcome of the condition.

internal enum OperandKind { None, Int32, Int64, Single, Double, Int32Array, Other }

[Flags]
internal enum OperandUse {
	None = 0,
	FieldToken = 1 << 0,
	MethodToken = 1 << 1,
	TypeToken = 1 << 2,
	MemberToken = 1 << 3,
	StringToken = 1 << 4,
	SignatureToken = 1 << 5,
	StringIndex = 1 << 6,		// index into the VM's own string table
	Constant = 1 << 7,			// wrapped and pushed as a value
	BranchTarget = 1 << 8,		// written to the instruction pointer
	Slot = 1 << 9,				// index into one of the interpreter's arrays (locals or arguments)
	SlotHolder = 1 << 10,		// passed with the interpreter to a constructor: a reference to a slot
	Other = 1 << 11,
}

internal sealed class VmModel {
	public TypeDef? Interpreter;
	public FieldDef? OperandField;
	public TypeDef? StackType;
	public readonly HashSet<IMethod> Push = new(MethodEqualityComparer.CompareDeclaringTypes);
	public readonly HashSet<IMethod> Pop = new(MethodEqualityComparer.CompareDeclaringTypes);
	public readonly HashSet<IMethod> Peek = new(MethodEqualityComparer.CompareDeclaringTypes);
	public readonly HashSet<IMethod> Count = new(MethodEqualityComparer.CompareDeclaringTypes);
	public FieldDef? InstructionPointer;
	// A cleaned copy of a method, for analysing it by its branches: the interpreter's own routines are
	// still obfuscated (and possibly state-machine flattened) when the VM is analysed.
	public Func<MethodDef, MethodDef>? Clean;
	readonly Dictionary<MethodDef, MethodDef> cleaned = new();
	public MethodDef Cleaned(MethodDef method) {
		if (Clean == null)
			return method;
		if (!cleaned.TryGetValue(method, out var copy))
			cleaned[method] = copy = Clean(method);
		return copy;
	}

	public override string ToString() =>
		$"interpreter={Interpreter?.Name} operand={OperandField?.Name} stack={StackType?.Name} " +
		$"push=[{string.Join(",", Push.Select(m => m.Name))}] pop=[{string.Join(",", Pop.Select(m => m.Name))}] " +
		$"peek=[{string.Join(",", Peek.Select(m => m.Name))}] count=[{string.Join(",", Count.Select(m => m.Name))}] " +
		$"ip={InstructionPointer?.Name}";
}

// A primitive operation a value helper performs on the values' own fields: `ldfld int32 this.v;
// ldfld int32 other.v; cgt`, optionally negated (`ldc.i4.0; ceq`). ThisFirst tells the operand order for
// a binary operation (null for a unary one).
internal readonly struct PrimitiveOp : IEquatable<PrimitiveOp> {
	public readonly Code Op;
	public readonly ElementType Type;
	public readonly bool Negated;
	public readonly bool? ThisFirst;

	public PrimitiveOp(Code op, ElementType type, bool negated, bool? thisFirst) {
		Op = op;
		Type = type;
		Negated = negated;
		ThisFirst = thisFirst;
	}

	public bool Equals(PrimitiveOp other) => Op == other.Op && Type == other.Type && Negated == other.Negated && ThisFirst == other.ThisFirst;
	public override bool Equals(object? obj) => obj is PrimitiveOp other && Equals(other);
	public override int GetHashCode() => ((int)Op * 397 ^ (int)Type * 31) ^ (Negated ? 1 : 0) ^ (ThisFirst is { } f ? (f ? 2 : 4) : 0);

	public override string ToString() =>
		(Negated ? "!" : "") + Op.ToOpCode().Name + ":" + Type + (ThisFirst is { } f ? (f ? "(this,other)" : "(other,this)") : "");
}

internal sealed class HandlerEffect {
	public int VmOpcode;
	public readonly List<string> Notes = new();	// what the analysis could not establish, for the report
	public bool Empty;
	public bool Throws;
	public SortedSet<int> Pops = new();			// per completing path
	public SortedSet<int> Pushes = new();
	public SortedSet<int> Peeks = new();
	public bool ReadsCount;
	public OperandKind Operand;
	public OperandUse Uses;
	public readonly HashSet<FieldDef> SlotArrays = new();
	public readonly HashSet<string> Framework = new();	// "Type::Name/argc"
	public bool NullTarget;							// a reflection Get/SetValue/Invoke on a null target
	public IMethod? ResultHelper;					// produces the pushed value or the branch condition
	public readonly HashSet<Code> CoreOps = new();	// primitive operations the result helper reaches
	public readonly List<PrimitiveOp> Primitive = new();	// what the helper does directly to the values' fields
	public bool WritesIp;
	public bool? IpWhenConditionTrue;				// null: unconditional (or not determined)
	public readonly List<TypeSig> ConstantTypes = new();	// typeof(T) built from a constant token
	public bool PopsHolderTest;						// a popped value is tested for being a reference
	public bool PushesNull;							// pushes a wrapped null
	public bool ThrowsPopped;						// throws the popped value as an exception
	public readonly HashSet<FieldDef> FlagWrites = new();	// interpreter fields (other than the ip) set to a constant
	public bool? NonVirtualCall;					// calls the interpreter's invoke routine: true = `call`
	public bool Dereferences;						// unwraps a popped reference (`ldnull; callvirt object M(Type)`)
	public bool StoresThrough;						// stores the top value through the one below (a VM method on it)
	public List<ElementType>? BlockCall;				// parameter types of a three-argument routine fed by the popped values
	public bool UnwrapsAsOperandType;				// unwraps a popped value as the type its operand names
	public bool FieldReference;						// builds the VM's reference to a field (`newobj R(FieldInfo, object)`)
	public bool Unwraps;							// unwraps a VM value to its object (`ldnull; callvirt object M(Type)`)
	public bool NativeResult;						// the result helper builds the VM's native integer (sized by IntPtr.Size)
	public readonly HashSet<FieldDef> HolderArrays = new();	// interpreter arrays a slot holder refers to

	public int? Pop => Pops.Count == 1 ? Pops.Min : null;
	public int? Push => Pushes.Count == 1 ? Pushes.Min : null;
	public int? Peek => Peeks.Count == 1 ? Peeks.Min : null;

	public bool Calls(string typeAndName) => Framework.Any(f => f.StartsWith(typeAndName + "/"));

	public override string ToString() {
		static string Set(SortedSet<int> s) => s.Count == 0 ? "-" : string.Join("|", s);
		var parts = new List<string> {
			$"pop={Set(Pops)} push={Set(Pushes)} peek={Set(Peeks)}",
			$"operand={Operand}" + (Uses != OperandUse.None ? $"({Uses})" : ""),
		};
		if (Empty) parts.Add("empty");
		if (Throws) parts.Add("throws");
		if (ReadsCount) parts.Add("reads-depth");
		if (WritesIp) parts.Add("writes-ip" + (IpWhenConditionTrue is { } c ? (c ? "(when true)" : "(when false)") : ""));
		if (NullTarget) parts.Add("null-target");
		if (PopsHolderTest) parts.Add("holder-test");
		if (PushesNull) parts.Add("pushes-null");
		if (ThrowsPopped) parts.Add("throws-popped");
		if (FlagWrites.Count > 0) parts.Add("sets-flag=" + string.Join(",", FlagWrites.Select(f => f.Name)));
		if (NonVirtualCall is { } nv) parts.Add(nv ? "invoke(non-virtual)" : "invoke(virtual)");
		if (Dereferences) parts.Add("dereferences");
		if (StoresThrough) parts.Add("stores-through");
		if (Unwraps) parts.Add("unwraps");
		if (FieldReference) parts.Add("field-reference");
		if (BlockCall != null) parts.Add("block-call(" + string.Join(",", BlockCall) + ")");
		if (UnwrapsAsOperandType) parts.Add("unwraps-as-operand-type");
		if (NativeResult) parts.Add("native-result");
		if (HolderArrays.Count > 0) parts.Add("holder-of=" + string.Join(",", HolderArrays.Select(f => f.Name)));
		if (ResultHelper != null) parts.Add($"helper={ResultHelper.Name}");
		if (CoreOps.Count > 0) parts.Add("ops={" + string.Join(",", CoreOps.Select(c => c.ToOpCode().Name).OrderBy(n => n)) + "}");
		if (Primitive.Count > 0) parts.Add("prim={" + string.Join(",", Primitive.Distinct().Select(p => p.ToString()).OrderBy(n => n)) + "}");
		if (ConstantTypes.Count > 0) parts.Add("typeof=" + string.Join(",", ConstantTypes.Select(t => t.FullName)));
		if (Framework.Count > 0) parts.Add("calls={" + string.Join(", ", Framework.OrderBy(f => f)) + "}");
		return string.Join("  ", parts);
	}
}

internal static class HandlerAnalysis {
	const int MaxPaths = 512;
	const int MaxHelperDepth = 4;

	public static VmModel BuildModel(IReadOnlyDictionary<int, VMHandler> handlers) {
		var model = new VmModel();
		var all = handlers.Values.SelectMany(h => h.Instructions).ToList();

		// The operand: an interpreter field declared object, loaded from `this` and unboxed. The field
		// that most handlers read that way.
		var operandFields = new Dictionary<FieldDef, int>();
		for (int i = 1; i + 1 < all.Count; i++) {
			if (all[i - 1].OpCode.Code == Code.Ldarg_0 && all[i].OpCode.Code == Code.Ldfld && all[i].Operand is IField f &&
			    all[i + 1].OpCode.Code is Code.Unbox_Any or Code.Castclass && f.ResolveFieldDef() is { } def &&
			    def.FieldType.ElementType == ElementType.Object) {
				operandFields.TryGetValue(def, out int n);
				operandFields[def] = n + 1;
			}
		}
		model.OperandField = operandFields.OrderByDescending(e => e.Value).Select(e => e.Key).FirstOrDefault();
		model.Interpreter = model.OperandField?.DeclaringType;

		// The stack: the type most handlers make a one-argument void call on, through an interpreter field.
		var stacks = handlers.Values.Select(h => HandlerFacts.StackType(h.Instructions)).Where(t => t != null)
		                     .GroupBy(t => t!.FullName).OrderByDescending(g => g.Count()).FirstOrDefault();
		model.StackType = stacks?.First();
		if (model.StackType != null)
			ClassifyStackMethods(model, all);

		// The instruction pointer: the int32 interpreter field written with a value computed from the operand.
		var ipFields = new Dictionary<FieldDef, int>();
		foreach (var handler in handlers.Values) {
			var instrs = handler.Instructions;
			for (int i = 0; i < instrs.Count; i++) {
				if (instrs[i].OpCode.Code != Code.Stfld || instrs[i].Operand is not IField f || f.ResolveFieldDef() is not { } def ||
				    def.DeclaringType != model.Interpreter || def.FieldType.ElementType != ElementType.I4)
					continue;
				if (DerivesFromOperand(model, instrs, ProducerOf(instrs, i, 1), new HashSet<Local>(OperandLocals(model, instrs)))) {
					ipFields.TryGetValue(def, out int n);
					ipFields[def] = n + 1;
				}
			}
		}
		model.InstructionPointer = ipFields.OrderByDescending(e => e.Value).Select(e => e.Key).FirstOrDefault();
		return model;
	}

	// Push: void M(element). Pop / peek: element M() - a pop changes the stack's state, a peek does not.
	// Count: int32 M() reading the state.
	static void ClassifyStackMethods(VmModel model, List<Instruction> all) {
		var stack = model.StackType!;
		var called = all.Where(i => i.OpCode.Code is Code.Call or Code.Callvirt && i.Operand is IMethod m &&
		                            m.DeclaringType?.FullName == stack.FullName)
		                .Select(i => (IMethod)i.Operand).Distinct(MethodEqualityComparer.CompareDeclaringTypes);
		foreach (var m in called) {
			var sig = m.MethodSig;
			if (sig == null || !sig.HasThis)
				continue;
			if (sig.Params.Count == 1 && sig.RetType.ElementType == ElementType.Void)
				model.Push.Add(m);
			else if (sig.Params.Count == 0 && sig.RetType.ElementType == ElementType.I4)
				model.Count.Add(m);
			else if (sig.Params.Count == 0 && sig.RetType.ElementType == ElementType.Class) {
				// Follow the implementations (the stack may be abstract) for any field write.
				bool writes = Implementations(m).Any(impl => Reaches(impl, i => i.OpCode.Code is Code.Stfld or Code.Stelem_Ref or Code.Stelem_I4 ||
				                                                        i.Operand is IMethod c && c.Name == "RemoveAt", 2));
				(writes ? model.Pop : model.Peek).Add(m);
			}
		}
	}

	public static HandlerEffect Describe(VmModel model, int vmOpcode, VMHandler handler) {
		var effect = new HandlerEffect { VmOpcode = vmOpcode };
		var instrs = handler.Instructions;
		effect.Empty = instrs.All(i => i.OpCode.Code is Code.Nop or Code.Ret or Code.Br or Code.Br_S);
		effect.Throws = instrs.Any(i => i.OpCode.Code == Code.Throw);

		CountPaths(model, handler, effect);
		DescribeOperand(model, instrs, effect);

		foreach (var ins in instrs) {
			if (ins.OpCode.Code is not (Code.Call or Code.Callvirt or Code.Newobj) || ins.Operand is not IMethod m)
				continue;
			var type = m.DeclaringType?.FullName ?? "";
			if (type.StartsWith("System."))
				effect.Framework.Add($"{type}::{m.Name}/{m.MethodSig?.Params.Count ?? 0}");
			if (model.Count.Contains(m))
				effect.ReadsCount = true;
		}
		effect.NullTarget = HasNullReflectionTarget(instrs);
		effect.PopsHolderTest = TestsPoppedValue(model, instrs);
		FindConstantTypes(instrs, effect);
		FindResultHelper(model, handler, effect);
		DescribeMisc(model, instrs, effect);
		return effect;
	}

	static void DescribeMisc(VmModel model, IList<Instruction> instrs, HandlerEffect effect) {
		var pops = instrs.Where(i => i.Operand is IMethod m && model.Pop.Contains(m)).ToList();
		for (int i = 0; i < instrs.Count; i++) {
			var ins = instrs[i];
			// ldnull: push(new Wrapper(null))
			if (ins.Operand is IMethod push && model.Push.Contains(push) && ProducerOf(instrs, i, 1) is int p && p > 0 &&
			    instrs[p].OpCode.Code == Code.Newobj && instrs[p - 1].OpCode.Code == Code.Ldnull &&
			    (instrs[p].Operand as IMethod)?.MethodSig?.Params.Count == 1)
				effect.PushesNull = true;
			// throw (Exception)unwrap(pop())
			if (ins.OpCode.Code == Code.Throw && i > 0 && instrs[i - 1].OpCode.Code is Code.Castclass or Code.Isinst &&
			    (instrs[i - 1].Operand as ITypeDefOrRef)?.FullName == "System.Exception" && pops.Count > 0)
				effect.ThrowsPopped = true;
			// an interpreter flag set to a constant
			if (ins.OpCode.Code == Code.Stfld && ins.Operand is IField f && f.ResolveFieldDef() is { } def &&
			    def.DeclaringType == model.Interpreter && def != model.InstructionPointer && i > 0 && instrs[i - 1].IsLdcI4() &&
			    def.FieldType.ElementType == ElementType.Boolean)
				effect.FlagWrites.Add(def);
			// the interpreter's invoke routine, called with a constant flag
			if (ins.OpCode.Code is Code.Call or Code.Callvirt && ins.Operand is IMethod routine && i > 0 && instrs[i - 1].IsLdcI4() &&
			    routine.MethodSig is { Params.Count: 1 } rs && rs.Params[0].ElementType == ElementType.Boolean &&
			    routine.ResolveMethodDef() is { HasBody: true } rd && rd.DeclaringType == model.Interpreter) {
				var clean = model.Cleaned(rd);
				var trueChecksVirtual = FlagSelectsVirtualCheck(clean);
				if (trueChecksVirtual != null)
					effect.NonVirtualCall = (instrs[i - 1].GetLdcI4Value() != 0) == trueChecksVirtual;
				else
					effect.Notes.Add($"calls {rd.Name}({instrs[i - 1].GetLdcI4Value()}): no test of the flag selecting a MethodBase.IsVirtual check; " +
					                 "flag uses: " + string.Join(" | ", FlagUses(clean)));
			}
			// unwrap a popped reference: `ldnull; callvirt object M(Type)` on a popped value
			if (ins.OpCode.Code == Code.Callvirt && ins.Operand is IMethod deref && i > 0 && instrs[i - 1].OpCode.Code == Code.Ldnull &&
			    deref.MethodSig is { Params.Count: 1 } ds && ds.Params[0].FullName == "System.Type" && ds.RetType.ElementType == ElementType.Object &&
			    ProducerOf(instrs, i, 2) is int r && r >= 0 && instrs[r].Operand is IMethod rp && model.Pop.Contains(rp))
				effect.Dereferences = true;
			if (ins.OpCode.Code == Code.Callvirt && ins.Operand is IMethod unwrap && i > 0 && instrs[i - 1].OpCode.Code == Code.Ldnull &&
			    unwrap.MethodSig is { Params.Count: 1 } us && us.Params[0].FullName == "System.Type" && us.RetType.ElementType == ElementType.Object)
				effect.Unwraps = true;
			if (ins.OpCode.Code == Code.Newobj && ins.Operand is IMethod fr && fr.MethodSig is { Params.Count: 2 } fs &&
			    fs.Params[0].FullName == "System.Reflection.FieldInfo" && fs.Params[1].ElementType == ElementType.Object)
				effect.FieldReference = true;
			// a three-argument routine whose parameters carry the popped values (a block operation)
			if (ins.OpCode.Code is Code.Call or Code.Callvirt && ins.Operand is IMethod block && block.MethodSig is { Params.Count: 3 } bs &&
			    !(block.DeclaringType?.FullName ?? "").StartsWith("System.") && pops.Count >= 3)
				effect.BlockCall = bs.Params.Select(p => p.RemovePinnedAndModifiers().ElementType).ToList();
			// unwrap as the operand's type: `callvirt object M(Type)` given the resolved type
			if (ins.OpCode.Code == Code.Callvirt && ins.Operand is IMethod typed && typed.MethodSig is { Params.Count: 1 } ts &&
			    ts.Params[0].FullName == "System.Type" && ts.RetType.ElementType == ElementType.Object && i > 0 && instrs[i - 1].IsLdloc() &&
			    instrs[i - 1].GetLocal(null) is { } typeLocal &&
			    instrs.Any(s => s.IsStloc() && s.GetLocal(null)?.Index == typeLocal.Index && ProducerOf(instrs, instrs.IndexOf(s), 1) is int rt && rt >= 0 &&
			                    instrs[rt].Operand is IMethod resolve && resolve.Name == "ResolveType"))
				effect.UnwrapsAsOperandType = true;
			// a reference to a slot: `newobj Holder(int32 operand, interpreter)`; which arrays its methods index
			if (ins.OpCode.Code == Code.Newobj && ins.Operand is IMethod hctor && hctor.MethodSig is { Params.Count: 2 } hs &&
			    hs.Params[0].ElementType == ElementType.I4 && hs.Params[1].ToTypeDefOrRef()?.ResolveTypeDef() == model.Interpreter &&
			    hctor.DeclaringType.ResolveTypeDef() is { } holderType)
				foreach (var hm in holderType.Methods.Where(m => m.HasBody))
					for (int k = 0; k < hm.Body.Instructions.Count; k++) {
						var hi = hm.Body.Instructions[k];
						if (!hi.OpCode.Name.StartsWith("ldelem") && !hi.OpCode.Name.StartsWith("stelem"))
							continue;
						hi.CalculateStackUsage(out _, out int hp);
						int arr = ProducerOf(hm.Body.Instructions, k, hp);
						if (arr >= 0 && hm.Body.Instructions[arr].OpCode.Code == Code.Ldfld && hm.Body.Instructions[arr].Operand is IField af &&
						    af.ResolveFieldDef() is { } afd && afd.DeclaringType == model.Interpreter)
							effect.HolderArrays.Add(afd);
					}
			// store through a reference: popped.M(other popped value), a void VM method
			if (ins.OpCode.Code == Code.Callvirt && ins.Operand is IMethod store && store.MethodSig is { Params.Count: 1 } ss &&
			    ss.RetType.ElementType == ElementType.Void && !model.Push.Contains(store) && IsVmHelper(model, store) &&
			    ProducerOf(instrs, i, 2) is int target && target >= 0 && instrs[target].Operand is IMethod tp && model.Pop.Contains(tp))
				effect.StoresThrough = true;
		}
	}

	// In the interpreter's invoke routine, whether a true flag leads to the check of MethodBase.IsVirtual:
	// a non-virtual call of a virtual method needs its own invoker, since reflection always dispatches
	// virtually. Null if the routine does not show that.
	static bool? FlagSelectsVirtualCheck(MethodDef routine) {
		// An unflattened routine keeps its neutralised bookkeeping as nops.
		var instrs = routine.Body.Instructions;
		for (int i = 0; i + 1 < instrs.Count; i++) {
			if (!instrs[i].IsLdarg() || instrs[i].GetParameterIndex() != 1)
				continue;
			int b = i + 1;
			while (b < instrs.Count && instrs[b].OpCode.Code == Code.Nop)
				b++;
			if (b >= instrs.Count)
				continue;
			var br = instrs[b];
			if (br.OpCode.Code is not (Code.Brtrue or Code.Brtrue_S or Code.Brfalse or Code.Brfalse_S) || br.Operand is not Instruction target)
				continue;
			bool onTrueToTarget = br.OpCode.Code is Code.Brtrue or Code.Brtrue_S;
			bool checksAtTarget = ChecksVirtual(instrs, instrs.IndexOf(target));
			bool checksFallThrough = ChecksVirtual(instrs, b + 1);
			if (checksAtTarget != checksFallThrough)
				return checksAtTarget == onTrueToTarget;
		}
		return null;
	}

	static IEnumerable<string> FlagUses(MethodDef routine) {
		var instrs = routine.Body.Instructions;
		for (int i = 0; i < instrs.Count; i++)
			if (instrs[i].IsLdarg() && instrs[i].GetParameterIndex() == 1)
				yield return string.Join("; ", instrs.Skip(i).Take(4).Select(x => x.OpCode.Name + (x.Operand is IMethod m ? " " + m.Name : "")));
	}

	// Whether MethodBase.IsVirtual is tested within the first few real instructions from start, following
	// unconditional branches.
	static bool ChecksVirtual(IList<Instruction> instrs, int start) {
		int seen = 0;
		for (int i = start, hops = 0; i >= 0 && i < instrs.Count && seen < 8; ) {
			var ins = instrs[i];
			if (ins.Operand is IMethod m && m.Name == "get_IsVirtual")
				return true;
			if (ins.OpCode.Code is Code.Br or Code.Br_S && ins.Operand is Instruction next && hops++ < 4) {
				i = instrs.IndexOf(next);
				continue;
			}
			if (ins.OpCode.FlowControl is FlowControl.Branch or FlowControl.Return or FlowControl.Throw)
				break;
			if (ins.OpCode.Code != Code.Nop)
				seen++;
			i++;
		}
		return false;
	}

	// Enumerates the paths from the entry to a `ret`, counting stack calls on each. Loops are taken at
	// most once per path.
	static void CountPaths(VmModel model, VMHandler handler, HandlerEffect effect) {
		var blocks = handler.Blocks;
		if (blocks.Count == 0)
			return;
		int paths = 0;
		var onPath = new bool[blocks.Count];
		void Walk(int b, int pops, int pushes, int peeks) {
			if (paths >= MaxPaths)
				return;
			onPath[b] = true;
			foreach (var ins in blocks[b].Instructions) {
				if (ins.OpCode.Code is not (Code.Call or Code.Callvirt) || ins.Operand is not IMethod m)
					continue;
				if (model.Pop.Contains(m)) pops++;
				else if (model.Push.Contains(m)) pushes++;
				else if (model.Peek.Contains(m)) peeks++;
			}
			var last = blocks[b].Instructions.LastOrDefault();
			var next = blocks[b].Successors.Where(s => !onPath[s]).ToList();
			if (last?.OpCode.Code == Code.Throw) {
				// error path
			}
			else if (last?.OpCode.Code == Code.Ret || next.Count == 0 && !blocks[b].Successors.Any()) {
				paths++;
				effect.Pops.Add(pops);
				effect.Pushes.Add(pushes);
				effect.Peeks.Add(peeks);
			}
			else
				foreach (var s in next)
					Walk(s, pops, pushes, peeks);
			onPath[b] = false;
		}
		Walk(0, 0, 0, 0);
	}

	// The operand: `ldarg.0; ldfld <operand>; unbox.any T` (or `castclass T[]` for a switch table), and
	// everything that value flows into, through locals and arithmetic.
	static void DescribeOperand(VmModel model, IList<Instruction> instrs, HandlerEffect effect) {
		if (model.OperandField == null)
			return;
		for (int i = 0; i + 1 < instrs.Count; i++) {
			if (!IsOperandLoad(model, instrs, i))
				continue;
			var kind = instrs[i + 1].Operand is ITypeDefOrRef t ? t.FullName switch {
				"System.Int32" => OperandKind.Int32,
				"System.Int64" => OperandKind.Int64,
				"System.Single" => OperandKind.Single,
				"System.Double" => OperandKind.Double,
				"System.Int32[]" => OperandKind.Int32Array,
				_ => OperandKind.Other,
			} : OperandKind.Other;
			effect.Operand = effect.Operand == OperandKind.None || effect.Operand == kind ? kind : OperandKind.Other;
		}
		if (effect.Operand == OperandKind.None)
			return;

		var locals = OperandLocals(model, instrs);
		for (int i = 0; i < instrs.Count; i++) {
			var ins = instrs[i];
			ins.CalculateStackUsage(out _, out int pops);
			for (int arg = 0; arg < pops; arg++) {
				int producer = ProducerOf(instrs, i, pops - arg);
				if (!DerivesFromOperand(model, instrs, producer, locals) || IsArithmetic(ins.OpCode.Code) || ins.IsStloc() ||
				    ins.OpCode.Code is Code.Unbox_Any or Code.Castclass or Code.Pop)
					continue;
				effect.Uses |= Use(model, instrs, i, arg, effect);
			}
		}
	}

	static OperandUse Use(VmModel model, IList<Instruction> instrs, int i, int arg, HandlerEffect effect) {
		var ins = instrs[i];
		if (ins.OpCode.Code == Code.Stfld && ins.Operand is IField f && f.ResolveFieldDef() == model.InstructionPointer)
			return OperandUse.BranchTarget;
		if (ins.OpCode.Code == Code.Switch || ins.OpCode.FlowControl == FlowControl.Cond_Branch)
			return OperandUse.None;		// compared, e.g. a switch table's length
		if (ins.OpCode.Name.StartsWith("ldelem") || ins.OpCode.Name.StartsWith("stelem") || ins.OpCode.Code == Code.Ldelema) {
			if (arg == 1 && ProducerOf(instrs, i, ins.OpCode.Name.StartsWith("stelem") ? 3 : 2) is int a && a >= 0 &&
			    instrs[a].OpCode.Code == Code.Ldfld && instrs[a].Operand is IField af && af.ResolveFieldDef() is { } array &&
			    array.DeclaringType == model.Interpreter) {
				effect.SlotArrays.Add(array);
				return OperandUse.Slot;
			}
			return OperandUse.Other;
		}
		if (ins.OpCode.Code is not (Code.Call or Code.Callvirt or Code.Newobj) || ins.Operand is not IMethod m)
			return OperandUse.Other;
		switch (m.DeclaringType?.FullName + "::" + m.Name) {
		case "System.Reflection.Module::ResolveField": return OperandUse.FieldToken;
		case "System.Reflection.Module::ResolveMethod": return OperandUse.MethodToken;
		case "System.Reflection.Module::ResolveType": return OperandUse.TypeToken;
		case "System.Reflection.Module::ResolveMember": return OperandUse.MemberToken;
		case "System.Reflection.Module::ResolveString": return OperandUse.StringToken;
		case "System.Reflection.Module::ResolveSignature": return OperandUse.SignatureToken;
		}
		if (m.Name == "get_Item" && m.DeclaringType?.FullName == "System.Collections.Generic.List`1<System.String>")
			return OperandUse.StringIndex;
		if (ins.OpCode.Code == Code.Newobj && m.MethodSig is { Params.Count: 2 } sig && arg == 0 &&
		    sig.Params[1].ToTypeDefOrRef()?.ResolveTypeDef() == model.Interpreter)
			return OperandUse.SlotHolder;
		if (ins.OpCode.Code == Code.Newobj && m.MethodSig?.Params.Count is 1 or 2 && !(m.DeclaringType?.FullName ?? "").StartsWith("System."))
			return OperandUse.Constant;
		// A token passed to a VM helper that resolves it.
		if (m.ResolveMethodDef() is { } helper && Implementations(helper).Any(impl => Reaches(impl, x => x.Operand is IMethod r &&
		        r.DeclaringType?.FullName == "System.Reflection.Module" && r.Name.StartsWith("Resolve"), 2)))
			return OperandUse.MemberToken;
		return OperandUse.Other;
	}

	static bool IsOperandLoad(VmModel model, IList<Instruction> instrs, int i) =>
		instrs[i].OpCode.Code == Code.Ldfld && instrs[i].Operand is IField f && f.ResolveFieldDef() == model.OperandField &&
		i + 1 < instrs.Count && instrs[i + 1].OpCode.Code is Code.Unbox_Any or Code.Castclass;

	static HashSet<Local> OperandLocals(VmModel model, IList<Instruction> instrs) {
		var locals = new HashSet<Local>();
		bool changed = true;
		while (changed) {
			changed = false;
			for (int i = 0; i < instrs.Count; i++) {
				if (!instrs[i].IsStloc() || instrs[i].GetLocal(null) is not { } local || locals.Contains(local))
					continue;
				if (DerivesFromOperand(model, instrs, ProducerOf(instrs, i, 1), locals)) {
					locals.Add(local);
					changed = true;
				}
			}
		}
		return locals;
	}

	static bool DerivesFromOperand(VmModel model, IList<Instruction> instrs, int producer, HashSet<Local> locals, int depth = 0) {
		if (producer < 0 || depth > 6)
			return false;
		var ins = instrs[producer];
		if (ins.OpCode.Code is Code.Unbox_Any or Code.Castclass)
			return producer > 0 && IsOperandLoad(model, instrs, producer - 1);
		if (ins.IsLdloc())
			return ins.GetLocal(null) is { } l && locals.Contains(l);
		if (IsArithmetic(ins.OpCode.Code) || ins.OpCode.Code is Code.Conv_I4 or Code.Conv_I8 or Code.Conv_U4) {
			ins.CalculateStackUsage(out _, out int pops);
			for (int a = 1; a <= pops; a++)
				if (DerivesFromOperand(model, instrs, ProducerOf(instrs, producer, a), locals, depth + 1))
					return true;
		}
		return false;
	}

	static bool IsArithmetic(Code code) => code is Code.Add or Code.Sub or Code.Mul or Code.Or or Code.And or Code.Xor or Code.Shl or Code.Shr;

	// The instruction producing the n-th value from the top that the instruction at index consumes
	// (n = 1: the top), walking back by stack effect within straight-line code; -1 if not found.
	public static int ProducerOf(IList<Instruction> instrs, int index, int n) {
		int depth = n;
		for (int i = index - 1; i >= 0; i--) {
			var ins = instrs[i];
			if (ins.OpCode.FlowControl is not (FlowControl.Next or FlowControl.Call))
				return -1;
			ins.CalculateStackUsage(out int pushes, out int pops);
			if (depth - pushes <= 0)
				return depth - pushes == 0 || pushes > 0 ? i : -1;
			depth = depth - pushes + pops;
		}
		return -1;
	}

	static bool HasNullReflectionTarget(IList<Instruction> instrs) {
		for (int i = 0; i < instrs.Count; i++) {
			if (instrs[i].Operand is not IMethod m || !(m.DeclaringType?.FullName ?? "").StartsWith("System.Reflection."))
				continue;
			if (m.Name.String is not ("GetValue" or "SetValue" or "Invoke") || m.MethodSig is not { } sig || sig.Params.Count == 0)
				continue;
			int target = ProducerOf(instrs, i, sig.Params.Count);
			if (target >= 0 && instrs[target].OpCode.Code == Code.Ldnull)
				return true;
		}
		return false;
	}

	// A popped value checked for being a reference (an `isinst` of a VM type, or a VM predicate whose
	// only `true` implementation is in a reference-holder type) before use.
	static bool TestsPoppedValue(VmModel model, IList<Instruction> instrs) {
		for (int i = 0; i + 1 < instrs.Count; i++) {
			if (instrs[i].Operand is not IMethod m || !model.Pop.Contains(m))
				continue;
			if (instrs[i + 1].OpCode.Code == Code.Isinst && instrs[i + 1].Operand is ITypeDefOrRef t && !t.FullName.StartsWith("System."))
				return true;
		}
		return false;
	}

	// typeof(T) built from a constant metadata token: `ldc.i4 token; call RuntimeTypeHandle h(int32);
	// call Type::GetTypeFromHandle`.
	static void FindConstantTypes(IList<Instruction> instrs, HandlerEffect effect) {
		for (int i = 0; i + 1 < instrs.Count; i++) {
			if (instrs[i].OpCode.Code == Code.Ldtoken && instrs[i].Operand is ITypeDefOrRef plain &&
			    instrs[i + 1].Operand is IMethod gt && gt.FullName == "System.Type System.Type::GetTypeFromHandle(System.RuntimeTypeHandle)" &&
			    !(i + 2 < instrs.Count && instrs[i + 2].Operand is IMethod module && module.Name == "get_Module"))
				effect.ConstantTypes.Add(plain.ToTypeSig());
		}
		for (int i = 0; i + 2 < instrs.Count; i++) {
			if (!instrs[i].IsLdcI4() || instrs[i + 1].OpCode.Code != Code.Call || instrs[i + 1].Operand is not MethodDef helper ||
			    helper.MethodSig?.RetType.FullName != "System.RuntimeTypeHandle" ||
			    !(instrs[i + 2].Operand is IMethod g && g.FullName == "System.Type System.Type::GetTypeFromHandle(System.RuntimeTypeHandle)"))
				continue;
			// The token helper is also used to reach the module (`typeof(X).Module`); that is not a type operand.
			if (i + 3 < instrs.Count && instrs[i + 3].Operand is IMethod next && next.Name == "get_Module")
				continue;
			if (helper.Module.ResolveToken(instrs[i].GetLdcI4Value()) is ITypeDefOrRef type)
				effect.ConstantTypes.Add(type.ToTypeSig());
		}
	}

	// The helper whose result the handler pushes, or whose boolean result decides an instruction-pointer
	// write; and the primitive operations its implementations reach.
	static void FindResultHelper(VmModel model, VMHandler handler, HandlerEffect effect) {
		var instrs = handler.Instructions;
		IMethod? helper = null;
		for (int i = 0; i < instrs.Count && helper == null; i++) {
			if (instrs[i].Operand is IMethod push && model.Push.Contains(push)) {
				int producer = ProducerOf(instrs, i, 1);
				if (producer >= 0 && instrs[producer].OpCode.Code is Code.Call or Code.Callvirt && instrs[producer].Operand is IMethod h &&
				    IsVmHelper(model, h))
					helper = h;
			}
		}
		// A comparison pushes a constant chosen by a branch on a boolean helper: that helper.
		if (helper == null) {
			var predicates = instrs.Where(i => i.OpCode.Code is Code.Call or Code.Callvirt && i.Operand is IMethod m &&
			                                   IsVmHelper(model, m) && m.MethodSig?.RetType.ElementType == ElementType.Boolean &&
			                                   m.MethodSig.Params.Count == 1)
			                       .Select(i => (IMethod)i.Operand).Distinct(MethodEqualityComparer.CompareDeclaringTypes).ToList();
			// With several: cgt.un on object references is `!=` (CIL's idiom for a null test), so a cgt.un
			// handler tests numbers with an unsigned greater-than helper and references with an inequality
			// helper. The comparison is then the former.
			if (predicates.Count > 1) {
				List<PrimitiveOp> Relations(IMethod m) {
					var prim = new List<PrimitiveOp>();
					foreach (var impl in Implementations(m))
						CollectPrimitive(impl, prim);
					return prim.Where(p => p.ThisFirst != null && p.Type is ElementType.I4 or ElementType.U4 or ElementType.I8 or ElementType.U8).ToList();
				}
				var inequality = predicates.Where(m => Relations(m) is { Count: > 0 } r && r.All(p => p.Op == Code.Ceq && p.Negated)).ToList();
				var unsignedGreater = predicates.Where(m => Relations(m) is { Count: > 0 } r && r.All(p => p.Op == Code.Cgt_Un && !p.Negated)).ToList();
				if (predicates.Count == 2 && inequality.Count == 1 && unsignedGreater.Count == 1)
					predicates = unsignedGreater;
				else
					effect.Notes.Add("several boolean value helpers, so no single result helper: " + string.Join(", ", predicates.Select(m => m.FullName)));
			}
			if (predicates.Count == 1 && !instrs.Any(i => i.Operand is IField f && f.ResolveFieldDef() == model.InstructionPointer))
				helper = predicates[0];
		}
		// A conditional instruction-pointer write: the branch deciding whether the block writing it runs.
		var blocks = handler.Blocks;
		for (int b = 0; b < blocks.Count; b++) {
			var ins = blocks[b].Instructions;
			if (!ins.Any(x => x.OpCode.Code == Code.Stfld && x.Operand is IField f && f.ResolveFieldDef() == model.InstructionPointer))
				continue;
			effect.WritesIp = true;
			// Find a predecessor ending in a conditional branch on a helper's boolean.
			for (int p = 0; p < blocks.Count; p++) {
				var last = blocks[p].Instructions.LastOrDefault();
				if (last == null || last.OpCode.FlowControl != FlowControl.Cond_Branch || !blocks[p].Successors.Contains(b))
					continue;
				int at = blocks[p].Instructions.Count - 1;
				var (cond, negated) = Condition(model, blocks[p].Instructions, at, instrs);
				if (cond == null)
					continue;
				bool taken = blocks[p].Targets.Contains(b);
				bool branchIfTrue = last.OpCode.Code is Code.Brtrue or Code.Brtrue_S;
				if (last.OpCode.Code is not (Code.Brtrue or Code.Brtrue_S or Code.Brfalse or Code.Brfalse_S))
					continue;
				effect.IpWhenConditionTrue = (taken == branchIfTrue) != negated;
				helper ??= cond;
				break;
			}
		}
		if (helper == null || helper.ResolveMethodDef() is not { } def)
			return;
		effect.ResultHelper = helper;
		effect.NativeResult = Implementations(def).Any(impl => impl.Body.Instructions.Any(i =>
			i.Operand is IMethod size && size.FullName == "System.Int32 System.IntPtr::get_Size()"));
		var seen = new HashSet<MethodDef>();
		foreach (var impl in Implementations(def)) {
			CollectOps(model, impl, effect.CoreOps, seen, 0);
			CollectPrimitive(impl, effect.Primitive);
		}
	}

	// The primitive operations in a value helper whose operands are all loads of a primitive field, of
	// `this` or of the other value (an argument).
	static void CollectPrimitive(MethodDef impl, List<PrimitiveOp> result) {
		var instrs = impl.Body.Instructions;
		for (int i = 0; i < instrs.Count; i++) {
			var code = instrs[i].OpCode.Code;
			if (!IsPrimitiveOp(code))
				continue;
			instrs[i].CalculateStackUsage(out _, out int pops);
			if (pops is < 1 or > 2)
				continue;
			var bases = new List<bool>();
			ElementType type = ElementType.End;
			bool ok = true;
			// A shift's amount is computed (masked to the operand size), not a plain field load.
			bool shift = code is Code.Shl or Code.Shr or Code.Shr_Un;
			for (int a = 0; a < (shift ? 1 : pops) && ok; a++) {
				int producer = ProducerOf(instrs, i, pops - a);
				if (producer < 0 || instrs[producer].OpCode.Code != Code.Ldfld || instrs[producer].Operand is not IField f ||
				    f.FieldSig?.Type.RemovePinnedAndModifiers() is not { } ft || !ft.IsPrimitive) {
					ok = false;
					break;
				}
				if (type == ElementType.End)
					type = ft.ElementType;
				else if (type != ft.ElementType)
					ok = false;
				var root = Root(instrs, producer);
				if (root == null)
					ok = false;
				else
					bases.Add(root.Value);
			}
			if (!ok)
				continue;
			bool negated = i + 2 < instrs.Count && instrs[i + 1].OpCode.Code == Code.Ldc_I4_0 && instrs[i + 2].OpCode.Code == Code.Ceq;
			bool? thisFirst = shift ? bases[0] : pops == 2 && bases[0] != bases[1] ? bases[0] : null;
			if (pops == 2 && thisFirst == null)
				continue;
			result.Add(new PrimitiveOp(code, type, negated, thisFirst));
		}
	}

	// Follows a chain of field loads (`ldfld`/`ldflda`, casts) to where it starts: true for `this`
	// (ldarg.0 of an instance method), false for an argument, null otherwise.
	static bool? Root(IList<Instruction> instrs, int index) {
		for (int depth = 0; depth < 8 && index >= 0; depth++) {
			var ins = instrs[index];
			if (ins.IsLdarg())
				return ins.GetParameterIndex() == 0;
			if (ins.OpCode.Code is Code.Ldfld or Code.Ldflda or Code.Castclass or Code.Isinst or Code.Unbox_Any or Code.Unbox ||
			    ins.OpCode.Code is Code.Call or Code.Callvirt && ins.Operand is IMethod m && m.MethodSig is { Params.Count: 0, HasThis: true })
				index = ProducerOf(instrs, index, 1);
			else if (ins.IsLdloc())
				return null;
			else
				return null;
		}
		return null;
	}

	// The boolean VM helper a branch tests, directly or through a local, and whether it is negated
	// (`ldc.i4.0; ceq`) on the way.
	static (IMethod? helper, bool negated) Condition(VmModel model, IList<Instruction> block, int branch, IList<Instruction> all) {
		int producer = ProducerOf(block, branch, 1);
		if (producer < 0)
			return (null, false);
		var ins = block[producer];
		if (ins.IsLdloc() && ins.GetLocal(null) is { } local) {
			for (int i = 0; i < all.Count; i++) {
				if (!all[i].IsStloc() || all[i].GetLocal(null)?.Index != local.Index)
					continue;
				int v = ProducerOf(all, i, 1);
				if (v < 0 || all[v].IsLdcI4())
					continue;
				return Negation(model, all, v);
			}
			return (null, false);
		}
		return Negation(model, block, producer);
	}

	static (IMethod? helper, bool negated) Negation(VmModel model, IList<Instruction> instrs, int producer) {
		bool negated = false;
		if (instrs[producer].OpCode.Code == Code.Ceq && producer >= 2 && instrs[producer - 1].OpCode.Code == Code.Ldc_I4_0) {
			negated = true;
			producer -= 2;
		}
		if (instrs[producer].Operand is IMethod cond && IsVmHelper(model, cond) && cond.MethodSig?.RetType.ElementType == ElementType.Boolean)
			return (cond, negated);
		return (null, false);
	}

	// A VM method other than the stack's and the interpreter's own: a value helper.
	static bool IsVmHelper(VmModel model, IMethod m) =>
		!(m.DeclaringType?.FullName ?? "").StartsWith("System.") && m.DeclaringType?.FullName != model.StackType?.FullName &&
		m.ResolveMethodDef() is { HasBody: true } or { IsAbstract: true } or { IsVirtual: true };

	static void CollectOps(VmModel model, MethodDef method, HashSet<Code> ops, HashSet<MethodDef> seen, int depth) {
		if (depth > MaxHelperDepth || !seen.Add(method) || !method.HasBody)
			return;
		foreach (var ins in method.Body.Instructions) {
			if (IsPrimitiveOp(ins.OpCode.Code))
				ops.Add(ins.OpCode.Code);
			if (ins.OpCode.Code is Code.Call or Code.Callvirt && ins.Operand is IMethod called && IsVmHelper(model, called) &&
			    called.ResolveMethodDef() is { } def)
				foreach (var impl in Implementations(def))
					CollectOps(model, impl, ops, seen, depth + 1);
		}
	}

	public static bool IsPrimitiveOp(Code code) => code switch {
		Code.Add or Code.Add_Ovf or Code.Add_Ovf_Un or Code.Sub or Code.Sub_Ovf or Code.Sub_Ovf_Un or
		Code.Mul or Code.Mul_Ovf or Code.Mul_Ovf_Un or Code.Div or Code.Div_Un or Code.Rem or Code.Rem_Un or
		Code.And or Code.Or or Code.Xor or Code.Shl or Code.Shr or Code.Shr_Un or Code.Neg or Code.Not or
		Code.Ceq or Code.Cgt or Code.Cgt_Un or Code.Clt or Code.Clt_Un or Code.Ckfinite => true,
		_ => code.ToOpCode().Name.StartsWith("conv."),
	};

	// The bodies that can run for a call to the given method: its own and every override in the types
	// derived from its declaring type (or implementing it, for an interface). Matching by name alone
	// would pull in unrelated methods that happen to share a name.
	public static IEnumerable<MethodDef> Implementations(IMethod method) {
		var def = method.ResolveMethodDef();
		if (def == null)
			return Array.Empty<MethodDef>();
		var declaring = def.DeclaringType;
		return def.Module.GetTypes().Where(t => t == declaring || DerivesFrom(t, declaring))
		          .SelectMany(t => t.Methods)
		          .Where(m => m.HasBody && m.Name == def.Name && m.Parameters.Count == def.Parameters.Count &&
		                      new SigComparer().Equals(m.MethodSig, def.MethodSig));
	}

	static bool DerivesFrom(TypeDef type, TypeDef ancestor) {
		if (ancestor.IsInterface)
			return type.Interfaces.Any(i => i.Interface.FullName == ancestor.FullName);
		for (var t = type.BaseType; t != null; ) {
			if (t.FullName == ancestor.FullName)
				return true;
			var resolved = t.ResolveTypeDef();
			if (resolved == null)
				return false;
			t = resolved.BaseType;
		}
		return false;
	}

	static bool Reaches(MethodDef method, Func<Instruction, bool> predicate, int depth) {
		if (!method.HasBody || depth < 0)
			return false;
		foreach (var ins in method.Body.Instructions) {
			if (predicate(ins))
				return true;
			if (depth > 0 && ins.OpCode.Code is Code.Call or Code.Callvirt && ins.Operand is IMethod c &&
			    !(c.DeclaringType?.FullName ?? "").StartsWith("System.") && c.ResolveMethodDef() is { HasBody: true } d &&
			    Reaches(d, predicate, depth - 1))
				return true;
		}
		return false;
	}
}
