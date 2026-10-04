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

internal sealed class HandlerDecision {
	public OpCode? Opcode;
	public string Source = "";
	public string? Problem;
	public readonly List<OpCode> Candidates = new();
	public readonly List<string> Notes = new();
	public bool ByShape;	// candidates from stack shape and operand type alone, no rule

	public override string ToString() =>
		(Opcode?.Name ?? "UNRESOLVED") + (Source.Length > 0 ? $" [{Source}]" : "") + (Problem != null ? $" PROBLEM: {Problem}" : "");
}

// Infers a handler's CIL opcode from what it does (HandlerEffect).
//
// There is one rule per CIL opcode, stating what any implementation of that opcode has to do in a VM
// of this kind - read a field token and get the value on a null target (ldsfld), compute `!(a < b)`
// on the values and branch when it holds (bge), and so on - taken from the CIL semantics of the opcode,
// not from any particular build. Every candidate must also agree with the opcode's stack behaviour and
// operand type as dnlib describes them. Families whose members differ only in a type the VM folds
// (ldelem/stelem/ldind/stind variants) are inferred as the family and made concrete when a method is
// rebuilt (VMMethodLowering).
internal static class HandlerInference {
	public sealed class Context {
		public VmModel Model = null!;
		public FieldDef? LocalsArray, ArgsArray;
	}

	public static Context CreateContext(VmModel model, IEnumerable<HandlerEffect> effects) {
		var context = new Context { Model = model };
		// The argument array is the one whose index is adjusted for `this` (MethodBase.IsStatic); the other
		// array indexed by an operand holds the locals.
		var slotArrays = effects.Where(e => e.Uses.HasFlag(OperandUse.Slot)).ToList();
		context.ArgsArray = slotArrays.Where(e => e.Calls("System.Reflection.MethodBase::get_IsStatic"))
		                              .SelectMany(e => e.SlotArrays).GroupBy(f => f).OrderByDescending(g => g.Count())
		                              .Select(g => g.Key).FirstOrDefault();
		var others = slotArrays.SelectMany(e => e.SlotArrays).Where(f => f != context.ArgsArray).Distinct().ToList();
		if (others.Count == 1)
			context.LocalsArray = others[0];
		return context;
	}

	public static List<OpCode> Candidates(HandlerEffect e, Context c) {
		var result = new List<OpCode>();
		void Rule(OpCode op, bool holds, bool folded = false) {
			if (holds && ShapeAgrees(op, e, folded))
				result.Add(op);
		}

		bool none = e.Operand == OperandKind.None;
		bool noFramework = e.Framework.Count == 0;
		var intPrim = e.Primitive.Where(p => p.Type is ElementType.I4 or ElementType.U4 or ElementType.I8 or ElementType.U8).ToList();
		Code? Binary() => Single(intPrim.Where(p => p.ThisFirst == true && !p.Negated && IsBinaryArithmetic(p.Op)).Select(p => p.Op));
		Code? Unary() => Single(intPrim.Where(p => p.ThisFirst == null && p.Op is Code.Neg or Code.Not).Select(p => p.Op));
		// The relation a value helper tests on two values, as `value1 R value2` given that the handler
		// calls it on the first operand: (op, negated). Null if the integer paths disagree.
		(Code op, bool negated)? Relation() {
			var r = intPrim.Where(p => p.ThisFirst != null && p.Op is Code.Ceq or Code.Cgt or Code.Cgt_Un or Code.Clt or Code.Clt_Un)
			               .Select(p => p.ThisFirst == true ? (p.Op, p.Negated) : (Swap(p.Op), p.Negated)).Distinct().ToList();
			// ceq is symmetric; a helper may test both orders.
			return r.Count == 1 ? r[0] : null;
		}

		// --- no operand ------------------------------------------------------------------------------
		Rule(OpCodes.Nop, e.Empty);
		Rule(OpCodes.Ldnull, none && e.PushesNull && e.Pop == 0 && e.Push == 1 && noFramework);
		Rule(OpCodes.Dup, none && e.Peek == 1 && e.Pop == 0 && e.Push == 1 && noFramework && e.ResultHelper == null);
		Rule(OpCodes.Pop, none && e.Pop == 1 && e.Push == 0 && e.Peek == 0 && noFramework && !e.StoresThrough && e.FlagWrites.Count == 0 &&
		                  e.ResultHelper == null && !e.Dereferences);
		Rule(OpCodes.Ret, none && e.ReadsCount && e.WritesIp && e.Push == 0);
		Rule(OpCodes.Throw, none && e.ThrowsPopped && e.Pushes.Count == 0);
		Rule(OpCodes.Endfinally, none && e.FlagWrites.Count == 1 && e.Pop == 0 && e.Push == 0 && !e.WritesIp && noFramework && !e.Throws);
		// endfilter ends a filter with the popped verdict: a flag recording it, nothing pushed.
		Rule(OpCodes.Endfilter, none && e.FlagWrites.Count == 1 && e.Pop == 1 && e.Push == 0 && !e.WritesIp && !e.Throws);
		// The shared invoke routine reads the method operand itself, so the handler reads none.
		Rule(OpCodes.Call, none && e.NonVirtualCall == true, folded: true);
		Rule(OpCodes.Callvirt, none && e.NonVirtualCall == false, folded: true);
		Rule(OpCodes.Ldlen, none && e.Pop == 1 && e.Push == 1 && e.Calls("System.Array::get_Length"));
		Rule(OpCodes.Ckfinite, none && e.Peek == 1 && e.Calls("System.Double::IsNaN") && e.Calls("System.Double::IsInfinity"));
		Rule(OpCodes.Localloc, none && e.Pop == 1 && e.Push == 1 && e.Calls("System.Runtime.InteropServices.Marshal::AllocHGlobal"));
		// The block operations hand their three operands to a routine typed as the CIL operands are:
		// cpblk(destination address, source address, uint32 size), initblk(address, uint8 value, size).
		static bool Address(ElementType t) => t is ElementType.I or ElementType.U or ElementType.Ptr;
		static bool Size(ElementType t) => t is ElementType.U4 or ElementType.I4;
		var block = e.BlockCall is { Count: 3 } bc ? bc : null;
		Rule(OpCodes.Cpblk, none && e.Pop == 3 && e.Push == 0 && block != null && Address(block[0]) && Address(block[1]) && Size(block[2]));
		Rule(OpCodes.Initblk, none && e.Pop == 3 && e.Push == 0 && block != null && Address(block[0]) &&
		                      block[1] is ElementType.U1 or ElementType.I1 && Size(block[2]));

		// Arithmetic, bitwise and comparison operations: the primitive operation the value helper
		// performs on the integer values.
		if (none && e.Pop == 2 && e.Push == 1 && Binary() is { } binary)
			Rule(binary.ToOpCode(), true);
		if (none && e.Pop == 1 && e.Push == 1 && Unary() is { } unary)
			Rule(unary.ToOpCode(), true);
		if (none && e.Pop == 2 && e.Push == 1 && !e.WritesIp && Relation() is { negated: false } cmp)
			Rule(cmp.op.ToOpCode(), true);

		// Conversions: what the helper reaches on the integer and floating-point paths.
		if (none && e.Pop == 1 && e.Push == 1 && Conversion(e) is { } conv)
			Rule(conv.ToOpCode(), true);

		// Element access. The element type is folded (from the array, or a constant in the handler).
		bool getValue = e.Calls("System.Array::GetValue"), setValue = e.Calls("System.Array::SetValue");
		Rule(OpCodes.Ldelem_Ref, none && getValue && e.Pop == 2 && e.Push == 1 && e.ConstantTypes.Count == 0 && e.Calls("System.Type::GetElementType"));
		if (none && getValue && e.Pop == 2 && e.Push == 1 && e.ConstantTypes.Count == 1 && LoadElement(e.ConstantTypes[0]) is { } typedLoad)
			Rule(typedLoad, true);
		// The VM folds the stelem variants into handlers without an operand; the store is made concrete
		// from the array's element type when the method is rebuilt (VMMethod.ConcretizeStelem).
		Rule(OpCodes.Stelem, none && setValue && e.Pop == 3 && e.Push == 0 && e.Calls("System.Type::GetElementType"), folded: true);

		// Indirect access through a VM reference. The VM folds the ldind/stind variants.
		Rule(OpCodes.Stind_Ref, none && e.StoresThrough && e.Pop == 2 && e.Push == 0 && noFramework);
		Rule(OpCodes.Ldind_Ref, none && e.Pop == 1 && e.Push == 1 && e.Throws && e.ResultHelper == null &&
		                        e.Framework.All(f => f == "System.Object::GetType/0") && e.Unwraps);

		// --- operands --------------------------------------------------------------------------------
		Rule(OpCodes.Ldc_I4, e.Operand == OperandKind.Int32 && e.Uses == OperandUse.Constant);
		Rule(OpCodes.Ldc_I8, e.Operand == OperandKind.Int64 && e.Uses == OperandUse.Constant);
		Rule(OpCodes.Ldc_R4, e.Operand == OperandKind.Single && e.Uses == OperandUse.Constant);
		Rule(OpCodes.Ldc_R8, e.Operand == OperandKind.Double && e.Uses == OperandUse.Constant);
		Rule(OpCodes.Ldstr, e.Operand == OperandKind.Int32 && (e.Uses & (OperandUse.StringToken | OperandUse.StringIndex)) != 0 &&
		                    (e.Uses & ~(OperandUse.StringToken | OperandUse.StringIndex)) == 0);
		Rule(OpCodes.Switch, e.Operand == OperandKind.Int32Array && e.WritesIp && e.Pop == 1);

		// Branches: the instruction pointer is written from the operand.
		bool branch = e.Operand == OperandKind.Int32 && e.Uses.HasFlag(OperandUse.BranchTarget);
		Rule(OpCodes.Br, branch && e.Pop == 0 && e.FlagWrites.Count == 0 && e.IpWhenConditionTrue == null);
		Rule(OpCodes.Leave, branch && e.Pop == 0 && e.FlagWrites.Count == 1 && e.IpWhenConditionTrue == null);
		if (branch && e.Pop == 1 && e.IpWhenConditionTrue is { } whenTrue && e.ResultHelper?.MethodSig?.Params.Count == 0)
			Rule(whenTrue ? OpCodes.Brtrue : OpCodes.Brfalse, true);
		if (branch && e.Pop == 2 && e.IpWhenConditionTrue is { } holds && Relation() is { } rel &&
		    ConditionalBranch(rel.op, rel.negated != !holds) is { } bcc)
			Rule(bcc, true);

		// Fields: resolved from the operand, read or written through reflection, on a null target when static.
		bool field = e.Operand == OperandKind.Int32 && e.Uses.HasFlag(OperandUse.FieldToken);
		bool getField = e.Calls("System.Reflection.FieldInfo::GetValue"), setField = e.Calls("System.Reflection.FieldInfo::SetValue");
		Rule(OpCodes.Ldsfld, field && getField && !setField && e.NullTarget && e.Pop == 0 && e.Push == 1);
		Rule(OpCodes.Ldfld, field && getField && !setField && !e.NullTarget && e.Pop == 1 && e.Push == 1);
		Rule(OpCodes.Stsfld, field && setField && !getField && e.NullTarget && e.Pop == 1 && e.Push == 0);
		Rule(OpCodes.Stfld, field && setField && !getField && !e.NullTarget && e.Pop == 2 && e.Push == 0);
		Rule(OpCodes.Ldsflda, field && e.FieldReference && !getField && !setField && e.Pop == 0 && e.Push == 1);
		Rule(OpCodes.Ldflda, field && e.FieldReference && !getField && !setField && e.Pop == 1 && e.Push == 1);

		// Methods.
		bool method = e.Operand == OperandKind.Int32 && e.Uses.HasFlag(OperandUse.MethodToken);
		bool functionPointer = e.Calls("System.RuntimeMethodHandle::GetFunctionPointer");
		Rule(OpCodes.Ldftn, method && functionPointer && e.Pop == 0 && e.Push == 1);
		Rule(OpCodes.Ldvirtftn, method && functionPointer && e.Pop == 1 && e.Push == 1);
		Rule(OpCodes.Newobj, method && e.Calls("System.Reflection.ConstructorInfo::Invoke") && !e.Calls("System.Reflection.MethodBase::Invoke"));

		// Types.
		bool type = e.Operand == OperandKind.Int32 && e.Uses.HasFlag(OperandUse.TypeToken);
		bool assignable = e.Calls("System.Type::IsAssignableFrom"), creates = e.Calls("System.Activator::CreateInstance");
		Rule(OpCodes.Newarr, type && e.Calls("System.Array::CreateInstance") && e.Pop == 1 && e.Push == 1);
		Rule(OpCodes.Isinst, type && assignable && !e.Throws && e.Pop == 1 && e.Push == 1);
		Rule(OpCodes.Castclass, type && assignable && e.Throws && e.Pop == 1 && e.Push == 1);
		Rule(OpCodes.Box, type && creates && !assignable && !e.PopsHolderTest && !e.Calls("System.Type::get_IsValueType") &&
		                  !e.Throws && e.Pop == 1 && e.Push == 1);
		Rule(OpCodes.Initobj, type && creates && e.PopsHolderTest && e.Pop == 1 && e.Push == 0);
		Rule(OpCodes.Stobj, type && e.Calls("System.Type::get_IsValueType") && e.PopsHolderTest && e.Pop == 2 && e.Push == 0);
		// ldobj loads through an address (the popped value must be a reference); a null value type loads as
		// its default instance.
		Rule(OpCodes.Ldobj, type && e.PopsHolderTest && !assignable && e.Pop == 1 && e.Push == 1);
		// unbox.any takes an object and yields it as the operand type: no reference, no instance created,
		// no type test (that is castclass).
		Rule(OpCodes.Unbox_Any, type && e.UnwrapsAsOperandType && !e.PopsHolderTest && !creates && !assignable && !e.Throws &&
		                        e.Pop == 1 && e.Push == 1);
		Rule(OpCodes.Ldelem, type && getValue && e.Pop == 2 && e.Push == 1);
		Rule(OpCodes.Stelem, type && setValue && e.Pop == 3 && e.Push == 0);
		Rule(OpCodes.Ldelema, type && !getValue && !setValue && e.Pop == 2 && e.Push == 1);
		Rule(OpCodes.Ldtoken, (type || field || method || e.Uses.HasFlag(OperandUse.MemberToken)) && e.Operand == OperandKind.Int32 &&
		                      e.Pop == 0 && e.Push == 1 && !getField && !creates && !functionPointer && !e.FieldReference &&
		                      e.Framework.All(f => f.StartsWith("System.Reflection.Module::Resolve") || f.StartsWith("System.Type::") ||
		                                           f.EndsWith("Handle/0")));

		// Locals and arguments: an operand indexing one of the interpreter's arrays.
		bool slot = e.Operand == OperandKind.Int32 && e.Uses.HasFlag(OperandUse.Slot) && e.SlotArrays.Count == 1;
		var array = slot ? e.SlotArrays.First() : null;
		Rule(OpCodes.Ldloc, slot && array == c.LocalsArray && e.Pop == 0 && e.Push == 1);
		Rule(OpCodes.Stloc, slot && array == c.LocalsArray && e.Pop == 1 && e.Push == 0);
		Rule(OpCodes.Ldarg, slot && array == c.ArgsArray && e.Pop == 0 && e.Push == 1);
		Rule(OpCodes.Starg, slot && array == c.ArgsArray && e.Pop == 1 && e.Push == 0);
		bool holder = e.Operand == OperandKind.Int32 && e.Uses.HasFlag(OperandUse.SlotHolder) && e.Pop == 0 && e.Push == 1;
		Rule(OpCodes.Ldloca, holder && e.HolderArrays.Contains(c.LocalsArray!) && !e.HolderArrays.Contains(c.ArgsArray!));
		Rule(OpCodes.Ldarga, holder && e.HolderArrays.Contains(c.ArgsArray!) && !e.HolderArrays.Contains(c.LocalsArray!));

		return result.Distinct().ToList();
	}

	static T? Single<T>(IEnumerable<T> values) where T : struct {
		var list = values.Distinct().ToList();
		return list.Count == 1 ? list[0] : null;
	}

	static bool IsBinaryArithmetic(Code code) => code is Code.Add or Code.Add_Ovf or Code.Add_Ovf_Un or Code.Sub or Code.Sub_Ovf or
		Code.Sub_Ovf_Un or Code.Mul or Code.Mul_Ovf or Code.Mul_Ovf_Un or Code.Div or Code.Div_Un or Code.Rem or Code.Rem_Un or
		Code.And or Code.Or or Code.Xor or Code.Shl or Code.Shr or Code.Shr_Un;

	static Code Swap(Code relation) => relation switch {
		Code.Cgt => Code.Clt,
		Code.Clt => Code.Cgt,
		Code.Cgt_Un => Code.Clt_Un,
		Code.Clt_Un => Code.Cgt_Un,
		_ => relation,
	};

	// The conditional branch taken when `value1 R value2` holds (negated: when it does not hold).
	// `!(a < b)` is bge; for integers the unsigned relation gives the `.un` form.
	static OpCode? ConditionalBranch(Code relation, bool negated) => (relation, negated) switch {
		(Code.Ceq, false) => OpCodes.Beq,
		(Code.Ceq, true) => OpCodes.Bne_Un,
		(Code.Cgt, false) => OpCodes.Bgt,
		(Code.Cgt, true) => OpCodes.Ble,
		(Code.Cgt_Un, false) => OpCodes.Bgt_Un,
		(Code.Cgt_Un, true) => OpCodes.Ble_Un,
		(Code.Clt, false) => OpCodes.Blt,
		(Code.Clt, true) => OpCodes.Bge,
		(Code.Clt_Un, false) => OpCodes.Blt_Un,
		(Code.Clt_Un, true) => OpCodes.Bge_Un,
		_ => null,
	};

	// A conversion helper's opcode. Overflow checking anywhere on its paths makes it a checked
	// conversion, and a checked conversion of an unsigned source makes it `.un`. A result built as the
	// VM's native integer (sized by IntPtr.Size) makes it conv[.ovf].i/u, signed or not by what it reaches.
	static Code? Conversion(HandlerEffect e) {
		if (e.ResultHelper == null)
			return null;
		var reached = e.CoreOps.Where(op => op.ToOpCode().Name.StartsWith("conv.")).ToList();
		if (reached.Count == 0 || e.CoreOps.Any(op => !op.ToOpCode().Name.StartsWith("conv.")))
			return null;
		bool ovf = reached.Any(IsOverflowChecked);
		var relevant = reached.Where(op => IsOverflowChecked(op) == ovf).ToList();
		bool un = relevant.Any(op => op.ToOpCode().Name.EndsWith(".un"));
		if (e.NativeResult) {
			bool signed = relevant.Any(op => op is Code.Conv_I4 or Code.Conv_I8 or Code.Conv_Ovf_I4 or Code.Conv_Ovf_I8 or Code.Conv_Ovf_I4_Un or Code.Conv_Ovf_I8_Un);
			bool unsigned = relevant.Any(op => op is Code.Conv_U4 or Code.Conv_U8 or Code.Conv_Ovf_U4 or Code.Conv_Ovf_U8 or Code.Conv_Ovf_U4_Un or Code.Conv_Ovf_U8_Un);
			if (signed == unsigned)
				return null;
			return (ovf, signed, un) switch {
				(false, true, _) => Code.Conv_I,
				(false, false, _) => Code.Conv_U,
				(true, true, false) => Code.Conv_Ovf_I,
				(true, true, true) => Code.Conv_Ovf_I_Un,
				(true, false, false) => Code.Conv_Ovf_U,
				(true, false, true) => Code.Conv_Ovf_U_Un,
			};
		}
		// A sized conversion: the one target the relevant conversions agree on. A `.un` conversion treats
		// the source as unsigned, and the same helper's floating-point path then uses the plain form (there
		// is no unsigned floating-point source), so `X` together with `X.un` is `X.un`; likewise conv.r.un,
		// whose floating-point path is conv.r8.
		var targets = relevant.Distinct().ToList();
		if (targets.Count == 1)
			return targets[0];
		if (targets.Count == 2) {
			var unsigned = targets.FirstOrDefault(op => op.ToOpCode().Name.EndsWith(".un"));
			var other = targets.FirstOrDefault(op => op != unsigned);
			if (unsigned != default && (other.ToOpCode().Name + ".un" == unsigned.ToOpCode().Name ||
			                            unsigned == Code.Conv_R_Un && other == Code.Conv_R8))
				return unsigned;
		}
		return null;
	}

	static bool IsOverflowChecked(Code code) => code.ToOpCode().Name.StartsWith("conv.ovf");

	static OpCode? LoadElement(TypeSig type) => type.RemovePinnedAndModifiers().ElementType switch {
		ElementType.Boolean or ElementType.U1 => OpCodes.Ldelem_U1,
		ElementType.I1 => OpCodes.Ldelem_I1,
		ElementType.Char or ElementType.U2 => OpCodes.Ldelem_U2,
		ElementType.I2 => OpCodes.Ldelem_I2,
		ElementType.I4 => OpCodes.Ldelem_I4,
		ElementType.U4 => OpCodes.Ldelem_U4,
		ElementType.I8 or ElementType.U8 => OpCodes.Ldelem_I8,
		ElementType.R4 => OpCodes.Ldelem_R4,
		ElementType.R8 => OpCodes.Ldelem_R8,
		ElementType.I or ElementType.U => OpCodes.Ldelem_I,
		ElementType.Object or ElementType.String or ElementType.Class => OpCodes.Ldelem_Ref,
		_ => null,
	};

	// When no rule fits: every CIL opcode whose stack behaviour and operand type agree with the handler.
	// This says nothing about what the opcode computes, so a candidate is only taken when it is the one
	// that builds valid bodies wherever the handler is used, and the decision is reported as unverified.
	public static List<OpCode> ShapeCandidates(HandlerEffect e) =>
		OpCodes.OneByteOpCodes.Concat(OpCodes.TwoByteOpCodes)
		       .Where(op => op.Code != Code.UNKNOWN1 && op.Code != Code.UNKNOWN2 && op.OpCodeType is not (OpCodeType.Macro or OpCodeType.Prefix or OpCodeType.Nternal) &&
		                    op.Code != Code.Nop && ShapeAgrees(op, e, false))
		       .Distinct().ToList();

	// The candidate must have the stack behaviour and operand type the CIL specification gives it.
	static bool ShapeAgrees(OpCode op, HandlerEffect e, bool folded) {
		if (op.Code == Code.Nop)
			return true;
		int? pops = op.StackBehaviourPop switch {
			StackBehaviour.Pop0 => 0,
			StackBehaviour.Pop1 or StackBehaviour.Popi or StackBehaviour.Popref => 1,
			StackBehaviour.Pop1_pop1 or StackBehaviour.Popi_pop1 or StackBehaviour.Popi_popi or StackBehaviour.Popi_popi8 or
			StackBehaviour.Popi_popr4 or StackBehaviour.Popi_popr8 or StackBehaviour.Popref_pop1 or StackBehaviour.Popref_popi => 2,
			StackBehaviour.Popi_popi_popi or StackBehaviour.Popref_popi_popi or StackBehaviour.Popref_popi_popi8 or
			StackBehaviour.Popref_popi_popr4 or StackBehaviour.Popref_popi_popr8 or StackBehaviour.Popref_popi_popref or
			StackBehaviour.Popref_popi_pop1 => 3,
			_ => null,	// Varpop, PopAll
		};
		int? pushes = op.StackBehaviourPush switch {
			StackBehaviour.Push0 => 0,
			StackBehaviour.Push1 or StackBehaviour.Pushi or StackBehaviour.Pushi8 or StackBehaviour.Pushr4 or
			StackBehaviour.Pushr8 or StackBehaviour.Pushref => 1,
			StackBehaviour.Push1_push1 => 2,
			_ => null,	// Varpush
		};
		// A peek leaves the value in place: CIL counts it as popped and pushed back.
		int peeks = e.Peek ?? 0;
		if (pops != null && e.Pop is { } p && p + peeks != pops)
			return false;
		if (pushes != null && e.Push is { } q && q + peeks != pushes)
			return false;
		bool hasOperand = e.Operand != OperandKind.None;
		if (folded)
			return !hasOperand;
		return op.OperandType == OperandType.InlineNone ? !hasOperand : hasOperand;
	}
}
