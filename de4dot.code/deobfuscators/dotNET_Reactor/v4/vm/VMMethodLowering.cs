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
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4.vm;

#nullable enable

// Turns the VM's folded opcodes back into concrete IL, and finds which instruction produced a given
// stack operand.
//
// The VM folds every `stind` variant into one handler and implements `ldelem.ref` generically, so the
// concrete opcode has to come from the type of what is being stored to or loaded from: the local,
// argument, field or array element behind the address or array. That type is read from what the
// rebuilt method will actually contain - the generated local's type, the parameter, the field - so the
// result is consistent with the body it goes into. Whenever the producer or its type cannot be
// determined with certainty this throws, and the method is left virtualized rather than guessed at.
internal static class VMMethodLowering {
	public static void ConcretizeIndirect(VMMethod method, MethodDef target, ModuleDef module) {
		var leaders = Leaders(method);
		var ins = method.Instructions;
		for (int i = 0; i < ins.Count; i++) {
			switch (ins[i].Opcode!.Code) {
			case Code.Stind_Ref: {
				// stind: address, value -> the address is one below the top.
				int producer = FindProducer(method, target, leaders, i, 1);
				var stored = AddressedType(method, target, module, ins[producer])
					?? throw new Exception($"Unable to determine the type stored through the address at {i}");
				(ins[i].Opcode, ins[i].Operand) = StoreThrough(stored);
				break;
			}
			case Code.Ldind_Ref: {
				// ldind: the address is on top.
				int producer = FindProducer(method, target, leaders, i, 0);
				var loaded = AddressedType(method, target, module, ins[producer])
					?? throw new Exception($"Unable to determine the type loaded through the address at {i}");
				(ins[i].Opcode, ins[i].Operand) = LoadThrough(loaded);
				break;
			}
			case Code.Ldelem_Ref: {
				// ldelem: array, index -> the array is one below the top.
				int producer = FindProducer(method, target, leaders, i, 1);
				var element = ArrayElementType(method, target, leaders, producer, 0)
					?? throw new Exception($"Unable to determine the element type of the array loaded at {i}");
				(ins[i].Opcode, ins[i].Operand) = LoadElement(element);
				break;
			}
			}
		}
	}

	// The VM only records coarse local types, and a struct local comes out as `object`. Storing a struct
	// into it through its address (`ldloca; stobj T`) then decompiles, but it is not type-safe IL. The
	// real type is visible from how the address is used: stored to or loaded from as T, initialised as
	// T, or used as `this` for a method of value type T (including a constrained call). A local is
	// retyped only when it is coarsely typed and every such use agrees.
	public static void InferStructLocals(VMMethod method, MethodDef target) {
		var leaders = Leaders(method);
		var ins = method.Instructions;
		var seen = new Dictionary<int, TypeSig?>();	// null = conflicting uses
		void Note(int producer, TypeSig? type) {
			if (type == null || ins[producer].Opcode!.Code != Code.Ldloca || !(ins[producer].Operand is int local))
				return;
			if (local < 0 || local >= method.Locals.Count || method.Locals[local] is not (VMElemType.Object or VMElemType.Unknown or VMElemType.Enum))
				return;
			if (!IsValueType(type))
				return;
			if (seen.TryGetValue(local, out var previous))
				seen[local] = previous != null && new SigComparer().Equals(previous, type) ? previous : null;
			else
				seen[local] = type;
		}
		for (int i = 0; i < ins.Count; i++) {
			try {
				switch (ins[i].Opcode!.Code) {
				case Code.Stobj:
					Note(FindProducer(method, target, leaders, i, 1), (ins[i].Operand as ITypeDefOrRef)?.ToTypeSig());
					break;
				case Code.Ldobj:
				case Code.Initobj:
					Note(FindProducer(method, target, leaders, i, 0), (ins[i].Operand as ITypeDefOrRef)?.ToTypeSig());
					break;
				case Code.Call:
				case Code.Callvirt:
					if (ins[i].Operand is IMethod called && called.MethodSig is { } sig) {
						bool constrained = i > 0 && ins[i - 1].Opcode!.Code == Code.Constrained;
						int consumer = constrained ? i - 1 : i;
						if (sig.HasThis) {
							var thisType = constrained ? (ins[i - 1].Operand as ITypeDefOrRef)?.ToTypeSig() : called.DeclaringType.ToTypeSig();
							Note(FindProducer(method, target, leaders, consumer, sig.Params.Count), thisType);
						}
						// A local passed by reference: `ldloca L` for a `T&` parameter.
						for (int p = 0; p < sig.Params.Count; p++) {
							if (sig.Params[p] is ByRefSig byRef)
								Note(FindProducer(method, target, leaders, consumer, sig.Params.Count - 1 - p), byRef.Next);
						}
					}
					break;
				}
			}
			catch (Exception) {
				// The address comes from another block; that use says nothing either way.
			}
		}
		foreach (var kv in seen) {
			if (kv.Value != null)
				method.LocalTypeOverrides[kv.Key] = kv.Value;
		}

		// Reference-typed locals the VM left as `object`. Harmless at run time, but every use then
		// decompiles as a cast. Retype one only when every store into it has the same exact static
		// type (null stores fit any); a store of anything less certain leaves it alone.
		var stored = new Dictionary<int, TypeSig?>();
		for (int i = 0; i < ins.Count; i++) {
			if (ins[i].Opcode!.Code != Code.Stloc || !(ins[i].Operand is int local) || method.LocalTypeOverrides.ContainsKey(local))
				continue;
			if (local < 0 || local >= method.Locals.Count || method.Locals[local] is not (VMElemType.Object or VMElemType.Unknown))
				continue;
			TypeSig? type;
			try {
				type = StaticReferenceType(ins[FindProducer(method, target, leaders, i, 0)], out bool isNull);
				if (isNull)
					continue;
			}
			catch (Exception) {
				type = null;
			}
			if (!stored.TryGetValue(local, out var previous))
				stored[local] = type;
			else if (previous == null || type == null || !new SigComparer().Equals(previous, type))
				stored[local] = null;
		}
		foreach (var kv in stored) {
			if (kv.Value != null)
				method.LocalTypeOverrides[kv.Key] = kv.Value;
		}
	}

	// The exact static reference type an instruction pushes, where it is certain.
	static TypeSig? StaticReferenceType(VMInstruction producer, out bool isNull) {
		isNull = producer.Opcode!.Code == Code.Ldnull;
		TypeSig? type = producer.Opcode.Code switch {
			Code.Newobj => (producer.Operand as IMethod)?.DeclaringType.ToTypeSig(),
			Code.Castclass or Code.Isinst => (producer.Operand as ITypeDefOrRef)?.ToTypeSig(),
			Code.Newarr => producer.Operand is ITypeDefOrRef element ? new SZArraySig(element.ToTypeSig()) : null,
			Code.Ldstr => null,	// already typed by the VM when it is a string local
			Code.Call or Code.Callvirt => (producer.Operand as IMethod)?.MethodSig?.RetType,
			Code.Ldfld or Code.Ldsfld => (producer.Operand as IField)?.FieldSig?.Type,
			_ => null,
		};
		type = type?.RemovePinnedAndModifiers();
		// Only plain reference types: generic parameters and value types are not this pass's business.
		return type is ClassSig or SZArraySig or GenericInstSig { GenericType: ClassSig } && !type.ContainsGenericParameter ? type : null;
	}

	static bool IsValueType(TypeSig type) {
		type = type.RemovePinnedAndModifiers();
		if (type is ValueTypeSig)
			return true;
		return type is GenericInstSig { GenericType: ValueTypeSig };
	}

	// The VM implements prefixes and casts as empty handlers - the same shape as `nop` - so they are all
	// mapped to nop, and what each one really is shows in how the module's virtualized code uses it. A
	// handler whose every use carries a type token directly before a callvirt is `constrained.`. One that
	// carries a type token anywhere else is a cast: values in the VM are boxed objects already, so the
	// cast has nothing to do at run time. That is `unbox.any T`, which on a reference type is exactly
	// `castclass T`. Handlers used without an operand are left as nop; any mixed usage is left
	// undecided, and the methods using it fail the body check instead of being guessed at.
	public static Dictionary<int, OpCode> ClassifyEmptyHandlers(IEnumerable<VMMethod> methods, PatternMatcher matcher, ModuleDefMD module) {
		var typed = new Dictionary<int, bool>();	// handler -> every typed use precedes a callvirt
		var untyped = new HashSet<int>();
		foreach (var method in methods) {
			var ins = method.Instructions;
			for (int i = 0; i < ins.Count; i++) {
				if (matcher.GetOpcode(ins[i].VirtualOpcode)?.Opcode.Code != Code.Nop)
					continue;
				int handler = ins[i].VirtualOpcode;
				if (ins[i].Operand is not int token || (uint)token >> 24 is not (0x01 or 0x02 or 0x1B) ||
				    module.ResolveToken(token) is not ITypeDefOrRef) {
					if (ins[i].Operand != null)
						untyped.Add(handler);
					continue;
				}
				bool beforeCallvirt = i + 1 < ins.Count && matcher.GetOpcode(ins[i + 1].VirtualOpcode)?.Opcode.Code == Code.Callvirt;
				typed[handler] = (!typed.TryGetValue(handler, out var all) || all) && beforeCallvirt;
			}
		}
		var result = new Dictionary<int, OpCode>();
		foreach (var entry in typed) {
			if (untyped.Contains(entry.Key))
				continue;
			result[entry.Key] = entry.Value ? OpCodes.Constrained : OpCodes.Unbox_Any;
			Logger.v($"DRVM: empty handler {entry.Key} carries type tokens -> {result[entry.Key]}");
		}
		return result;
	}

	public static void ConcretizePrefixes(VMMethod method, ModuleDefMD module, Dictionary<int, OpCode> emptyHandlers) {
		foreach (var ins in method.Instructions) {
			if (ins.Opcode!.Code != Code.Nop || !(ins.Operand is int token) || !emptyHandlers.TryGetValue(ins.VirtualOpcode, out var opcode))
				continue;
			if (module.ResolveToken(token) is ITypeDefOrRef type) {
				ins.Opcode = opcode;
				ins.Operand = type;
			}
		}
	}

	// The index of the local holding the array a stelem stores into (stelem: array, index, value).
	// VMMethod.ConcretizeStelem used to walk the stack itself and gave up at any call; this finds the
	// same producer through calls too, and like before requires it to be a local load.
	// Returns the local, or -1 when the array is not loaded from one - then `element` is its element
	// type, found from whatever does produce it (typically `newarr; dup` in an array initializer).
	public static int FindStelemArrayLocal(VMMethod method, MethodDef target, int index, out TypeSig? element) {
		var leaders = Leaders(method);
		int producer = FindProducer(method, target, leaders, index, 2);
		var ins = method.Instructions[producer];
		element = null;
		if (ins.Opcode == OpCodes.Ldloc && ins.Operand is int local)
			return local;
		element = ArrayElementType(method, target, leaders, producer, 0)
			?? throw new Exception($"Unable to determine the array stored into at {index} ({ins.Opcode})");
		return -1;
	}

	public static (OpCode, object?) StoreElement(TypeSig type) {
		type = type.RemovePinnedAndModifiers();
		switch (type.ElementType) {
		case ElementType.Boolean:
		case ElementType.I1:
		case ElementType.U1: return (OpCodes.Stelem_I1, null);
		case ElementType.Char:
		case ElementType.I2:
		case ElementType.U2: return (OpCodes.Stelem_I2, null);
		case ElementType.I4:
		case ElementType.U4: return (OpCodes.Stelem_I4, null);
		case ElementType.I8:
		case ElementType.U8: return (OpCodes.Stelem_I8, null);
		case ElementType.R4: return (OpCodes.Stelem_R4, null);
		case ElementType.R8: return (OpCodes.Stelem_R8, null);
		case ElementType.I:
		case ElementType.U: return (OpCodes.Stelem_I, null);
		case ElementType.Class:
		case ElementType.Object:
		case ElementType.String:
		case ElementType.SZArray:
		case ElementType.Array: return (OpCodes.Stelem_Ref, null);
		case ElementType.ValueType:
			return (OpCodes.Stelem, type.ToTypeDefOrRef());
		case ElementType.GenericInst:
			return ((GenericInstSig)type).GenericType is ValueTypeSig
				? (OpCodes.Stelem, type.ToTypeDefOrRef())
				: (OpCodes.Stelem_Ref, null);
		default:
			throw new Exception($"No element store for {type}");
		}
	}

	// Instructions that can be reached other than by falling through: every branch target and
	// exception-handling boundary. The producer of a stack slot is only well defined inside one block.
	static HashSet<int> Leaders(VMMethod method) {
		var leaders = new HashSet<int>();
		foreach (var ins in method.Instructions) {
			if (ins.Opcode!.OperandType == OperandType.InlineBrTarget || ins.Opcode.OperandType == OperandType.ShortInlineBrTarget) {
				if (ins.Operand is int target)
					leaders.Add(target);
			}
			else if (ins.Opcode.OperandType == OperandType.InlineSwitch && ins.Operand is int[] targets)
				leaders.UnionWith(targets);
		}
		foreach (var eh in method.ExceptionHandlers) {
			leaders.Add(eh.TryStart);
			leaders.Add(eh.TryEnd + 1);
			leaders.Add(eh.HandlerStart);
			leaders.Add(eh.HandlerEnd + 1);
			if (eh.HandlerType == ExceptionHandlerType.Filter)
				leaders.Add(eh.FilterStart);
		}
		return leaders;
	}

	// The index of the instruction whose push is the stack slot `depth` (0 = top) just before
	// instruction `index` executes. Throws if that crosses into another block.
	public static int FindProducer(VMMethod method, MethodDef target, HashSet<int> leaders, int index, int depth) {
		bool hasReturnValue = target.MethodSig?.RetType.ElementType != ElementType.Void;
		int slot = depth;
		for (int j = index - 1; j >= 0; j--) {
			// Stepping back past a block start means the operand can arrive by more than one path.
			if (leaders.Contains(j + 1))
				throw new Exception($"Stack operand of {index} comes from another block");
			var probe = method.Instructions[j];
			if (probe.Opcode!.FlowControl is FlowControl.Branch or FlowControl.Return or FlowControl.Throw)
				throw new Exception($"Stack operand of {index} crosses an unconditional transfer");
			new Instruction(probe.Opcode, probe.Operand).CalculateStackUsage(hasReturnValue, out int pushes, out int pops);
			if (pops < 0)
				throw new Exception($"Stack operand of {index} crosses a stack reset");
			if (pushes > slot)
				return j;
			slot = slot - pushes + pops;
		}
		throw new Exception($"No producer for the stack operand of {index}");
	}

	static TypeSig? AddressedType(VMMethod method, MethodDef target, ModuleDef module, VMInstruction producer) {
		switch (producer.Opcode!.Code) {
		case Code.Ldloca:
			if (!(producer.Operand is int local) || local < 0 || local >= method.Locals.Count)
				return null;
			return method.LocalTypeOverrides.TryGetValue(local, out var inferred) ? inferred : method.Locals[local].ToTypeSig(module.CorLibTypes);
		case Code.Ldarga:
			return producer.Operand is int arg && arg >= 0 && arg < target.Parameters.Count ? target.Parameters[arg].Type : null;
		case Code.Ldarg:
			// A by-ref parameter passed on.
			return producer.Operand is int refArg && refArg >= 0 && refArg < target.Parameters.Count &&
			       target.Parameters[refArg].Type is ByRefSig byRef ? byRef.Next : null;
		case Code.Ldflda:
		case Code.Ldsflda:
			return (producer.Operand as IField)?.FieldSig?.Type;
		case Code.Ldelema:
			return (producer.Operand as ITypeDefOrRef)?.ToTypeSig();
		default:
			return null;
		}
	}

	static TypeSig? ArrayElementType(VMMethod method, MethodDef target, HashSet<int> leaders, int producerIndex, int depth) {
		if (depth > 8)
			return null;	// a chain of locals copied into each other; not worth untangling
		var producer = method.Instructions[producerIndex];
		switch (producer.Opcode!.Code) {
		case Code.Newarr:
			return (producer.Operand as ITypeDefOrRef)?.ToTypeSig();
		case Code.Dup:
			return ArrayElementType(method, target, leaders, FindProducer(method, target, leaders, producerIndex, 0), depth + 1);
		case Code.Ldfld:
		case Code.Ldsfld:
			return ((producer.Operand as IField)?.FieldSig?.Type as SZArraySig)?.Next;
		case Code.Call:
		case Code.Callvirt:
			return ((producer.Operand as IMethod)?.MethodSig?.RetType as SZArraySig)?.Next;
		case Code.Ldarg:
			return producer.Operand is int arg && arg >= 0 && arg < target.Parameters.Count
				? (target.Parameters[arg].Type as SZArraySig)?.Next : null;
		case Code.Ldloc:
			// VM locals are only coarsely typed, so follow the single store into the local instead.
			return producer.Operand is int local ? LocalArrayElementType(method, target, leaders, local, depth + 1) : null;
		default:
			return null;
		}
	}

	// The element type of the array a local holds, if every store into it agrees.
	static TypeSig? LocalArrayElementType(VMMethod method, MethodDef target, HashSet<int> leaders, int local, int depth) {
		TypeSig? found = null;
		var ins = method.Instructions;
		for (int i = 0; i < ins.Count; i++) {
			if (ins[i].Opcode!.Code != Code.Stloc || !(ins[i].Operand is int stored) || stored != local)
				continue;
			int producer = FindProducer(method, target, leaders, i, 0);
			var element = ins[producer].Opcode!.Code == Code.Ldloc && ins[producer].Operand is int alias && alias == local
				? null
				: ArrayElementType(method, target, leaders, producer, depth);
			if (element == null)
				return null;
			if (found != null && !new SigComparer().Equals(found, element))
				return null;
			found = element;
		}
		return found;
	}

	static (OpCode, object?) StoreThrough(TypeSig type) {
		type = type.RemovePinnedAndModifiers();
		switch (type.ElementType) {
		case ElementType.Boolean:
		case ElementType.I1:
		case ElementType.U1: return (OpCodes.Stind_I1, null);
		case ElementType.Char:
		case ElementType.I2:
		case ElementType.U2: return (OpCodes.Stind_I2, null);
		case ElementType.I4:
		case ElementType.U4: return (OpCodes.Stind_I4, null);
		case ElementType.I8:
		case ElementType.U8: return (OpCodes.Stind_I8, null);
		case ElementType.R4: return (OpCodes.Stind_R4, null);
		case ElementType.R8: return (OpCodes.Stind_R8, null);
		case ElementType.I:
		case ElementType.U:
		case ElementType.Ptr:
		case ElementType.FnPtr: return (OpCodes.Stind_I, null);
		case ElementType.Class:
		case ElementType.Object:
		case ElementType.String:
		case ElementType.SZArray:
		case ElementType.Array: return (OpCodes.Stind_Ref, null);
		case ElementType.ValueType:
			return (OpCodes.Stobj, type.ToTypeDefOrRef());
		case ElementType.GenericInst:
			return ((GenericInstSig)type).GenericType is ValueTypeSig
				? (OpCodes.Stobj, type.ToTypeDefOrRef())
				: (OpCodes.Stind_Ref, null);
		default:
			throw new Exception($"No indirect store for {type}");
		}
	}

	static (OpCode, object?) LoadThrough(TypeSig type) {
		type = type.RemovePinnedAndModifiers();
		switch (type.ElementType) {
		case ElementType.Boolean:
		case ElementType.U1: return (OpCodes.Ldind_U1, null);
		case ElementType.I1: return (OpCodes.Ldind_I1, null);
		case ElementType.Char:
		case ElementType.U2: return (OpCodes.Ldind_U2, null);
		case ElementType.I2: return (OpCodes.Ldind_I2, null);
		case ElementType.I4: return (OpCodes.Ldind_I4, null);
		case ElementType.U4: return (OpCodes.Ldind_U4, null);
		case ElementType.I8:
		case ElementType.U8: return (OpCodes.Ldind_I8, null);
		case ElementType.R4: return (OpCodes.Ldind_R4, null);
		case ElementType.R8: return (OpCodes.Ldind_R8, null);
		case ElementType.I:
		case ElementType.U:
		case ElementType.Ptr:
		case ElementType.FnPtr: return (OpCodes.Ldind_I, null);
		case ElementType.Class:
		case ElementType.Object:
		case ElementType.String:
		case ElementType.SZArray:
		case ElementType.Array: return (OpCodes.Ldind_Ref, null);
		case ElementType.ValueType:
			return (OpCodes.Ldobj, type.ToTypeDefOrRef());
		case ElementType.GenericInst:
			return ((GenericInstSig)type).GenericType is ValueTypeSig
				? (OpCodes.Ldobj, type.ToTypeDefOrRef())
				: (OpCodes.Ldind_Ref, null);
		default:
			throw new Exception($"No indirect load for {type}");
		}
	}

	static (OpCode, object?) LoadElement(TypeSig type) {
		type = type.RemovePinnedAndModifiers();
		switch (type.ElementType) {
		case ElementType.Boolean:
		case ElementType.U1: return (OpCodes.Ldelem_U1, null);
		case ElementType.I1: return (OpCodes.Ldelem_I1, null);
		case ElementType.Char:
		case ElementType.U2: return (OpCodes.Ldelem_U2, null);
		case ElementType.I2: return (OpCodes.Ldelem_I2, null);
		case ElementType.I4: return (OpCodes.Ldelem_I4, null);
		case ElementType.U4: return (OpCodes.Ldelem_U4, null);
		case ElementType.I8:
		case ElementType.U8: return (OpCodes.Ldelem_I8, null);
		case ElementType.R4: return (OpCodes.Ldelem_R4, null);
		case ElementType.R8: return (OpCodes.Ldelem_R8, null);
		case ElementType.I:
		case ElementType.U: return (OpCodes.Ldelem_I, null);
		case ElementType.Class:
		case ElementType.Object:
		case ElementType.String:
		case ElementType.SZArray:
		case ElementType.Array: return (OpCodes.Ldelem_Ref, null);
		case ElementType.ValueType:
			return (OpCodes.Ldelem, type.ToTypeDefOrRef());
		case ElementType.GenericInst:
			return ((GenericInstSig)type).GenericType is ValueTypeSig
				? (OpCodes.Ldelem, type.ToTypeDefOrRef())
				: (OpCodes.Ldelem_Ref, null);
		default:
			throw new Exception($"No element load for {type}");
		}
	}
}
