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

using System.Collections.Generic;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4.vm;

#nullable enable

// Patterns for opcodes whose handlers are recognised by what they do rather than by their exact
// instruction sequence.
//
// The VM's own types and methods are renamed per build, but a handler that implements `ldfld` has to
// resolve a field token and read the field through reflection, `isinst` has to test assignability,
// and so on - and those framework calls cannot be renamed. The handler's use of the VM evaluation
// stack is identified structurally: a push is the one-argument void call on the stack object that
// ends the handler, and a pop is a parameterless call on that same type.
//
// Each Verify is written to be exclusive of the others and of the sequence patterns;
// PatternMatcher additionally refuses to assign a handler that matches patterns for different
// opcodes.
internal static class HandlerFacts {
	public static bool Calls(IList<Instruction> instrs, string declaringType, string name) =>
		instrs.Any(i => (i.OpCode.Code is Code.Call or Code.Callvirt or Code.Newobj) &&
		                i.Operand is IMethod m && m.Name == name && m.DeclaringType?.FullName == declaringType);

	public static bool Throws(IList<Instruction> instrs) => instrs.Any(i => i.OpCode.Code == Code.Throw);

	// Any call into the framework, as opposed to the VM's own (renamed) types.
	public static bool CallsFramework(IList<Instruction> instrs) =>
		instrs.Any(i => (i.OpCode.Code is Code.Call or Code.Callvirt or Code.Newobj) &&
		                i.Operand is IMethod m && (m.DeclaringType?.FullName ?? "").StartsWith("System."));

	// The handler reads its instruction operand: `ldfld object <operand field>; unbox.any int32`.
	public static bool ReadsOperand(IList<Instruction> instrs) {
		for (int i = 0; i + 1 < instrs.Count; i++) {
			if (instrs[i].OpCode.Code == Code.Ldfld && instrs[i].Operand is IField f &&
			    f.FieldSig?.Type.ElementType == ElementType.Object &&
			    instrs[i + 1].OpCode.Code == Code.Unbox_Any && (instrs[i + 1].Operand as ITypeDefOrRef)?.FullName == "System.Int32")
				return true;
		}
		return false;
	}

	// The VM stack type: declaring type of the push, a void one-argument virtual call on an object
	// loaded straight from the interpreter (`ldarg.0; ldfld stack; ... callvirt Push(value)`).
	public static TypeDef? StackType(IList<Instruction> instrs) {
		for (int i = instrs.Count - 1; i >= 0; i--) {
			if (instrs[i].OpCode.Code == Code.Callvirt && instrs[i].Operand is IMethod m &&
			    m.MethodSig is { Params.Count: 1 } sig && sig.RetType.ElementType == ElementType.Void &&
			    (LoadsFieldOfType(instrs, m.DeclaringType) || ReceiverIsInterpreterField(instrs, i, m.DeclaringType)))
				return m.DeclaringType.ResolveTypeDef();
		}
		// A handler that only pops still loads the stack object first.
		for (int i = 0; i + 2 < instrs.Count; i++) {
			if (instrs[i].OpCode.Code == Code.Ldarg_0 && instrs[i + 1].OpCode.Code == Code.Ldfld &&
			    instrs[i + 2].OpCode.Code == Code.Callvirt && instrs[i + 2].Operand is IMethod pop &&
			    pop.MethodSig is { Params.Count: 0 } popSig && popSig.RetType.ElementType == ElementType.Class &&
			    instrs[i + 1].Operand is IField f && IsStackFieldType(f, pop.DeclaringType))
				return pop.DeclaringType.ResolveTypeDef();
		}
		return null;
	}

	static bool LoadsFieldOfType(IList<Instruction> instrs, ITypeDefOrRef type) =>
		instrs.Any(i => i.OpCode.Code == Code.Ldfld && i.Operand is IField f &&
		                f.FieldSig?.Type.ToTypeDefOrRef()?.FullName == type.FullName);

	// Some builds declare the interpreter's stack field as `object` and call through it directly, so the
	// field's type says nothing; what identifies the stack is that the call's receiver is that field.
	static bool IsStackFieldType(IField f, ITypeDefOrRef stackType) {
		var type = f.FieldSig?.Type;
		return type != null && (type.ToTypeDefOrRef()?.FullName == stackType.FullName || type.ElementType == ElementType.Object);
	}

	// The instruction that produced the first (deepest) operand of the instruction at index, walking back
	// by stack effect within straight-line code; null if that crosses control flow.
	public static Instruction? FirstOperandProducer(IList<Instruction> instrs, int index) {
		instrs[index].CalculateStackUsage(out _, out int depth);
		for (int i = index - 1; i >= 0 && depth > 0; i--) {
			var instr = instrs[i];
			if (instr.OpCode.FlowControl is not (FlowControl.Next or FlowControl.Call))
				return null;
			instr.CalculateStackUsage(out int pushes, out int pops);
			if (depth - pushes <= 0)
				return depth == 1 && pushes == 1 ? instr : null;
			depth = depth - pushes + pops;
		}
		return null;
	}

	// True if the receiver of the instance call at callIndex is `ldarg.0; ldfld F` with F the stack's type
	// or `object`. Walks back over the call's arguments by stack effect, within straight-line code.
	static bool ReceiverIsInterpreterField(IList<Instruction> instrs, int callIndex, ITypeDefOrRef stackType) {
		if (instrs[callIndex].Operand is not IMethod m || m.MethodSig is not { HasThis: true } sig)
			return false;
		int depth = sig.Params.Count + 1;
		for (int i = callIndex - 1; i >= 0; i--) {
			var instr = instrs[i];
			if (instr.OpCode.FlowControl is not (FlowControl.Next or FlowControl.Call))
				return false;
			instr.CalculateStackUsage(out int pushes, out int pops);
			if (depth - pushes <= 0)
				return depth == 1 && pushes == 1 && instr.OpCode.Code == Code.Ldfld && instr.Operand is IField f &&
				       IsStackFieldType(f, stackType) && i > 0 && instrs[i - 1].OpCode.Code == Code.Ldarg_0;
			depth = depth - pushes + pops;
		}
		return false;
	}

	// Only calls that return a stack element count: the stack type also has a parameterless getter for
	// its depth, which the `ret` handler consults and which pops nothing.
	public static int Pops(IList<Instruction> instrs) => PopInstructions(instrs).Count;

	public static List<Instruction> PopInstructions(IList<Instruction> instrs) {
		var stack = StackType(instrs);
		if (stack == null)
			return new List<Instruction>();
		return instrs.Where(i => i.OpCode.Code == Code.Callvirt && i.Operand is IMethod m &&
		                        m.DeclaringType.FullName == stack.FullName &&
		                        m.MethodSig is { Params.Count: 0 } sig && sig.RetType.ElementType == ElementType.Class).ToList();
	}

	// A popped value tested as a reference holder (`pop; isinst <holder base>`): the VM's form of a
	// managed pointer. ldobj/stobj/initobj pop one; box and friends pop a plain value.
	public static bool PopsReference(IList<Instruction> instrs) {
		var pops = PopInstructions(instrs);
		foreach (var pop in pops) {
			int index = instrs.IndexOf(pop);
			if (index + 1 < instrs.Count && instrs[index + 1].OpCode.Code == Code.Isinst &&
			    instrs[index + 1].Operand is ITypeDefOrRef holder && !holder.FullName.StartsWith("System."))
				return true;
		}
		return false;
	}

	public static int Pushes(IList<Instruction> instrs) {
		var stack = StackType(instrs);
		if (stack == null)
			return 0;
		return instrs.Count(i => i.OpCode.Code == Code.Callvirt && i.Operand is IMethod m &&
		                         m.DeclaringType.FullName == stack.FullName &&
		                         m.MethodSig is { Params.Count: 1 } sig && sig.RetType.ElementType == ElementType.Void);
	}

	// `newobj X::.ctor(FieldInfo, Object)`: a reference to a field, as the VM represents one.
	public static Instruction? FieldReferenceCtor(IList<Instruction> instrs) =>
		instrs.FirstOrDefault(i => i.OpCode.Code == Code.Newobj && i.Operand is IMethod m &&
		                           m.MethodSig is { Params.Count: 2 } sig &&
		                           sig.Params[0].FullName == "System.Reflection.FieldInfo" &&
		                           sig.Params[1].ElementType == ElementType.Object);

	public static bool PrecededByLdnull(IList<Instruction> instrs, Instruction? instr) {
		if (instr == null)
			return false;
		int index = instrs.IndexOf(instr);
		return index > 0 && instrs[index - 1].OpCode.Code == Code.Ldnull;
	}
}

// Every semantic pattern matches anywhere and decides in Verify.
internal abstract record SemanticPattern : IOpcodePattern {
	public override IList<OpCode> Pattern => new List<OpCode> { OpCodes.Ret };
	public override bool MatchAnywhere => true;
}

// ResolveField(operand).GetValue(pop), pushed.
internal record LdfldSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Ldfld;

	public override bool Verify(IList<Instruction> instrs) {
		if (!HandlerFacts.ReadsOperand(instrs) || !HandlerFacts.Calls(instrs, "System.Reflection.Module", "ResolveField"))
			return false;
		var getValue = instrs.FirstOrDefault(i => i.Operand is IMethod m && m.Name == "GetValue" &&
		                                          m.DeclaringType?.FullName == "System.Reflection.FieldInfo");
		return getValue != null && !HandlerFacts.PrecededByLdnull(instrs, getValue) &&
		       !HandlerFacts.Calls(instrs, "System.Reflection.FieldInfo", "SetValue") &&
		       HandlerFacts.FieldReferenceCtor(instrs) == null;
	}
}

// A reference to a static field: RegTag(ResolveField(operand), null), pushed.
internal record LdsfldaSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Ldsflda;

	public override bool Verify(IList<Instruction> instrs) {
		var ctor = HandlerFacts.FieldReferenceCtor(instrs);
		return ctor != null && HandlerFacts.PrecededByLdnull(instrs, ctor) &&
		       HandlerFacts.ReadsOperand(instrs) && HandlerFacts.Calls(instrs, "System.Reflection.Module", "ResolveField") &&
		       HandlerFacts.Pops(instrs) == 0 &&
		       !HandlerFacts.Calls(instrs, "System.Reflection.FieldInfo", "GetValue") &&
		       !HandlerFacts.Calls(instrs, "System.Reflection.FieldInfo", "SetValue");
	}
}

// A reference to an instance field: RegTag(ResolveField(operand), pop), pushed.
internal record LdfldaSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Ldflda;

	public override bool Verify(IList<Instruction> instrs) {
		var ctor = HandlerFacts.FieldReferenceCtor(instrs);
		return ctor != null && !HandlerFacts.PrecededByLdnull(instrs, ctor) &&
		       HandlerFacts.ReadsOperand(instrs) && HandlerFacts.Calls(instrs, "System.Reflection.Module", "ResolveField") &&
		       HandlerFacts.Pops(instrs) >= 1 &&
		       !HandlerFacts.Calls(instrs, "System.Reflection.FieldInfo", "GetValue") &&
		       !HandlerFacts.Calls(instrs, "System.Reflection.FieldInfo", "SetValue");
	}
}

// ResolveType(operand); pop; push it if assignable, else null. No exception: that is castclass.
internal record IsinstSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Isinst;

	public override bool Verify(IList<Instruction> instrs) =>
		HandlerFacts.ReadsOperand(instrs) &&
		HandlerFacts.Calls(instrs, "System.Reflection.Module", "ResolveType") &&
		HandlerFacts.Calls(instrs, "System.Type", "IsAssignableFrom") &&
		!HandlerFacts.Throws(instrs) &&
		!HandlerFacts.Calls(instrs, "System.Activator", "CreateInstance");
}

// ResolveMethod(operand).MethodHandle.GetFunctionPointer(), pushed, nothing popped (ldvirtftn pops
// the object whose virtual method it looks up).
internal record LdftnSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Ldftn;

	public override bool Verify(IList<Instruction> instrs) =>
		HandlerFacts.ReadsOperand(instrs) &&
		HandlerFacts.Calls(instrs, "System.Reflection.Module", "ResolveMethod") &&
		HandlerFacts.Calls(instrs, "System.RuntimeMethodHandle", "GetFunctionPointer") &&
		HandlerFacts.Pops(instrs) == 0;
}

// Pop the index and the array, Array.GetValue(index), typed by the array's element type. No operand:
// the typed element loads have their own handlers, and ldelem <T> would carry a type token.
internal record LdelemRefSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Ldelem_Ref;

	public override bool Verify(IList<Instruction> instrs) =>
		!HandlerFacts.ReadsOperand(instrs) &&
		HandlerFacts.Calls(instrs, "System.Array", "GetValue") &&
		HandlerFacts.Calls(instrs, "System.Type", "GetElementType") &&
		!HandlerFacts.Calls(instrs, "System.Array", "SetValue");
}

// Two pops (value, then the reference below it), nothing pushed, no operand, no framework call: a
// store through a reference. The VM folds every stind variant into one handler; the concrete one is
// chosen when the method is rebuilt (VMMethod.ConcretizeIndirect).
internal record StindSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Stind_Ref;

	public override bool Verify(IList<Instruction> instrs) =>
		!HandlerFacts.ReadsOperand(instrs) &&
		HandlerFacts.Pops(instrs) == 2 && HandlerFacts.Pushes(instrs) == 0 &&
		!instrs.Any(i => i.OpCode.Code == Code.Stfld) && !HandlerFacts.PopsReference(instrs) &&
		instrs.Count <= 16 &&
		!HandlerFacts.CallsFramework(instrs) &&
		!HandlerFacts.Throws(instrs);
}

// ResolveType(operand), pop, convert, copy a value type, pushed wrapped as an object reference;
// a null input becomes a default instance.
internal record BoxSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Box;

	public override bool Verify(IList<Instruction> instrs) =>
		HandlerFacts.ReadsOperand(instrs) &&
		HandlerFacts.Calls(instrs, "System.Reflection.Module", "ResolveType") &&
		HandlerFacts.Calls(instrs, "System.Activator", "CreateInstance") &&
		HandlerFacts.Pops(instrs) == 1 && HandlerFacts.Pushes(instrs) >= 1 && !HandlerFacts.PopsReference(instrs) &&
		!HandlerFacts.Calls(instrs, "System.Type", "IsAssignableFrom") &&
		!HandlerFacts.Calls(instrs, "System.Type", "get_IsValueType") &&
		!HandlerFacts.Throws(instrs);
}

// The typed reference-holder family. All resolve a type operand; they differ in whether a reference
// holder is popped and what is pushed. An earlier reading took the stobj handler for unbox.any: it
// pops a value, converts it and copies value types, like unbox.any does - but then pops a reference
// and stores through it, which unbox.any never does. The holder test is what tells them apart, and
// no handler in hand has been identified as unbox.any, so none is mapped to it.

// Pop a value, pop a reference, store the converted value through it.
internal record StobjSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Stobj;

	public override bool Verify(IList<Instruction> instrs) =>
		HandlerFacts.ReadsOperand(instrs) &&
		HandlerFacts.Calls(instrs, "System.Reflection.Module", "ResolveType") &&
		HandlerFacts.Calls(instrs, "System.Type", "get_IsValueType") &&
		HandlerFacts.PopsReference(instrs) && HandlerFacts.Pops(instrs) == 2 && HandlerFacts.Pushes(instrs) == 0;
}

// Pop a reference, push the value it points at.
internal record LdobjSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Ldobj;

	public override bool Verify(IList<Instruction> instrs) =>
		HandlerFacts.ReadsOperand(instrs) &&
		HandlerFacts.Calls(instrs, "System.Reflection.Module", "ResolveType") &&
		HandlerFacts.PopsReference(instrs) && HandlerFacts.Pops(instrs) == 1 && HandlerFacts.Pushes(instrs) == 1 &&
		!HandlerFacts.Calls(instrs, "System.Activator", "CreateInstance");
}

// Pop a reference and store a default value through it.
internal record InitobjSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Initobj;

	public override bool Verify(IList<Instruction> instrs) =>
		HandlerFacts.ReadsOperand(instrs) &&
		HandlerFacts.Calls(instrs, "System.Reflection.Module", "ResolveType") &&
		HandlerFacts.Calls(instrs, "System.Activator", "CreateInstance") &&
		HandlerFacts.PopsReference(instrs) && HandlerFacts.Pops(instrs) == 1 && HandlerFacts.Pushes(instrs) == 0;
}

// The address of a local or an argument. Assigned by PatternMatcher.MatchAddressOfLocalOrArgument,
// which can compare against the handlers already mapped; never matched on its own.
internal record LdlocaSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Ldloca;
	public override bool Verify(IList<Instruction> instrs) => false;
}

internal record LdargaSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Ldarga;
	public override bool Verify(IList<Instruction> instrs) => false;
}

// ResolveField(operand).GetValue(null), pushed: a static field.
internal record LdsfldSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Ldsfld;
	public override bool Verify(IList<Instruction> instrs) {
		if (!HandlerFacts.ReadsOperand(instrs) || !HandlerFacts.Calls(instrs, "System.Reflection.Module", "ResolveField"))
			return false;
		var getValue = instrs.FirstOrDefault(i => i.Operand is IMethod m && m.Name == "GetValue" &&
		                                          m.DeclaringType?.FullName == "System.Reflection.FieldInfo");
		return getValue != null && HandlerFacts.PrecededByLdnull(instrs, getValue) &&
		       HandlerFacts.Pops(instrs) == 0 && HandlerFacts.Pushes(instrs) == 1 &&
		       !HandlerFacts.Calls(instrs, "System.Reflection.FieldInfo", "SetValue") &&
		       HandlerFacts.FieldReferenceCtor(instrs) == null;
	}
}

// ResolveField(operand).SetValue(null, pop): a static field store.
internal record StsfldSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Stsfld;
	public override bool Verify(IList<Instruction> instrs) {
		if (!HandlerFacts.ReadsOperand(instrs) || !HandlerFacts.Calls(instrs, "System.Reflection.Module", "ResolveField"))
			return false;
		int setValue = instrs.ToList().FindIndex(i => i.Operand is IMethod m && m.Name == "SetValue" &&
		                                              m.DeclaringType?.FullName == "System.Reflection.FieldInfo" &&
		                                              m.MethodSig?.Params.Count == 2);
		return setValue >= 2 && instrs[setValue - 2].OpCode.Code == Code.Ldnull &&
		       HandlerFacts.Pops(instrs) == 1 && HandlerFacts.Pushes(instrs) == 0 &&
		       !HandlerFacts.Calls(instrs, "System.Reflection.FieldInfo", "GetValue") &&
		       HandlerFacts.FieldReferenceCtor(instrs) == null;
	}
}

// Array.CreateInstance(ResolveType(operand), pop), pushed.
internal record NewarrSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Newarr;
	public override bool Verify(IList<Instruction> instrs) =>
		HandlerFacts.ReadsOperand(instrs) &&
		HandlerFacts.Calls(instrs, "System.Reflection.Module", "ResolveType") &&
		HandlerFacts.Calls(instrs, "System.Array", "CreateInstance") &&
		HandlerFacts.Pops(instrs) == 1 && HandlerFacts.Pushes(instrs) == 1;
}

// (ConstructorInfo)ResolveMethod(operand), arguments popped, ConstructorInfo.Invoke(args), pushed.
// A `call` of a constructor goes through MethodBase.Invoke(target, args) instead.
internal record NewobjSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Newobj;
	public override bool Verify(IList<Instruction> instrs) =>
		HandlerFacts.ReadsOperand(instrs) &&
		HandlerFacts.Calls(instrs, "System.Reflection.Module", "ResolveMethod") &&
		instrs.Any(i => i.OpCode.Code == Code.Castclass && (i.Operand as ITypeDefOrRef)?.FullName == "System.Reflection.ConstructorInfo") &&
		instrs.Any(i => i.Operand is IMethod m && m.Name == "Invoke" &&
		                m.DeclaringType?.FullName == "System.Reflection.ConstructorInfo" && m.MethodSig?.Params.Count == 1) &&
		!HandlerFacts.Calls(instrs, "System.Reflection.MethodBase", "Invoke") &&
		HandlerFacts.Pushes(instrs) >= 1;
}

// Pop a value into the argument array at the operand; the index is adjusted by MethodBase.IsStatic,
// and the static and instance paths each pop once, so two pops are counted.
internal record StargSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Starg;
	public override bool Verify(IList<Instruction> instrs) =>
		HandlerFacts.ReadsOperand(instrs) &&
		HandlerFacts.Calls(instrs, "System.Reflection.MethodBase", "get_IsStatic") &&
		instrs.Any(i => i.OpCode.Code == Code.Stelem_Ref) &&
		HandlerFacts.Pops(instrs) is 1 or 2 && HandlerFacts.Pushes(instrs) == 0 &&
		!HandlerFacts.Calls(instrs, "System.Reflection.Module", "ResolveMethod") &&
		!HandlerFacts.Calls(instrs, "System.Reflection.Module", "ResolveField");
}

// Like ldftn, but the method is looked up on the popped object.
internal record LdvirtftnSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Ldvirtftn;
	public override bool Verify(IList<Instruction> instrs) =>
		HandlerFacts.ReadsOperand(instrs) &&
		HandlerFacts.Calls(instrs, "System.Reflection.Module", "ResolveMethod") &&
		HandlerFacts.Calls(instrs, "System.RuntimeMethodHandle", "GetFunctionPointer") &&
		HandlerFacts.Pops(instrs) == 1;
}

// Pop a reference, throw unless it is one, push what it points at (`ldnull; callvirt object
// Deref(Type)`) re-wrapped by its runtime type. No operand: every ldind variant is folded into this
// handler, and the concrete one is chosen when the method is rebuilt (VMMethodLowering.ConcretizeIndirect).
internal record LdindSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Ldind_Ref;
	public override bool Verify(IList<Instruction> instrs) {
		if (HandlerFacts.ReadsOperand(instrs) || !HandlerFacts.Throws(instrs) ||
		    HandlerFacts.Pops(instrs) != 1 || HandlerFacts.Pushes(instrs) < 1)
			return false;
		if (instrs.Any(i => (i.OpCode.Code is Code.Call or Code.Callvirt or Code.Newobj) && i.Operand is IMethod m &&
		                    (m.DeclaringType?.FullName ?? "").StartsWith("System.") && m.FullName != "System.Type System.Object::GetType()"))
			return false;
		for (int i = 1; i < instrs.Count; i++) {
			if (instrs[i - 1].OpCode.Code == Code.Ldnull && instrs[i].OpCode.Code == Code.Callvirt && instrs[i].Operand is IMethod deref &&
			    deref.MethodSig is { Params.Count: 1 } sig && sig.Params[0].FullName == "System.Type" &&
			    sig.RetType.ElementType == ElementType.Object)
				return true;
		}
		return false;
	}
}

// Two values popped, compared by a virtual helper on the VM's value type, 1 or 0 pushed. Which
// comparison it is shows in the helper's implementations: the one ordered-comparison opcode they use.
// ceq is matched by its sequence pattern and is not one of these.
internal static class Comparison {
	public static Code? Of(IList<Instruction> instrs) {
		if (HandlerFacts.ReadsOperand(instrs) || HandlerFacts.Pops(instrs) != 2 || HandlerFacts.Pushes(instrs) < 1)
			return null;
		int compareAt = -1;
		for (int i = 0; i < instrs.Count; i++) {
			if (instrs[i].OpCode.Code == Code.Callvirt && instrs[i].Operand is IMethod m &&
			    m.MethodSig is { Params.Count: 1 } sig && sig.RetType.ElementType == ElementType.Boolean &&
			    !(m.DeclaringType?.FullName ?? "").StartsWith("System.")) {
				if (compareAt >= 0)
					return null;
				compareAt = i;
			}
		}
		if (compareAt < 1)
			return null;
		// The receiver must be the first operand: the top was popped first and stored, then reloaded as
		// the argument.
		int firstPop = instrs.IndexOf(HandlerFacts.PopInstructions(instrs)[0]);
		if (firstPop + 1 >= instrs.Count || !instrs[firstPop + 1].IsStloc() || !instrs[compareAt - 1].IsLdloc() ||
		    instrs[firstPop + 1].GetLocal(null)?.Index != instrs[compareAt - 1].GetLocal(null)?.Index)
			return null;
		var callee = ((IMethod)instrs[compareAt].Operand).ResolveMethodDef();
		if (callee == null)
			return null;
		var found = new HashSet<Code>();
		foreach (var impl in Implementations(callee))
			foreach (var ins in impl.Body.Instructions)
				if (ins.OpCode.Code is Code.Cgt or Code.Cgt_Un or Code.Clt or Code.Clt_Un or Code.Ceq)
					found.Add(ins.OpCode.Code);
		return found.Count == 1 && !found.Contains(Code.Ceq) ? found.First() : null;
	}

	// Every body in the module that implements or overrides the given virtual helper.
	public static IEnumerable<MethodDef> Implementations(MethodDef method) =>
		method.Module.GetTypes().SelectMany(t => t.Methods)
		      .Where(m => m.HasBody && m.Name == method.Name && m.Parameters.Count == method.Parameters.Count);
}

internal record CgtSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Cgt;
	public override bool Verify(IList<Instruction> instrs) => Comparison.Of(instrs) == Code.Cgt;
}

internal record CgtUnSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Cgt_Un;
	public override bool Verify(IList<Instruction> instrs) => Comparison.Of(instrs) == Code.Cgt_Un;
}

internal record CltSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Clt;
	public override bool Verify(IList<Instruction> instrs) => Comparison.Of(instrs) == Code.Clt;
}

internal record CltUnSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Clt_Un;
	public override bool Verify(IList<Instruction> instrs) => Comparison.Of(instrs) == Code.Clt_Un;
}

// Pop a value, convert it to the VM's native-int value (built from a 64-bit value, sized by
// IntPtr.Size), push it. Each conversion has its own helper, a virtual method on the VM's numeric
// type returning the native-int type; which conversion it is shows in the conversions its
// implementations reach: none checked is conv.i / conv.u by the target's signedness, checked ones are
// conv.ovf.i / conv.ovf.u, with `.un` when they treat the source as unsigned. Anything mixed is left
// unmapped.
internal static class NativeIntConversion {
	public static Code? Of(IList<Instruction> instrs) {
		if (HandlerFacts.ReadsOperand(instrs) || HandlerFacts.Pops(instrs) != 1 || HandlerFacts.Pushes(instrs) != 1 ||
		    HandlerFacts.CallsFramework(instrs))
			return null;
		var pops = HandlerFacts.PopInstructions(instrs);
		var element = (pops[0].Operand as IMethod)?.MethodSig?.RetType.FullName;
		var calls = instrs.Where(i => i.OpCode.Code == Code.Callvirt && i.Operand is IMethod m &&
		                              m.MethodSig is { Params.Count: 0 } sig && sig.RetType.ElementType == ElementType.Class &&
		                              sig.RetType.FullName != element && !pops.Contains(i)).ToList();
		if (calls.Count != 1 || ((IMethod)calls[0].Operand).ResolveMethodDef() is not { } callee)
			return null;
		var direct = Comparison.Implementations(callee).ToList();
		if (!direct.Any(m => m.Body.Instructions.Any(i => i.Operand is IMethod im && im.FullName == "System.Int32 System.IntPtr::get_Size()")))
			return null;
		var reached = new HashSet<Code>();
		var seen = new HashSet<MethodDef>();
		foreach (var impl in direct)
			Reach(impl, seen, reached, 0);
		bool ovf = reached.Any(IsOverflowChecked);
		var relevant = reached.Where(c => IsOverflowChecked(c) == ovf).ToList();
		bool signed = relevant.Any(c => c is Code.Conv_I4 or Code.Conv_I8 or Code.Conv_Ovf_I4 or Code.Conv_Ovf_I8 or Code.Conv_Ovf_I4_Un or Code.Conv_Ovf_I8_Un);
		bool unsigned = relevant.Any(c => c is Code.Conv_U4 or Code.Conv_U8 or Code.Conv_Ovf_U4 or Code.Conv_Ovf_U8 or Code.Conv_Ovf_U4_Un or Code.Conv_Ovf_U8_Un);
		if (signed == unsigned)
			return null;
		if (!ovf)
			return signed ? Code.Conv_I : Code.Conv_U;
		bool un = relevant.Any(c => c is Code.Conv_Ovf_I4_Un or Code.Conv_Ovf_I8_Un or Code.Conv_Ovf_U4_Un or Code.Conv_Ovf_U8_Un);
		return signed ? (un ? Code.Conv_Ovf_I_Un : Code.Conv_Ovf_I) : (un ? Code.Conv_Ovf_U_Un : Code.Conv_Ovf_U);
	}

	static bool IsOverflowChecked(Code code) => code is Code.Conv_Ovf_I4 or Code.Conv_Ovf_I8 or Code.Conv_Ovf_I4_Un or
		Code.Conv_Ovf_I8_Un or Code.Conv_Ovf_U4 or Code.Conv_Ovf_U8 or Code.Conv_Ovf_U4_Un or Code.Conv_Ovf_U8_Un;

	// The 32/64-bit conversions reachable from a helper through the VM's own helpers.
	static void Reach(MethodDef method, HashSet<MethodDef> seen, HashSet<Code> reached, int depth) {
		if (depth > 4 || !seen.Add(method))
			return;
		foreach (var ins in method.Body.Instructions) {
			if (ins.OpCode.Code is Code.Conv_I4 or Code.Conv_I8 or Code.Conv_U4 or Code.Conv_U8 || IsOverflowChecked(ins.OpCode.Code))
				reached.Add(ins.OpCode.Code);
			if (ins.OpCode.Code is Code.Call or Code.Callvirt && ins.Operand is IMethod called &&
			    !(called.DeclaringType?.FullName ?? "").StartsWith("System.") && called.ResolveMethodDef() is { } def)
				foreach (var impl in Comparison.Implementations(def))
					Reach(impl, seen, reached, depth + 1);
		}
	}
}

internal record ConvISemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Conv_I;
	public override bool Verify(IList<Instruction> instrs) => NativeIntConversion.Of(instrs) == Code.Conv_I;
}

internal record ConvUSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Conv_U;
	public override bool Verify(IList<Instruction> instrs) => NativeIntConversion.Of(instrs) == Code.Conv_U;
}

internal record ConvOvfISemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Conv_Ovf_I;
	public override bool Verify(IList<Instruction> instrs) => NativeIntConversion.Of(instrs) == Code.Conv_Ovf_I;
}

internal record ConvOvfIUnSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Conv_Ovf_I_Un;
	public override bool Verify(IList<Instruction> instrs) => NativeIntConversion.Of(instrs) == Code.Conv_Ovf_I_Un;
}

internal record ConvOvfUSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Conv_Ovf_U;
	public override bool Verify(IList<Instruction> instrs) => NativeIntConversion.Of(instrs) == Code.Conv_Ovf_U;
}

internal record ConvOvfUUnSemantic : SemanticPattern {
	public override OpCode Opcode => OpCodes.Conv_Ovf_U_Un;
	public override bool Verify(IList<Instruction> instrs) => NativeIntConversion.Of(instrs) == Code.Conv_Ovf_U_Un;
}

// A typed element load whose element type is a constant in the handler rather than an operand.
// Assigned by PatternMatcher.MatchTypedElementLoads, which resolves the type; never matched on its own.
internal record TypedElementLoad : SemanticPattern {
	readonly OpCode opcode = OpCodes.Nop;
	public TypedElementLoad() { }
	public TypedElementLoad(OpCode opcode) => this.opcode = opcode;
	public override OpCode Opcode => opcode;
	public override bool Verify(IList<Instruction> instrs) => false;
}
