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
			    LoadsFieldOfType(instrs, m.DeclaringType))
				return m.DeclaringType.ResolveTypeDef();
		}
		// A handler that only pops still loads the stack object first.
		for (int i = 0; i + 2 < instrs.Count; i++) {
			if (instrs[i].OpCode.Code == Code.Ldarg_0 && instrs[i + 1].OpCode.Code == Code.Ldfld &&
			    instrs[i + 2].OpCode.Code == Code.Callvirt && instrs[i + 2].Operand is IMethod pop &&
			    pop.MethodSig is { Params.Count: 0 } popSig && popSig.RetType.ElementType == ElementType.Class &&
			    instrs[i + 1].Operand is IField f && f.FieldSig?.Type.ToTypeDefOrRef()?.FullName == pop.DeclaringType.FullName)
				return pop.DeclaringType.ResolveTypeDef();
		}
		return null;
	}

	static bool LoadsFieldOfType(IList<Instruction> instrs, ITypeDefOrRef type) =>
		instrs.Any(i => i.OpCode.Code == Code.Ldfld && i.Operand is IField f &&
		                f.FieldSig?.Type.ToTypeDefOrRef()?.FullName == type.FullName);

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
