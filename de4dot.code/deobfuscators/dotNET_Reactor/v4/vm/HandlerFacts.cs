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

// Finds the VM's evaluation stack type from a handler's instructions: the declaring type of the push, a
// one-argument void call on an object loaded from the interpreter, or, for a handler that only pops, of
// a parameterless call returning an element. Used by HandlerAnalysis to build the VM model.
internal static class HandlerFacts {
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
}
