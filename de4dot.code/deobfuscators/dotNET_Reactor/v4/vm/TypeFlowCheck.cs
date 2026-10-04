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

// A coarse type check of a rebuilt body, for telling apart candidate opcodes that have the same stack
// shape: the evaluation stack is tracked as CIL's stack categories (int32, int64, native int, float,
// object reference, managed pointer) and every instruction must receive categories it accepts, every
// call, field store, local store and return the categories its signature declares. Anything not known
// precisely is Unknown and accepted. It only ever compares categories, never class hierarchies, so it
// rejects nothing that is well typed.
internal static class TypeFlowCheck {
	enum T { Unknown, I4, I8, I, F, O, P }

	public static string? Check(CilBody body, MethodDef method) {
		var instrs = body.Instructions;
		var index = new Dictionary<Instruction, int>();
		for (int i = 0; i < instrs.Count; i++)
			index[instrs[i]] = i;
		var states = new List<T>?[instrs.Count];
		var work = new Stack<int>();
		void Flow(int target, List<T> stack) {
			if (target < 0 || target >= instrs.Count)
				return;
			var old = states[target];
			if (old == null) {
				states[target] = new List<T>(stack);
				work.Push(target);
			}
			else if (old.Count == stack.Count) {
				bool changed = false;
				for (int k = 0; k < old.Count; k++)
					if (old[k] != stack[k] && old[k] != T.Unknown) {
						old[k] = T.Unknown;
						changed = true;
					}
				if (changed)
					work.Push(target);
			}
		}
		Flow(0, new List<T>());
		foreach (var eh in body.ExceptionHandlers) {
			if (eh.HandlerStart != null && index.TryGetValue(eh.HandlerStart, out int h))
				Flow(h, eh.HandlerType is ExceptionHandlerType.Catch or ExceptionHandlerType.Filter ? new List<T> { T.O } : new List<T>());
			if (eh.FilterStart != null && index.TryGetValue(eh.FilterStart, out int f))
				Flow(f, new List<T> { T.O });
		}
		while (work.Count > 0) {
			int i = work.Pop();
			var stack = new List<T>(states[i]!);
			var ins = instrs[i];
			var problem = Step(ins, stack, method, body);
			if (problem != null)
				return $"IL_{i:X4} {ins.OpCode.Name}: {problem}";
			var flow = ins.OpCode.FlowControl;
			if (ins.Operand is Instruction target && index.TryGetValue(target, out int t))
				Flow(t, flow == FlowControl.Branch && ins.OpCode.Code is Code.Leave or Code.Leave_S ? new List<T>() : stack);
			if (ins.Operand is IList<Instruction> targets)
				foreach (var st in targets)
					if (index.TryGetValue(st, out int ti))
						Flow(ti, stack);
			if (flow is not (FlowControl.Branch or FlowControl.Return or FlowControl.Throw))
				Flow(i + 1, stack);
		}
		return null;
	}

	static T Of(TypeSig? sig) {
		sig = sig?.RemovePinnedAndModifiers();
		return sig?.ElementType switch {
			null => T.Unknown,
			ElementType.Boolean or ElementType.Char or ElementType.I1 or ElementType.U1 or ElementType.I2 or ElementType.U2 or
			ElementType.I4 or ElementType.U4 => T.I4,
			ElementType.I8 or ElementType.U8 => T.I8,
			ElementType.R4 or ElementType.R8 => T.F,
			ElementType.I or ElementType.U or ElementType.Ptr or ElementType.FnPtr => T.I,
			ElementType.ByRef => T.P,
			ElementType.Class or ElementType.Object or ElementType.String or ElementType.SZArray or ElementType.Array => T.O,
			ElementType.GenericInst => ((GenericInstSig)sig).GenericType is ClassSig ? T.O : T.Unknown,
			_ => T.Unknown,	// value types, generic parameters
		};
	}

	static bool Accepts(T expected, T actual) =>
		expected == T.Unknown || actual == T.Unknown || expected == actual ||
		expected == T.I && actual is T.I4 or T.P || expected == T.I4 && actual == T.I || expected == T.P && actual == T.I;

	static bool Numeric(T t) => t is T.Unknown or T.I4 or T.I8 or T.I or T.F;

	static string? Pop(List<T> stack, out T value) {
		value = T.Unknown;
		if (stack.Count == 0)
			return "stack underflow";
		value = stack[stack.Count - 1];
		stack.RemoveAt(stack.Count - 1);
		return null;
	}

	static string? Step(Instruction ins, List<T> stack, MethodDef method, CilBody body) {
		var code = ins.OpCode.Code;
		string? Need(T expected, string what) {
			var p = Pop(stack, out var v);
			if (p != null)
				return p;
			return Accepts(expected, v) ? null : $"{what} is {v}, expected {expected}";
		}
		string? NeedNumeric(string what) {
			var p = Pop(stack, out var v);
			if (p != null)
				return p;
			return Numeric(v) ? null : $"{what} is {v}, expected a number";
		}
		switch (code) {
		case Code.Add: case Code.Sub: case Code.Mul: case Code.Div: case Code.Div_Un: case Code.Rem: case Code.Rem_Un:
		case Code.And: case Code.Or: case Code.Xor: case Code.Add_Ovf: case Code.Add_Ovf_Un: case Code.Sub_Ovf: case Code.Sub_Ovf_Un:
		case Code.Mul_Ovf: case Code.Mul_Ovf_Un: {
			Pop(stack, out var b);
			Pop(stack, out var a);
			// Pointer arithmetic (add/sub on a managed pointer) is allowed.
			if (!(Numeric(a) || a == T.P) || !(Numeric(b) || b == T.P))
				return $"operands are {a} and {b}";
			stack.Add(a == T.Unknown ? b : a);
			return null;
		}
		case Code.Shl: case Code.Shr: case Code.Shr_Un: {
			var p = NeedNumeric("shift amount") ?? NeedNumeric("shifted value");
			if (p != null) return p;
			stack.Add(T.Unknown);
			return null;
		}
		case Code.Neg: case Code.Not: {
			Pop(stack, out var a);
			if (!Numeric(a)) return $"operand is {a}";
			stack.Add(a);
			return null;
		}
		case Code.Ceq: case Code.Cgt: case Code.Cgt_Un: case Code.Clt: case Code.Clt_Un: {
			Pop(stack, out var b);
			Pop(stack, out var a);
			if (a != T.Unknown && b != T.Unknown && Numeric(a) != Numeric(b) && !(code is Code.Ceq or Code.Cgt_Un))
				return $"compares {a} with {b}";
			stack.Add(T.I4);
			return null;
		}
		case Code.Ldlen: {
			var p = Need(T.O, "array");
			if (p != null) return p;
			stack.Add(T.I);
			return null;
		}
		case Code.Ckfinite: {
			Pop(stack, out var a);
			if (a is not (T.Unknown or T.F)) return $"operand is {a}";
			stack.Add(T.F);
			return null;
		}
		}
		if (ins.OpCode.Name.StartsWith("conv.")) {
			Pop(stack, out var a);
			if (!(Numeric(a) || a == T.P && code is Code.Conv_U or Code.Conv_I))
				return $"converts {a}";
			stack.Add(code switch {
				Code.Conv_I8 or Code.Conv_U8 or Code.Conv_Ovf_I8 or Code.Conv_Ovf_U8 or Code.Conv_Ovf_I8_Un or Code.Conv_Ovf_U8_Un => T.I8,
				Code.Conv_R4 or Code.Conv_R8 or Code.Conv_R_Un => T.F,
				Code.Conv_I or Code.Conv_U or Code.Conv_Ovf_I or Code.Conv_Ovf_U or Code.Conv_Ovf_I_Un or Code.Conv_Ovf_U_Un => T.I,
				_ => T.I4,
			});
			return null;
		}
		if (ins.OpCode.Name.StartsWith("ldind.")) {
			var p = Need(T.P, "address");
			if (p != null) return p;
			stack.Add(code switch {
				Code.Ldind_I8 => T.I8, Code.Ldind_R4 or Code.Ldind_R8 => T.F, Code.Ldind_I => T.I, Code.Ldind_Ref => T.O, _ => T.I4,
			});
			return null;
		}
		if (ins.OpCode.Name.StartsWith("stind.")) {
			var p = Pop(stack, out var v) ?? Need(T.P, "address");
			if (p != null) return p;
			var expected = code switch { Code.Stind_I8 => T.I8, Code.Stind_R4 or Code.Stind_R8 => T.F, Code.Stind_I => T.I, Code.Stind_Ref => T.O, _ => T.I4 };
			return Accepts(expected, v) ? null : $"stores {v} as {expected}";
		}
		switch (code) {
		case Code.Ldsfld: stack.Add(Of((ins.Operand as IField)?.FieldSig?.Type)); return null;
		case Code.Ldfld: {
			var p = Pop(stack, out var obj);
			if (p != null) return p;
			if (obj is not (T.Unknown or T.O or T.P or T.I)) return $"object is {obj}";
			stack.Add(Of((ins.Operand as IField)?.FieldSig?.Type));
			return null;
		}
		case Code.Stsfld: return Need(Of((ins.Operand as IField)?.FieldSig?.Type), "stored value");
		case Code.Stfld: {
			var p = Need(Of((ins.Operand as IField)?.FieldSig?.Type), "stored value");
			if (p != null) return p;
			Pop(stack, out var obj);
			return obj is T.Unknown or T.O or T.P or T.I ? null : $"object is {obj}";
		}
		case Code.Ldsflda: case Code.Ldflda: case Code.Ldloca: case Code.Ldloca_S: case Code.Ldarga: case Code.Ldarga_S: case Code.Ldelema:
			if (code == Code.Ldflda && Pop(stack, out _) is { } u1) return u1;
			if (code == Code.Ldelema && (NeedNumeric("index") ?? Need(T.O, "array")) is { } u2) return u2;
			stack.Add(T.P);
			return null;
		case Code.Ldstr: case Code.Ldnull: stack.Add(T.O); return null;
		case Code.Newarr: { var p = NeedNumeric("length"); if (p != null) return p; stack.Add(T.O); return null; }
		case Code.Ldc_I4: case Code.Ldc_I4_S: stack.Add(T.I4); return null;
		case Code.Ldc_I8: stack.Add(T.I8); return null;
		case Code.Ldc_R4: case Code.Ldc_R8: stack.Add(T.F); return null;
		case Code.Ldtoken: case Code.Ldftn: stack.Add(code == Code.Ldftn ? T.I : T.Unknown); return null;
		case Code.Ldvirtftn: { var p = Need(T.O, "object"); if (p != null) return p; stack.Add(T.I); return null; }
		case Code.Dup: { var p = Pop(stack, out var v); if (p != null) return p; stack.Add(v); stack.Add(v); return null; }
		case Code.Pop: return Pop(stack, out _);
		case Code.Isinst: case Code.Castclass: { var p = Need(T.O, "object"); if (p != null) return p; stack.Add(T.O); return null; }
		case Code.Box: { var p = Pop(stack, out _); if (p != null) return p; stack.Add(T.O); return null; }
		case Code.Unbox_Any: { var p = Need(T.O, "object"); if (p != null) return p; stack.Add(Of((ins.Operand as ITypeDefOrRef)?.ToTypeSig())); return null; }
		case Code.Throw: return Need(T.O, "exception");
		case Code.Ldloc: case Code.Ldloc_S: case Code.Ldloc_0: case Code.Ldloc_1: case Code.Ldloc_2: case Code.Ldloc_3:
			stack.Add(Of(ins.GetLocal(body.Variables)?.Type)); return null;
		case Code.Stloc: case Code.Stloc_S: case Code.Stloc_0: case Code.Stloc_1: case Code.Stloc_2: case Code.Stloc_3:
			return Need(Of(ins.GetLocal(body.Variables)?.Type), "stored value");
		case Code.Ldarg: case Code.Ldarg_S: case Code.Ldarg_0: case Code.Ldarg_1: case Code.Ldarg_2: case Code.Ldarg_3:
			stack.Add(Of(ins.GetParameter(method.Parameters)?.Type)); return null;
		case Code.Starg: case Code.Starg_S:
			return Need(Of(ins.GetParameter(method.Parameters)?.Type), "stored value");
		case Code.Ret:
			return method.MethodSig.RetType.ElementType == ElementType.Void ? null : Need(Of(method.MethodSig.RetType), "returned value");
		case Code.Call: case Code.Callvirt: case Code.Newobj: {
			if (ins.Operand is not IMethod m || m.MethodSig is not { } sig)
				break;
			for (int a = sig.Params.Count - 1; a >= 0; a--) {
				var p = Need(Of(sig.Params[a]), $"argument {a + 1} of {m.Name}");
				if (p != null) return p;
			}
			if (sig.HasThis && code != Code.Newobj) {
				var p = Pop(stack, out var self);
				if (p != null) return p;
				if (self is not (T.Unknown or T.O or T.P or T.I)) return $"`this` of {m.Name} is {self}";
			}
			if (code == Code.Newobj)
				stack.Add(m.DeclaringType?.IsValueType == true ? T.Unknown : T.O);
			else if (sig.RetType.ElementType != ElementType.Void)
				stack.Add(Of(sig.RetType));
			return null;
		}
		}
		// Everything else: apply the stack effect with unknown categories.
		ins.CalculateStackUsage(method.MethodSig.RetType.ElementType != ElementType.Void, out int pushes, out int pops);
		if (pops == -1)
			stack.Clear();
		else
			for (int k = 0; k < pops; k++)
				if (Pop(stack, out _) is { } problem)
					return problem;
		for (int k = 0; k < pushes; k++)
			stack.Add(T.Unknown);
		return null;
	}
}
