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
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4.rvm {
	// One argument of a stub call. Pair-typed parameters carry a long and an object; the stub reads
	// one of them through a getter, so when inlining the right component is pushed directly.
	sealed class RvmStubArg {
		public Action Push;
		public Action PushLong, PushObject;
		public RvmStubArg[] Elements;
	}

	sealed partial class RvmLifter {
		public int InlinedStubCalls { get; private set; }
		public int StubCalls { get; private set; }
		int inlineEnd = -1;

		RvmStubArg ArgO(int reg) => new() { Push = () => LdO(reg) };
		RvmStubArg ArgR(int reg) => new() { Push = () => LdR(reg) };
		RvmStubArg ArgI4(int reg) => new() { Push = () => LdI4(reg) };
		RvmStubArg ArgIndex(int reg) => new() { Push = () => LdIndexChecked(reg) };
		RvmStubArg ArgNull() => new() { Push = () => Emit(OpCodes.Ldnull) };

		RvmStubArg ArgPair(MethodDef ctor, bool isObject, int reg) => new() {
			Push = () => PushPair(ctor, isObject, reg),
			PushLong = () => { if (isObject) Emit(OpCodes.Ldc_I8, 0L); else LdR(reg); },
			PushObject = () => { if (isObject) LdO(reg); else Emit(OpCodes.Ldnull); },
		};

		void EmitStubCall(MethodDef m, params RvmStubArg[] args) {
			StubCalls++;
			if (TryInline(m, args)) {
				InlinedStubCalls++;
				inlineEnd = il.Count;
				return;
			}
			foreach (var a in args)
				a.Push();
			Emit(OpCodes.Call, m);
		}

		// Discards a stub's result. Inlined stubs of void operations end with a dummy constant.
		void PopStubResult(MethodDef m) {
			if (m.MethodSig.RetType.ElementType == ElementType.Void)
				return;
			if (inlineEnd == il.Count && il.Count > 0) {
				var last = il[il.Count - 1];
				if (last.IsLdcI4() || last.OpCode.Code is Code.Ldc_I8 or Code.Ldnull or Code.Ldc_R8) {
					il.RemoveAt(il.Count - 1);
					return;
				}
			}
			Emit(OpCodes.Pop);
		}

		bool TryInline(MethodDef m, RvmStubArg[] args) {
			if (!CanInline(m) || m.Parameters.Count != args.Length)
				return false;
			int ilStart = il.Count, localStart = locals.Count;
			if (InlineBody(m, args))
				return true;
			il.RemoveRange(ilStart, il.Count - ilStart);
			locals.RemoveRange(localStart, locals.Count - localStart);
			return false;
		}

		bool CanInline(MethodDef m) {
			if (!m.IsStatic || m.Body == null || m.HasGenericParameters || m.Body.HasExceptionHandlers)
				return false;
			var instrs = m.Body.Instructions;
			if (instrs.Count == 0 || instrs[instrs.Count - 1].OpCode.Code != Code.Ret)
				return false;
			bool sameType = m.DeclaringType == target.DeclaringType;
			if (!sameType && (m.DeclaringType.HasGenericParameters || target.DeclaringType.HasGenericParameters))
				return false;
			for (int i = 0; i < instrs.Count; i++) {
				var instr = instrs[i];
				switch (instr.OpCode.FlowControl) {
				case FlowControl.Branch:
				case FlowControl.Cond_Branch:
				case FlowControl.Throw:
					return false;
				case FlowControl.Return:
					if (i != instrs.Count - 1)
						return false;
					break;
				}
				switch (instr.OpCode.Code) {
				case Code.Starg: case Code.Starg_S: case Code.Jmp: case Code.Localloc: case Code.Tailcall: case Code.Arglist:
					return false;
				}
				if (!sameType && !IsAccessible(instr.Operand))
					return false;
			}
			return true;
		}

		// Conservative: definitions in this module are only used from another type when public.
		bool IsAccessible(object operand) {
			switch (operand) {
			case MethodDef md: return md.IsPublic && IsVisibleType(md.DeclaringType);
			case FieldDef fd: return fd.IsPublic && IsVisibleType(fd.DeclaringType);
			case TypeDef td: return IsVisibleType(td);
			case MemberRef mr: return mr.DeclaringType is not TypeDef || mr.ResolveMethodDef() is not { } r || IsAccessible(r);
			case MethodSpec ms: return IsAccessible(ms.Method);
			case TypeSpec: return true;
			default: return true;
			}
		}

		bool IsVisibleType(TypeDef td) {
			for (var t = td; t != null; t = t.DeclaringType) {
				if (t == target.DeclaringType)
					return true;
				if (t.IsNested ? !t.IsNestedPublic : !t.IsPublic)
					return false;
			}
			return true;
		}

		bool InlineBody(MethodDef m, RvmStubArg[] args) {
			var instrs = m.Body.Instructions;
			var localMap = new Dictionary<Local, Local>();
			Local MapLocal(Local l) {
				if (!localMap.TryGetValue(l, out var nl))
					localMap[l] = nl = AddLocal(l.Type);
				return nl;
			}

			for (int i = 0; i < instrs.Count - 1; i++) {
				var instr = instrs[i];
				switch (instr.OpCode.Code) {
				case Code.Ldarg: case Code.Ldarg_S: case Code.Ldarg_0: case Code.Ldarg_1: case Code.Ldarg_2: case Code.Ldarg_3: {
					var arg = args[instr.GetParameterIndex()];
					// pair[] element component: ldarg; ldc.i4 k; ldelema pair; call getter
					if (arg.Elements != null && i + 3 < instrs.Count && instrs[i + 1].IsLdcI4() &&
						instrs[i + 2].OpCode.Code == Code.Ldelema && PairComponent(instrs[i + 3]) is bool isObj) {
						int k = instrs[i + 1].GetLdcI4Value();
						if ((uint)k >= (uint)arg.Elements.Length)
							return false;
						var push = isObj ? arg.Elements[k].PushObject : arg.Elements[k].PushLong;
						if (push == null)
							return false;
						push();
						i += 3;
						break;
					}
					arg.Push();
					break;
				}
				case Code.Ldarga: case Code.Ldarga_S: {
					var arg = args[instr.GetParameterIndex()];
					if (i + 1 >= instrs.Count || PairComponent(instrs[i + 1]) is not bool isObj)
						return false;
					var push = isObj ? arg.PushObject : arg.PushLong;
					if (push == null)
						return false;
					push();
					i++;
					break;
				}
				case Code.Ldloc: case Code.Ldloc_S: case Code.Ldloc_0: case Code.Ldloc_1: case Code.Ldloc_2: case Code.Ldloc_3:
					Emit(OpCodes.Ldloc, MapLocal(instr.GetLocal(m.Body.Variables)));
					break;
				case Code.Stloc: case Code.Stloc_S: case Code.Stloc_0: case Code.Stloc_1: case Code.Stloc_2: case Code.Stloc_3:
					Emit(OpCodes.Stloc, MapLocal(instr.GetLocal(m.Body.Variables)));
					break;
				case Code.Ldloca: case Code.Ldloca_S:
					Emit(OpCodes.Ldloca, MapLocal((Local)instr.Operand));
					break;
				default:
					if (instr.Operand is Instruction or Instruction[] or Parameter or Local)
						return false;
					il.Add(new Instruction(instr.OpCode, instr.Operand));
					break;
				}
			}
			return true;
		}

		// true: the instruction reads the object half of a pair, false: the long half, null: neither.
		static bool? PairComponent(Instruction instr) {
			TypeSig type = null;
			if (instr.OpCode.Code == Code.Call && instr.Operand is IMethod getter && getter.MethodSig is { HasThis: true } sig && sig.Params.Count == 0)
				type = sig.RetType;
			else if (instr.OpCode.Code == Code.Ldfld && instr.Operand is IField field)
				type = field.FieldSig?.Type;
			return type?.ElementType switch {
				ElementType.Object => true,
				ElementType.I8 => false,
				_ => null,
			};
		}
	}
}
