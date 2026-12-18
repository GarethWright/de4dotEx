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

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4.rvm {
	// Values produced while evaluating the registration code.
	sealed class RvmDelegateValue { public MethodDef Target; public override string ToString() => "&" + Target?.Name; }
	sealed class RvmNewValue { public IMethod Ctor; public List<object> Args; public override string ToString() => "new " + Ctor.DeclaringType.Name; }
	sealed class RvmTokenValue { public object Token; }
	sealed class RvmBoxValue { public object Value; public ITypeDefOrRef Type; }
	sealed class RvmArrayValue { public TypeSig ElementType; public object[] Items; }

	// The VM registers its methods from a static constructor:
	//   Register(RuntimeTypeHandle owner, string resourceName, int[] methodIds,
	//            CallStub[][] callStubs, Stub[][] stubs, Stub[][] objectStubs, object[][] constants, Stub[][] more)
	// Each stub table holds, per registered method, delegates to small generated static methods
	// ("stubs") that perform the method's external operations with Int64/Object parameters.
	sealed class RvmRegistration {
		public MethodDef Constructor, RegisterMethod;
		public string ResourceName;
		public int[] Ids;
		public RvmArrayValue CallStubs, Stubs, ObjectStubs, Constants, MoreStubs;

		public static RvmRegistration Find(ModuleDef module) {
			foreach (var type in module.GetTypes()) {
				var cctor = type.FindStaticConstructor();
				if (cctor?.Body == null)
					continue;
				foreach (var instr in cctor.Body.Instructions) {
					if (instr.OpCode.Code != Code.Call || instr.Operand is not MethodDef callee || !IsRegisterMethod(callee))
						continue;
					object[] args;
					try {
						Evaluate(cctor, null, callee, out args, 0);
					}
					catch (RvmLiftException) {
						continue;
					}
					if (args == null || args[1] is not string name || args[2] is not RvmArrayValue ids || ids.Items.Any(x => x is not int))
						continue;
					var tables = args.Skip(3).Select(a => a as RvmArrayValue).ToArray();
					if (tables.Any(t => t == null || t.Items.Length != ids.Items.Length || t.Items.Any(x => x is not RvmArrayValue)))
						continue;
					return new RvmRegistration {
						Constructor = cctor, RegisterMethod = callee, ResourceName = name,
						Ids = ids.Items.Cast<int>().ToArray(),
						CallStubs = tables[0], Stubs = tables[1], ObjectStubs = tables[2], Constants = tables[3], MoreStubs = tables[4],
					};
				}
			}
			return null;
		}

		public object[] Table(RvmArrayValue all, int methodIndex) => ((RvmArrayValue)all.Items[methodIndex]).Items;

		static bool IsRegisterMethod(MethodDef m) {
			if (!m.IsStatic || m.Parameters.Count != 8 || m.ReturnType.ElementType != ElementType.Void)
				return false;
			var p = m.Parameters;
			return p[0].Type.FullName == "System.RuntimeTypeHandle" && p[1].Type.ElementType == ElementType.String &&
				p[2].Type.FullName == "System.Int32[]" && p.Skip(3).All(x => x.Type is SZArraySig a && a.Next is SZArraySig);
		}

		// Straight-line evaluator: array initialisers, delegate creation and small factory methods.
		static object Evaluate(MethodDef method, object[] args, MethodDef stopAt, out object[] stopArgs, int depth) {
			stopArgs = null;
			if (depth > 4 || method.Body == null)
				throw new RvmLiftException("cannot evaluate " + method);
			var stack = new Stack<object>();
			object Pop() => stack.Count > 0 ? stack.Pop() : throw new RvmLiftException("stack underflow");
			foreach (var instr in method.Body.Instructions) {
				switch (instr.OpCode.Code) {
				case Code.Nop:
					break;
				case Code.Ldarg: case Code.Ldarg_S: case Code.Ldarg_0: case Code.Ldarg_1: case Code.Ldarg_2: case Code.Ldarg_3: {
					int index = instr.GetParameterIndex();
					if (args == null || (uint)index >= (uint)args.Length)
						throw new RvmLiftException("bad argument");
					stack.Push(args[index]);
					break;
				}
				case Code.Ldc_I4: case Code.Ldc_I4_S: case Code.Ldc_I4_0: case Code.Ldc_I4_1: case Code.Ldc_I4_2: case Code.Ldc_I4_3:
				case Code.Ldc_I4_4: case Code.Ldc_I4_5: case Code.Ldc_I4_6: case Code.Ldc_I4_7: case Code.Ldc_I4_8: case Code.Ldc_I4_M1:
					stack.Push(instr.GetLdcI4Value());
					break;
				case Code.Ldc_I8: stack.Push((long)instr.Operand); break;
				case Code.Ldstr: stack.Push((string)instr.Operand); break;
				case Code.Ldnull: stack.Push(null); break;
				case Code.Ldtoken: stack.Push(new RvmTokenValue { Token = instr.Operand }); break;
				case Code.Ldftn: stack.Push(new RvmDelegateValue { Target = (instr.Operand as IMethod)?.ResolveMethodDef() }); break;
				case Code.Box: stack.Push(new RvmBoxValue { Value = Pop(), Type = (ITypeDefOrRef)instr.Operand }); break;
				case Code.Dup: stack.Push(stack.Peek()); break;
				case Code.Pop: Pop(); break;
				case Code.Newarr: {
					if (Pop() is not int n || n < 0 || n > 0x100000)
						throw new RvmLiftException("bad array size");
					stack.Push(new RvmArrayValue { ElementType = ((ITypeDefOrRef)instr.Operand).ToTypeSig(), Items = new object[n] });
					break;
				}
				case Code.Stelem_Ref: case Code.Stelem_I4: case Code.Stelem_I8: case Code.Stelem_I1: case Code.Stelem_I2: case Code.Stelem: {
					var value = Pop();
					if (Pop() is not int index || Pop() is not RvmArrayValue array || (uint)index >= (uint)array.Items.Length)
						throw new RvmLiftException("bad array store");
					array.Items[index] = value;
					break;
				}
				case Code.Newobj: {
					var ctor = (IMethod)instr.Operand;
					var a = PopArgs(stack, ctor.MethodSig.Params.Count);
					if (a.Length == 2 && a[1] is RvmDelegateValue d && IsDelegateType(ctor.DeclaringType))
						stack.Push(d);
					else
						stack.Push(new RvmNewValue { Ctor = ctor, Args = a.ToList() });
					break;
				}
				case Code.Call: {
					var callee = (IMethod)instr.Operand;
					var a = PopArgs(stack, callee.MethodSig.Params.Count);
					var def = callee.ResolveMethodDef();
					if (stopAt != null && def == stopAt) {
						stopArgs = a;
						return null;
					}
					if (def?.Body == null || callee.MethodSig.HasThis)
						throw new RvmLiftException("cannot evaluate call to " + callee);
					if (callee.MethodSig.RetType.ElementType != ElementType.Void)
						stack.Push(EvaluateFactory(def, a, depth));
					break;
				}
				case Code.Ret:
					return stack.Count > 0 ? stack.Pop() : null;
				default:
					throw new RvmLiftException($"cannot evaluate {instr} in {method}");
				}
			}
			return null;
		}

		static object[] PopArgs(Stack<object> stack, int n) {
			if (stack.Count < n)
				throw new RvmLiftException("stack underflow");
			var a = new object[n];
			for (int i = n - 1; i >= 0; i--)
				a[i] = stack.Pop();
			return a;
		}

		// Stub factories either construct a call-stub descriptor (straight-line code) or wrap the
		// delegate according to its type (branching code); for the latter only the delegate matters.
		static object EvaluateFactory(MethodDef def, object[] args, int depth) {
			if (def.Body.Instructions.Any(i => i.OpCode.FlowControl is FlowControl.Cond_Branch or FlowControl.Branch or FlowControl.Throw))
				return args.OfType<RvmDelegateValue>().FirstOrDefault() ?? throw new RvmLiftException("factory without delegate");
			return Evaluate(def, args, null, out _, depth + 1);
		}

		static bool IsDelegateType(ITypeDefOrRef t) {
			var baseName = t.ResolveTypeDef()?.BaseType?.FullName;
			return baseName == "System.MulticastDelegate" || baseName == "System.Delegate";
		}
	}
}
