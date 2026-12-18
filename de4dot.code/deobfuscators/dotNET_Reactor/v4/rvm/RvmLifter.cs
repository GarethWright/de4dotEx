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
	sealed class RvmLiftException : Exception {
		public RvmLiftException(string message) : base(message) { }
	}

	// Translates one VM method back to CIL. Long registers become Int64 locals, object registers
	// become Object locals; external operations call the registered stub methods directly.
	sealed partial class RvmLifter {
		readonly ModuleDef module;
		readonly RvmMethod vm;
		readonly MethodDef target;
		readonly RvmRegistration reg;
		readonly int regIndex;
		readonly ICorLibTypes cor;
		readonly List<Instruction> il = new();
		readonly Instruction[] labels;
		readonly List<Local> locals = new();
		readonly List<Instruction> pendingTramps = new();
		Local[] r, o;
		RvmFlow flow;
		Local retLocal;
		Instruction epilogue;

		public RvmLifter(ModuleDef module, RvmMethod vm, MethodDef target, RvmRegistration reg, int regIndex) {
			this.module = module;
			this.vm = vm;
			this.target = target;
			this.reg = reg;
			this.regIndex = regIndex;
			cor = module.CorLibTypes;
			labels = vm.Code.Select(_ => Instruction.Create(OpCodes.Nop)).ToArray();
		}

		object[] Table(RvmArrayValue all) => reg.Table(all, regIndex);

		public CilBody Lift() {
			if (vm.Code.Length == 0)
				throw new RvmLiftException("empty method");
			if (vm.ByRefs != 0 || vm.ByRefSlots.Length != 0)
				throw new RvmLiftException("by-ref arguments are not supported");
			if (target.MethodSig.HasThis)
				throw new RvmLiftException("instance methods are not supported");
			r = Enumerable.Range(0, Math.Max(vm.LongRegs, 1)).Select(_ => new Local(cor.Int64)).ToArray();
			o = Enumerable.Range(0, Math.Max(vm.ObjRegs, 1)).Select(_ => new Local(cor.Object)).ToArray();
			locals.AddRange(r);
			locals.AddRange(o);
			flow = new RvmFlow(vm, this);
			EmitPrologue();

			var order = flow.Layout();
			var starts = new Dictionary<RvmFlow.Unit, int>();
			var ends = new Dictionary<RvmFlow.Unit, int>();
			var heads = new Dictionary<RvmFlow.Unit, Instruction>();
			if (order.Count == 0 || order[0].Pc != 0)
				il.Add(Instruction.Create(OpCodes.Br, labels[flow.Thread(0)]));
			for (int i = 0; i < order.Count; i++) {
				var item = order[i];
				foreach (var u in item.Enter) {
					starts[u] = il.Count;
					if (u.Kind == RvmFlow.UnitKind.Handler) {
						Instruction head;
						if (u.Clause.Kind == (int)RvmClauseKind.Catch)
							head = u.Clause.ExcReg >= 0 ? Instruction.Create(OpCodes.Stloc, O(u.Clause.ExcReg)) : Instruction.Create(OpCodes.Pop);
						else
							head = Instruction.Create(OpCodes.Nop);
						il.Add(head);
						heads[u] = head;
					}
				}
				int pc = item.Pc;
				il.Add(labels[pc]);
				EmitInstr(pc, vm.Code[pc]);
				bool contiguous = i + 1 < order.Count && pc + 1 < vm.Code.Length && order[i + 1].Pc == flow.Thread(pc + 1) &&
					item.Exit.Count == 0 && order[i + 1].Enter.Count == 0;
				if (flow.FallsThrough(pc) && !contiguous)
					Jump(OpCodes.Br, pc, pc + 1);
				il.AddRange(pendingTramps);
				pendingTramps.Clear();
				foreach (var u in item.Exit)
					ends[u] = il.Count;
			}
			if (epilogue != null) {
				il.Add(epilogue);
				if (retLocal != null)
					il.Add(Instruction.Create(OpCodes.Ldloc, retLocal));
				il.Add(Instruction.Create(OpCodes.Ret));
			}

			var body = new CilBody { InitLocals = true };
			foreach (var l in locals)
				body.Variables.Add(l);
			foreach (var i in il)
				body.Instructions.Add(i);
			// Inner handlers first
			foreach (var tryUnit in flow.Units.Where(u => u.Kind == RvmFlow.UnitKind.Try).OrderBy(u => u.Pcs.Count)) {
				foreach (var hu in tryUnit.Handlers) {
					var c = hu.Clause;
					var type = c.Kind switch {
						(int)RvmClauseKind.Catch => ExceptionHandlerType.Catch,
						(int)RvmClauseKind.Finally => ExceptionHandlerType.Finally,
						(int)RvmClauseKind.Fault => ExceptionHandlerType.Fault,
						_ => throw new RvmLiftException("clause kind " + c.Kind),
					};
					var eh = new ExceptionHandler(type) {
						TryStart = il[starts[tryUnit]], TryEnd = At(ends[tryUnit]),
						HandlerStart = heads[hu], HandlerEnd = At(ends[hu]),
					};
					if (type == ExceptionHandlerType.Catch)
						eh.CatchType = CatchType(c);
					body.ExceptionHandlers.Add(eh);
				}
			}
			body.UpdateInstructionOffsets();
			return body;
		}

		Instruction At(int index) => index < il.Count ? il[index] : null;

		ITypeDefOrRef CatchType(RvmFlow.Clause c) => c.CatchKind switch {
			0 => CorType("System", "DivideByZeroException"),
			1 => CorType("System", "ArithmeticException"),
			2 => CorType("System", "SystemException"),
			3 => ConstantType(c.TypeIdx) ?? throw new RvmLiftException("catch type " + c.TypeIdx),
			4 => CorType("System", "OverflowException"),
			5 => CorType("System", "ArgumentOutOfRangeException"),
			6 => CorType("System", "Exception"),
			_ => throw new RvmLiftException("catch kind " + c.CatchKind),
		};

		ITypeDefOrRef ConstantType(int index) {
			var consts = Table(reg.Constants);
			if ((uint)index >= (uint)consts.Length)
				return null;
			return consts[index] is RvmBoxValue { Value: RvmTokenValue { Token: ITypeDefOrRef t } } ? t : null;
		}

		// ---- helpers used by RvmFlow ----
		internal int TargetPc(int value, int salt, int slot) {
			int t = vm.DecryptTarget(value, salt, slot);
			if ((uint)t >= (uint)vm.Code.Length)
				throw new RvmLiftException($"branch target {t} out of range");
			return t;
		}

		internal int[] SwitchTable(long imm) {
			long index = (imm >> 3) - 1;
			if (index < 0 || index >= vm.SwitchTables.Length)
				throw new RvmLiftException("bad switch table");
			return vm.SwitchTables[index];
		}

		internal int FusedBranchTarget(int pc, int d, long desc) =>
			RvmFused.EncryptedTarget(desc) ? TargetPc(d, pc, 0) : (uint)d < (uint)vm.Code.Length ? d : throw new RvmLiftException("fused branch target");

		// ---- emission primitives ----
		void Emit(OpCode op) => il.Add(Instruction.Create(op));
		void Emit(OpCode op, Local l) => il.Add(Instruction.Create(op, l));
		void Emit(OpCode op, Instruction t) => il.Add(Instruction.Create(op, t));
		void Emit(OpCode op, IMethod m) => il.Add(Instruction.Create(op, m));
		void Emit(OpCode op, ITypeDefOrRef t) => il.Add(Instruction.Create(op, t));
		void Emit(OpCode op, IField f) => il.Add(Instruction.Create(op, f));
		void Emit(OpCode op, string s) => il.Add(Instruction.Create(op, s));
		void Emit(OpCode op, int v) => il.Add(Instruction.Create(op, v));
		void Emit(OpCode op, long v) => il.Add(Instruction.Create(op, v));
		void Emit(OpCode op, float v) => il.Add(Instruction.Create(op, v));
		void Emit(OpCode op, double v) => il.Add(Instruction.Create(op, v));
		void Emit(OpCode op, Parameter p) => il.Add(Instruction.Create(op, p));

		Local R(int i) => (uint)i < (uint)r.Length ? r[i] : throw new RvmLiftException("bad long register " + i);
		Local O(int i) => (uint)i < (uint)o.Length ? o[i] : throw new RvmLiftException("bad object register " + i);
		void LdR(int i) => Emit(OpCodes.Ldloc, R(i));
		void StR(int i) => Emit(OpCodes.Stloc, R(i));
		void LdO(int i) => Emit(OpCodes.Ldloc, O(i));
		void StO(int i) => Emit(OpCodes.Stloc, O(i));
		void LdI4(int i) { LdR(i); Emit(OpCodes.Conv_I4); }

		ITypeDefOrRef CorType(string ns, string name) => cor.GetTypeRef(ns, name);

		IMethod CorMethod(string ns, string type, string name, bool instance, TypeSig ret, params TypeSig[] args) {
			var sig = instance ? MethodSig.CreateInstance(ret, args) : MethodSig.CreateStatic(ret, args);
			return new MemberRefUser(module, name, sig, CorType(ns, type));
		}

		IMethod Int64BitsToDouble => CorMethod("System", "BitConverter", "Int64BitsToDouble", false, cor.Double, cor.Int64);
		IMethod DoubleToInt64Bits => CorMethod("System", "BitConverter", "DoubleToInt64Bits", false, cor.Int64, cor.Double);

		Local temp32, temp64;
		Local Temp(bool wide) {
			if (wide)
				return temp64 ??= AddLocal(cor.Int64);
			return temp32 ??= AddLocal(cor.Int32);
		}

		Local AddLocal(TypeSig type) {
			var l = new Local(type);
			locals.Add(l);
			return l;
		}

		// ---- branches ----
		void Jump(OpCode op, int from, int to) {
			to = flow.Thread(to);
			if (flow.Transfer(from, to) == RvmFlow.TransferKind.Branch) {
				Emit(op, labels[to]);
				return;
			}
			if (op == OpCodes.Br) {
				Emit(OpCodes.Leave, labels[to]);
				return;
			}
			var tramp = Instruction.Create(OpCodes.Leave, labels[to]);
			pendingTramps.Add(tramp);
			Emit(op, tramp);
		}

		Instruction SwitchTarget(int from, int to) {
			to = flow.Thread(to);
			if (flow.Transfer(from, to) == RvmFlow.TransferKind.Branch)
				return labels[to];
			var tramp = Instruction.Create(OpCodes.Leave, labels[to]);
			pendingTramps.Add(tramp);
			return tramp;
		}

		void EmitReturn(int pc, Action pushValue) {
			if (!flow.InProtected(pc)) {
				pushValue?.Invoke();
				Emit(OpCodes.Ret);
				return;
			}
			epilogue ??= Instruction.Create(OpCodes.Nop);
			if (pushValue != null) {
				retLocal ??= AddLocal(target.MethodSig.RetType);
				pushValue();
				Emit(OpCodes.Stloc, retLocal);
			}
			Emit(OpCodes.Leave, epilogue);
		}

		void EmitBranch(int pc, RvmInstr ins) {
			int kind = (int)(ins.Imm & 7);
			switch (kind) {
			case 0: Jump(OpCodes.Br, pc, TargetPc(ins.B, pc, 0)); break;
			case 1: LdI4(ins.B); Jump(OpCodes.Brtrue, pc, TargetPc(ins.C, pc, 0)); break;
			case 2: LdI4(ins.B); Jump(OpCodes.Brfalse, pc, TargetPc(ins.C, pc, 0)); break;
			case 3: LdO(ins.B); Jump(OpCodes.Brtrue, pc, TargetPc(ins.C, pc, 0)); break;
			case 4: LdO(ins.B); Jump(OpCodes.Brfalse, pc, TargetPc(ins.C, pc, 0)); break;
			case 5:
			case 6: {
				var table = SwitchTable(ins.Imm);
				var targets = table.Select((v, i) => SwitchTarget(pc, TargetPc(v, pc, i))).ToArray();
				if (kind == 5)
					LdI4(ins.B);
				else {
					// switch on a boxed enum value
					LdO(ins.B);
					Emit(OpCodes.Call, CorMethod("System", "Convert", "ToInt32", false, cor.Int32, cor.Object));
				}
				il.Add(Instruction.Create(OpCodes.Switch, targets));
				Jump(OpCodes.Br, pc, TargetPc(ins.C, pc, table.Length));
				break;
			}
			case 7: Emit(OpCodes.Endfinally); break;
			}
		}

		// ---- arguments / return ----
		void EmitPrologue() {
			var ps = target.MethodSig.Params;
			if (vm.ArgKinds.Length != ps.Count)
				throw new RvmLiftException("argument count mismatch");
			int nl = 0, no = 0;
			for (int i = 0; i < ps.Count; i++) {
				var p = target.Parameters[i];
				int k = vm.ArgKinds[i];
				Emit(OpCodes.Ldarg, p);
				if (k == 2) {
					if (ps[i].IsValueType || ps[i].IsGenericParameter)
						Emit(OpCodes.Box, ps[i].ToTypeDefOrRef());
					if (no >= vm.ObjArgRegs.Length)
						throw new RvmLiftException("object argument register missing");
					StO(vm.ObjArgRegs[no++]);
				}
				else {
					if (ps[i].IsByRef || !ps[i].IsPrimitive && ps[i].ElementType != ElementType.I && ps[i].ElementType != ElementType.U)
						throw new RvmLiftException($"argument kind {k} for {ps[i]}");
					EmitToLong(k);
					int index = nl++;
					StR(index < vm.LongArgRegs.Length ? vm.LongArgRegs[index] : index);
				}
			}
		}

		// Converts the value on the stack (of argument kind k) to its long register representation.
		// Matches the runtime's boxing rules: 32-bit unsigned values are sign-extended, floats are
		// widened to double and stored as their bit pattern.
		void EmitToLong(int k) {
			switch (k) {
			case 1: case 6: case 8: case 10: case 13: Emit(OpCodes.Conv_I8); break; // int32, sbyte, int16, uint32, IntPtr
			case 7: case 9: case 11: case 12: case 14: case 17: Emit(OpCodes.Conv_U8); break; // byte, uint16, bool, char, UIntPtr
			case 4: case 5: break;                                                     // int64, uint64
			case 15: Emit(OpCodes.Conv_R8); Emit(OpCodes.Call, DoubleToInt64Bits); break;
			case 16: Emit(OpCodes.Call, DoubleToInt64Bits); break;
			default: throw new RvmLiftException("argument kind " + k);
			}
		}

		void ConvertReturn() {
			var rt = target.MethodSig.RetType.RemovePinnedAndModifiers();
			switch (rt.ElementType) {
			case ElementType.Boolean: Emit(OpCodes.Ldc_I8, 0L); Emit(OpCodes.Cgt_Un); break;
			case ElementType.I1: Emit(OpCodes.Conv_I1); break;
			case ElementType.U1: Emit(OpCodes.Conv_U1); break;
			case ElementType.I2: Emit(OpCodes.Conv_I2); break;
			case ElementType.U2: case ElementType.Char: Emit(OpCodes.Conv_U2); break;
			case ElementType.I4: case ElementType.U4: Emit(OpCodes.Conv_I4); break;
			case ElementType.I8: case ElementType.U8: break;
			case ElementType.I: Emit(OpCodes.Conv_I); break;
			case ElementType.U: Emit(OpCodes.Conv_U); break;
			case ElementType.R8: Emit(OpCodes.Call, Int64BitsToDouble); break;
			case ElementType.R4: Emit(OpCodes.Call, Int64BitsToDouble); Emit(OpCodes.Conv_R4); break;
			default: throw new RvmLiftException($"return type {rt} from a long register");
			}
		}

		void EmitReturnLong(int pc, int b) {
			if (target.MethodSig.RetType.ElementType == ElementType.Void)
				EmitReturn(pc, null);
			else
				EmitReturn(pc, () => { LdR(b); ConvertReturn(); });
		}

		void EmitReturnObject(int pc, int b) {
			var rt = target.MethodSig.RetType.RemovePinnedAndModifiers();
			if (rt.ElementType == ElementType.Void)
				throw new RvmLiftException("object return from a void method");
			EmitReturn(pc, () => {
				LdO(b);
				if (rt.IsValueType || rt.IsGenericParameter)
					Emit(OpCodes.Unbox_Any, rt.ToTypeDefOrRef());
				else if (rt.ElementType != ElementType.Object)
					Emit(OpCodes.Castclass, rt.ToTypeDefOrRef());
			});
		}

		// ---- stubs and calls ----
		MethodDef Stub(object[] table, long index) {
			if (index < 0 || index >= table.Length)
				throw new RvmLiftException("dynamic stub");
			var e = table[index];
			var d = e as RvmDelegateValue ?? (e as RvmNewValue)?.Args.OfType<RvmDelegateValue>().FirstOrDefault();
			return d?.Target ?? throw new RvmLiftException("stub " + index + " not resolved");
		}

		void EmitCall(int index) {
			if ((uint)index >= (uint)vm.CallSites.Length)
				throw new RvmLiftException("bad call site");
			var cs = vm.CallSites[index];
			if (cs.Extra >= 0)
				throw new RvmLiftException("dynamic call site");
			var table = Table(reg.CallStubs);
			if ((uint)cs.StubIndex >= (uint)table.Length || table[cs.StubIndex] is not RvmNewValue e || e.Args.Count < 7)
				throw new RvmLiftException("call stub");
			var m = (e.Args[0] as RvmDelegateValue)?.Target ?? throw new RvmLiftException("call stub target");
			int retKind = Convert.ToInt32(e.Args[1]), argc = Convert.ToInt32(e.Args[2]);
			int objMask = Convert.ToInt32(e.Args[3]), byrefMask = Convert.ToInt32(e.Args[4]);
			bool byrefThis = Convert.ToBoolean(e.Args[5]), general = Convert.ToBoolean(e.Args[6]);
			if (byrefMask != 0 || byrefThis)
				throw new RvmLiftException("by-ref call");
			var stubArgs = new List<RvmStubArg> { cs.ThisReg < 0 ? ArgNull() : ArgO(cs.ThisReg) };
			var args = cs.Args;
			var ps = m.MethodSig.Params;
			if (general || argc > 5) {
				if (ps.Count != 2 || ps[1] is not SZArraySig arr)
					throw new RvmLiftException("general call stub signature");
				var pairType = arr.Next.ToTypeDefOrRef();
				var pairCtor = PairConstructor(arr.Next);
				var elements = new RvmStubArg[args.Length];
				for (int i = 0; i < args.Length; i++)
					elements[i] = ArgPair(pairCtor, (objMask & (1 << i)) != 0, args[i]);
				stubArgs.Add(new RvmStubArg {
					Elements = elements,
					Push = () => {
						Emit(OpCodes.Ldc_I4, elements.Length);
						Emit(OpCodes.Newarr, pairType);
						for (int i = 0; i < elements.Length; i++) {
							Emit(OpCodes.Dup);
							Emit(OpCodes.Ldc_I4, i);
							elements[i].Push();
							Emit(OpCodes.Stelem, pairType);
						}
					},
				});
			}
			else {
				if (ps.Count != args.Length + 1)
					throw new RvmLiftException("call stub arity");
				for (int i = 0; i < args.Length; i++) {
					var pt = ps[i + 1];
					bool isObj = (objMask & (1 << i)) != 0;
					if (pt.ElementType == ElementType.I8 && !isObj)
						stubArgs.Add(ArgR(args[i]));
					else if (pt.ElementType == ElementType.Object && isObj)
						stubArgs.Add(ArgO(args[i]));
					else if (pt.IsValueType)
						stubArgs.Add(ArgPair(PairConstructor(pt), isObj, args[i]));
					else
						throw new RvmLiftException("call stub parameter " + pt);
				}
			}
			EmitStubCall(m, stubArgs.ToArray());
			bool returns = m.MethodSig.RetType.ElementType != ElementType.Void;
			if (retKind == 1 || retKind == 2) {
				if (!returns)
					throw new RvmLiftException("call stub returns nothing");
				if (retKind == 1)
					StO(cs.Dest);
				else
					StR(cs.Dest);
			}
			else
				PopStubResult(m);
		}

		// The pair struct carries either a long or an object: ctor(long, object).
		MethodDef PairConstructor(TypeSig pairType) {
			var td = pairType.ToTypeDefOrRef().ResolveTypeDef() ?? throw new RvmLiftException("pair type");
			return td.Methods.FirstOrDefault(m => m.IsInstanceConstructor && m.MethodSig.Params.Count == 2 &&
				m.MethodSig.Params[0].ElementType == ElementType.I8 && m.MethodSig.Params[1].ElementType == ElementType.Object)
				?? throw new RvmLiftException("pair constructor");
		}

		void PushPair(MethodDef ctor, bool isObject, int register) {
			if (isObject) {
				Emit(OpCodes.Ldc_I8, 0L);
				LdO(register);
			}
			else {
				LdR(register);
				Emit(OpCodes.Ldnull);
			}
			Emit(OpCodes.Newobj, ctor);
		}

		void EmitConst(object v) {
			switch (v) {
			case null: Emit(OpCodes.Ldnull); break;
			case string s: Emit(OpCodes.Ldstr, s); break;
			case RvmBoxValue { Value: RvmTokenValue { Token: ITypeDefOrRef t } } b:
				Emit(OpCodes.Ldtoken, t);
				Emit(OpCodes.Box, b.Type);
				break;
			case RvmBoxValue { Value: int i } b:
				Emit(OpCodes.Ldc_I4, i);
				Emit(OpCodes.Box, b.Type);
				break;
			default: throw new RvmLiftException("constant " + v);
			}
		}

		// ---- fused ALU (opcode 255) ----
		static readonly OpCode[] binaryOps = { OpCodes.Add, OpCodes.Sub, OpCodes.Mul, OpCodes.And, OpCodes.Or, OpCodes.Xor, OpCodes.Shl, OpCodes.Shr, OpCodes.Shr_Un };

		void Binary(int code, bool wide) {
			if ((uint)code > 8)
				throw new RvmLiftException("alu op " + code);
			if (code >= 6) {
				// shift count is masked like C# does
				Emit(OpCodes.Conv_I4);
				Emit(OpCodes.Ldc_I4, wide ? 63 : 31);
				Emit(OpCodes.And);
			}
			Emit(binaryOps[code]);
		}

		void Unary(int code) {
			if (code == 0)
				Emit(OpCodes.Neg);
			else if (code == 1)
				Emit(OpCodes.Not);
			else
				throw new RvmLiftException("unary op " + code);
		}

		// Pushes an int32 0/1
		void Compare(int code) {
			switch (code) {
			case 0: Emit(OpCodes.Ceq); break;
			case 1: Emit(OpCodes.Ceq); Emit(OpCodes.Ldc_I4_0); Emit(OpCodes.Ceq); break;
			case 2: Emit(OpCodes.Clt); break;
			case 3: Emit(OpCodes.Clt_Un); break;
			case 4: Emit(OpCodes.Cgt); Emit(OpCodes.Ldc_I4_0); Emit(OpCodes.Ceq); break;
			case 5: Emit(OpCodes.Cgt_Un); Emit(OpCodes.Ldc_I4_0); Emit(OpCodes.Ceq); break;
			case 6: Emit(OpCodes.Cgt); break;
			case 7: Emit(OpCodes.Cgt_Un); break;
			case 8: Emit(OpCodes.Clt); Emit(OpCodes.Ldc_I4_0); Emit(OpCodes.Ceq); break;
			case 9: Emit(OpCodes.Clt_Un); Emit(OpCodes.Ldc_I4_0); Emit(OpCodes.Ceq); break;
			default: throw new RvmLiftException("compare op " + code);
			}
		}

		void Ld(int reg, bool wide) {
			LdR(reg);
			if (!wide)
				Emit(OpCodes.Conv_I4);
		}

		// 32-bit results are sign-extended into the register.
		void StAlu(int a, bool wide) {
			if (!wide)
				Emit(OpCodes.Conv_I8);
			StR(a);
		}

		void StCompare(int a) {
			Emit(OpCodes.Conv_I8);
			StR(a);
		}

		// With x on the stack: swap ? op(y, x) : op(x, y)
		void Combine(bool swap, Action pushY, Action op, bool wide) {
			if (!swap) {
				pushY();
				op();
				return;
			}
			var t = Temp(wide);
			Emit(OpCodes.Stloc, t);
			pushY();
			Emit(OpCodes.Ldloc, t);
			op();
		}

		void EmitFused(int pc, RvmInstr ins) {
			int a = ins.A, b = ins.B, c = ins.C, d = ins.D;
			if (RvmFused.TryGetConstantForm(b, c, d, out long cdesc)) {
				int x = RvmFused.ConstantOperand(RvmFused.Perm(cdesc), b, c, d);
				if (ins.Imm < int.MinValue || ins.Imm > int.MaxValue)
					throw new RvmLiftException("fused constant out of range");
				if (!RvmFused.Swap(cdesc)) {
					Emit(OpCodes.Ldc_I4, (int)ins.Imm);
					Ld(x, false);
				}
				else {
					Ld(x, false);
					Emit(OpCodes.Ldc_I4, (int)ins.Imm);
				}
				Binary(RvmFused.Op1(cdesc), false);
				StAlu(a, false);
				return;
			}
			long desc = ins.Imm;
			if (!RvmFused.IsValid(desc))
				throw new RvmLiftException("bad fused descriptor at " + pc);
			bool wide = RvmFused.Wide(desc), swap = RvmFused.Swap(desc), swap3 = RvmFused.Swap3(desc);
			int perm = RvmFused.Perm(desc);
			int op1 = RvmFused.Op1(desc), op2 = RvmFused.Op2(desc), op3 = RvmFused.Op3(desc);
			switch (RvmFused.Form(desc)) {
			case 0: {
				var (x, y) = RvmFused.Select2UnaryBinary(perm, a, b, c);
				Ld(x, wide);
				Ld(y, wide);
				Compare(op1);
				Jump(swap ? OpCodes.Brfalse : OpCodes.Brtrue, pc, FusedBranchTarget(pc, d, desc));
				break;
			}
			case 1:
				if (RvmFused.IsTwoOperandAlu(desc)) {
					var (x, y) = RvmFused.Select2(perm, b, c, d);
					Ld(x, wide);
					Ld(y, wide);
					Binary(op1, wide);
				}
				else if (!RvmFused.IsThreeOperationAlu(desc)) {
					var (x, y, z) = RvmFused.Select3(perm, b, c, d);
					Ld(x, wide);
					Ld(y, wide);
					Binary(op1, wide);
					Combine(swap, () => Ld(z, wide), () => Binary(op2, wide), wide);
				}
				else if (RvmFused.IsPairAlu(desc)) {
					// (x op1 y) op3 (z op2 w)
					var (x, y, z) = RvmFused.Select3(perm, b, c, d);
					int w = RvmFused.ExtraReg(desc);
					Ld(x, wide);
					Ld(y, wide);
					Binary(op1, wide);
					Combine(!swap, () => { Ld(z, wide); Ld(w, wide); Binary(op2, wide); }, () => Binary(op3, wide), wide);
				}
				else {
					// ((x op1 y) op2 z) op3 w
					var (x, y, z) = RvmFused.Select3(perm, b, c, d);
					int w = RvmFused.FourthSelector(desc) switch { 0 => x, 1 => y, 2 => z, _ => RvmFused.ExtraReg(desc) };
					Ld(x, wide);
					Ld(y, wide);
					Binary(op1, wide);
					Combine(swap, () => Ld(z, wide), () => Binary(op2, wide), wide);
					Combine(swap3, () => Ld(w, wide), () => Binary(op3, wide), wide);
				}
				StAlu(a, wide);
				break;
			case 3:
				if (RvmFused.IsUnaryBinaryCompare(desc)) {
					var (x, y, z) = RvmFused.Select3(perm, b, c, d);
					Ld(x, wide);
					Unary(op1);
					Combine(swap, () => Ld(y, wide), () => Binary(op2, wide), wide);
					Combine(swap3, () => Ld(z, wide), () => Compare(op3), wide);
					StCompare(a);
				}
				else if (RvmFused.IsUnary(desc)) {
					Ld(RvmFused.Select1(perm, b, c, d), wide);
					Unary(op1);
					StAlu(a, wide);
				}
				else if (RvmFused.IsCompare(desc)) {
					var (x, y) = RvmFused.Select2(perm, b, c, d);
					Ld(x, wide);
					Ld(y, wide);
					Compare(op2);
					StCompare(a);
				}
				else if (RvmFused.BinaryCompare(desc)) {
					var (x, y, z) = RvmFused.Select3(perm, b, c, d);
					Ld(x, wide);
					Ld(y, wide);
					Binary(op1, wide);
					Combine(swap, () => Ld(z, wide), () => Compare(op2), wide);
					StCompare(a);
				}
				else {
					var (x, y) = RvmFused.Select2UnaryBinary(perm, b, c, d);
					Ld(x, wide);
					Unary(op1);
					Combine(swap, () => Ld(y, wide), () => Binary(op2, wide), wide);
					StAlu(a, wide);
				}
				break;
			default:
				throw new RvmLiftException("fused form at " + pc);
			}
		}
	}
}
