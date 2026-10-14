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
using System.IO;
using System.Linq;
using System.Text;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using de4dot.blocks;

using CR = System.Runtime.InteropServices;
using DR = dnlib.DotNet;

namespace de4dot.code.deobfuscators.Babel_NET {
	// Babel's code virtualization (the runtime's "babel e1".."babel e9" errors). A virtualized method keeps
	// only a stub that packs its arguments and calls a dispatcher, object D(int id, MethodBase, object this,
	// object[] args). The dispatcher looks the id up in an encrypted resource holding a small metadata image
	// (strings, assembly names, type table) and one record per method: its signature, max stack, flags,
	// locals, exception clauses and its IL, in which every opcode is replaced by a per-build number and
	// 32-bit operands are XORed with a key derived from the method's name. At run time the record is turned
	// back into CIL with DynamicILInfo and run as a DynamicMethod.
	//
	// The translation is the inverse of what the runtime does, so each body is restored exactly. Nothing is
	// keyed to a particular build: the runtime's types are found by their roles, and every value that varies
	// per build is read from the runtime's own code - the opcode table by emulating its opcode writer for
	// every input, the record-offset key and name-hash seed from their IL constants, and the operand kind
	// codes by what each case of the emitter's switch calls. Whatever cannot be recovered is logged and the
	// affected stub is left as it is.
	class VirtualizedMethodsDecrypter {
		const uint IMAGE_SIG = 0x0100BEBA;

		readonly ModuleDefMD module;
		readonly ResourceDecrypter resourceDecrypter;
		readonly MemberRefConverter memberRefConverter;
		MethodDef dispatcher;
		TypeDef readerType;
		MethodDef opcodeWriter, emitter, tokenEmitter, recordReader, nameHasher;
		EmbeddedResource codeResource;
		Image image;
		readonly List<MethodDef> restored = new List<MethodDef>();

		public bool Detected => dispatcher != null && readerType != null;
		public MethodDef Dispatcher => dispatcher;
		public EmbeddedResource Resource => codeResource;
		public int NumRestored => restored.Count;

		public VirtualizedMethodsDecrypter(ModuleDefMD module, ResourceDecrypter resourceDecrypter) {
			this.module = module;
			this.resourceDecrypter = resourceDecrypter;
			memberRefConverter = new MemberRefConverter(module);
		}

		public void Find() {
			foreach (var type in module.GetTypes()) {
				foreach (var method in type.Methods) {
					if (!method.IsStatic || method.Body == null)
						continue;
					if (!DotNetUtils.IsMethod(method, "System.Object", "(System.Int32,System.Reflection.MethodBase,System.Object,System.Object[])"))
						continue;
					dispatcher = method;
					break;
				}
				if (dispatcher != null)
					break;
			}
			if (dispatcher == null)
				return;

			foreach (var type in module.GetTypes()) {
				if (!new FieldTypes(type).Exists("System.IO.BinaryReader"))
					continue;
				var writer = type.Methods.FirstOrDefault(m => m.IsStatic && m.Body != null &&
					DotNetUtils.IsMethod(m, "System.Void", "(System.Int32,System.IO.BinaryWriter)"));
				// The emitter writes each instruction's opcode through the opcode writer.
				var emit = writer == null ? null : type.Methods.FirstOrDefault(m => !m.IsStatic && m.Body != null && m.Parameters.Count == 4 &&
					m.Parameters[2].Type.FullName == "System.IO.BinaryWriter" && m.Parameters[3].Type.FullName == "System.Reflection.Emit.DynamicILInfo" &&
					m.Body.Instructions.Any(i => i.Operand == writer));
				if (writer == null || emit == null)
					continue;
				readerType = type;
				opcodeWriter = writer;
				emitter = emit;
				break;
			}
			if (readerType == null) {
				Logger.w("Babel: found a virtualization dispatcher ({0:X8}) but not its code reader", dispatcher.MDToken.ToInt32());
				dispatcher = null;
			}
		}

		public void Initialize(ISimpleDeobfuscator simpleDeobfuscator) {
			if (!Detected)
				return;

			foreach (var method in readerType.Methods)
				if (method.Body != null)
					simpleDeobfuscator.Deobfuscate(method);

			var config = new Config();
			if (!InferOpcodes(config) || !InferRecordKey(config) || !InferNameSeed(config)) {
				dispatcher = null;
				return;
			}
			InferOperandKinds(config);

			resourceDecrypter.DecryptMethod = FindResourceDecryptMethod();
			foreach (var resource in module.Resources.OfType<EmbeddedResource>()) {
				byte[] data;
				try {
					data = resourceDecrypter.Decrypt(resource.CreateReader().ToArray());
				}
				catch {
					continue;
				}
				if (data == null || data.Length < 20 || BitConverter.ToUInt32(data, data.Length - 20) != IMAGE_SIG)
					continue;
				codeResource = resource;
				image = new Image(this, data, config);
				break;
			}
			if (image == null) {
				Logger.w("Babel: virtualized code found, but no resource holding its code image");
				dispatcher = null;
			}
		}

		MethodDef FindResourceDecryptMethod() {
			// The code resource goes through the same Stream(Stream) decrypter as the other resources.
			foreach (var type in module.GetTypes()) {
				foreach (var method in type.Methods) {
					if (!method.IsStatic || !DotNetUtils.IsMethod(method, "System.IO.Stream", "(System.IO.Stream)"))
						continue;
					var decrypt = ResourceDecrypter.FindDecrypterMethod(method);
					if (decrypt != null)
						return decrypt;
					if (DeobUtils.HasInteger(method, 64))
						return method;
				}
			}
			return null;
		}

		// Per-build values, all recovered from the runtime's code.
		class Config {
			public readonly Dictionary<int, OpCode> Opcodes = new Dictionary<int, OpCode>();
			public int RecordKey;
			public int NameSeed;
			public readonly Dictionary<int, OperandKind> Kinds = new Dictionary<int, OperandKind>();
			public readonly Dictionary<int, OperandKind> TokenTags = new Dictionary<int, OperandKind>();
		}

		enum OperandKind { Unknown, Type, Method, Field, Token, Sig }

		bool InferOpcodes(Config config) {
			for (int value = 0; value < 0x400; value++) {
				var bytes = new IlEmulator(opcodeWriter).RunWriter(value);
				if (bytes == null) {
					Logger.w("Babel: could not emulate the opcode writer {0:X8} for value {1}", opcodeWriter.MDToken.ToInt32(), value);
					return false;
				}
				if (bytes.Count == 0)
					continue;
				OpCode opCode = null;
				if (bytes.Count == 1)
					opCode = OpCodes.OneByteOpCodes[bytes[0]];
				else if (bytes.Count == 2 && bytes[0] == 0xFE)
					opCode = OpCodes.TwoByteOpCodes[bytes[1]];
				if (opCode == null || opCode.Code == Code.UNKNOWN1 || opCode.Code == Code.UNKNOWN2) {
					Logger.w("Babel: opcode writer maps {0} to bytes {1}, which is no CIL opcode", value, string.Join(" ", bytes.Select(b => b.ToString("X2"))));
					return false;
				}
				config.Opcodes[value] = opCode;
			}
			if (config.Opcodes.Count < 16 || config.Opcodes.Values.Distinct().Count() != config.Opcodes.Count) {
				Logger.w("Babel: opcode writer {0:X8} gives {1} opcodes for {2} values; not a one-to-one table",
					opcodeWriter.MDToken.ToInt32(), config.Opcodes.Values.Distinct().Count(), config.Opcodes.Count);
				return false;
			}
			Logger.v("Babel: virtual opcode table has {0} entries", config.Opcodes.Count);
			return true;
		}

		// The record reader is X(int id): seek(id ^ key). The key is the constant XORed with the argument.
		bool InferRecordKey(Config config) {
			foreach (var method in readerType.Methods) {
				if (method.IsStatic || method.Body == null || method.Parameters.Count != 2 || method.Parameters[1].Type.ElementType != ElementType.I4)
					continue;
				if (!DotNetUtils.CallsMethod(method, "System.Int64 System.IO.Stream::Seek(System.Int64,System.IO.SeekOrigin)"))
					continue;
				var instrs = method.Body.Instructions;
				for (int i = 0; i + 2 < instrs.Count; i++) {
					if (!instrs[i].IsLdarg() || instrs[i].GetParameterIndex() != 1 || !instrs[i + 1].IsLdcI4() || instrs[i + 2].OpCode.Code != Code.Xor)
						continue;
					recordReader = method;
					config.RecordKey = instrs[i + 1].GetLdcI4Value();
					return true;
				}
			}
			Logger.w("Babel: could not find the method-record key in {0}", readerType.FullName);
			return false;
		}

		// The operand key is a hash of the method's name: seed, then seed ^= c << (8 * i % 32) per char.
		bool InferNameSeed(Config config) {
			foreach (var method in readerType.Methods) {
				if (!method.IsStatic || method.Body == null || method.MethodSig.RetType.ElementType != ElementType.I4 || method.Parameters.Count != 1)
					continue;
				if (!DotNetUtils.CallsMethod(method, "System.Char System.String::get_Chars(System.Int32)"))
					continue;
				var instrs = method.Body.Instructions;
				if (!instrs.Any(i => i.OpCode.Code == Code.Shl))
					continue;
				for (int i = 0; i + 1 < instrs.Count; i++) {
					if (instrs[i].IsLdcI4() && instrs[i].GetLdcI4Value() != 0 && instrs[i + 1].IsStloc()) {
						nameHasher = method;
						config.NameSeed = instrs[i].GetLdcI4Value();
						return true;
					}
				}
			}
			Logger.w("Babel: could not find the operand-key name hash in {0}", readerType.FullName);
			return false;
		}

		// What each operand kind code reads is decided by what its case in the emitter's switch calls; the
		// emitter's token case dispatches again on a tag byte, classified the same way. Plain operands (bytes,
		// integers, floats, strings, switch tables) are read by the real opcode's operand type and need no codes.
		void InferOperandKinds(Config config) {
			foreach (var kv in ClassifySwitch(emitter))
				config.Kinds[kv.Key] = kv.Value;
			tokenEmitter = FindHelpers(emitter).FirstOrDefault(m => Classify(m) == OperandKind.Token);
			if (tokenEmitter != null) {
				foreach (var kv in ClassifySwitch(tokenEmitter))
					config.TokenTags[kv.Key] = kv.Value;
			}
			Logger.v("Babel: operand kinds {0}; token tags {1}",
				string.Join(", ", config.Kinds.OrderBy(k => k.Key).Select(k => $"{k.Key}={k.Value}")),
				string.Join(", ", config.TokenTags.OrderBy(k => k.Key).Select(k => $"{k.Key}={k.Value}")));
		}

		IEnumerable<MethodDef> FindHelpers(MethodDef method) =>
			method.Body.Instructions.Select(i => i.Operand as MethodDef).Where(m => m != null && m.DeclaringType == readerType && m.Body != null).Distinct();

		Dictionary<int, OperandKind> ClassifySwitch(MethodDef method) {
			var result = new Dictionary<int, OperandKind>();
			var instrs = method.Body.Instructions;
			int index = instrs.ToList().FindIndex(i => i.OpCode.Code == Code.Switch);
			if (index < 0)
				return result;
			int bias = 0;
			if (index >= 2 && instrs[index - 1].OpCode.Code == Code.Sub && instrs[index - 2].IsLdcI4())
				bias = instrs[index - 2].GetLdcI4Value();
			var targets = (Instruction[])instrs[index].Operand;
			var caseStarts = new HashSet<Instruction>(targets);
			for (int i = 0; i < targets.Length; i++) {
				var kind = ClassifyCase(method, targets[i], caseStarts);
				if (kind != OperandKind.Unknown)
					result[i + bias] = kind;
			}
			return result;
		}

		// Follows one switch case until it leaves (a branch backwards, a ret, a throw) and classifies it by the
		// first call that decides an operand kind.
		OperandKind ClassifyCase(MethodDef method, Instruction start, HashSet<Instruction> caseStarts) {
			var instrs = method.Body.Instructions;
			int index = instrs.IndexOf(start);
			var seen = new HashSet<int>();
			while (index >= 0 && index < instrs.Count && seen.Add(index)) {
				var instr = instrs[index];
				if (instr != start && caseStarts.Contains(instr))
					return OperandKind.Unknown;
				if (instr.Operand is IMethod called) {
					if (called.FullName.Contains("DynamicILInfo::GetTokenFor(System.RuntimeTypeHandle)"))
						return OperandKind.Type;
					if (called is MethodDef helper && helper.DeclaringType == readerType && helper.Body != null) {
						var kind = Classify(helper);
						if (kind != OperandKind.Unknown)
							return kind;
					}
				}
				switch (instr.OpCode.FlowControl) {
				case FlowControl.Return:
				case FlowControl.Throw:
					return OperandKind.Unknown;
				case FlowControl.Branch:
					index = instrs.IndexOf((Instruction)instr.Operand);
					continue;
				}
				index++;
			}
			return OperandKind.Unknown;
		}

		OperandKind Classify(MethodDef helper) {
			if (helper.Parameters.Count == 4 && helper.Parameters[2].Type.FullName == "System.IO.BinaryWriter")
				return OperandKind.Method;	// (method record, writer, il info)
			if (helper.Parameters.Count != 3 || helper.Parameters[1].Type.FullName != "System.IO.BinaryWriter")
				return OperandKind.Unknown;
			var body = helper.Body;
			if (body.Variables.Any(v => v.Type.FullName == "System.Reflection.Emit.SignatureHelper") ||
				body.Instructions.Any(i => i.Operand is IMethod m && m.DeclaringType?.FullName == "System.Reflection.Emit.SignatureHelper"))
				return OperandKind.Sig;
			// The token helper reads a tag and dispatches on it to the type, field and method readers.
			if (body.Instructions.Any(i => i.OpCode.Code == Code.Switch))
				return OperandKind.Token;
			if (body.Variables.Any(v => v.Type.FullName == "System.Reflection.FieldInfo"))
				return OperandKind.Field;
			return OperandKind.Unknown;
		}

		public void Decrypt(ISimpleDeobfuscator simpleDeobfuscator) {
			if (!Detected || image == null)
				return;

			int stubs = 0;
			foreach (var method in module.GetTypes().SelectMany(t => t.Methods).ToList()) {
				if (method.Body == null || !DotNetUtils.CallsMethod(method, dispatcher.FullName) || method.DeclaringType == dispatcher.DeclaringType)
					continue;
				stubs++;
				if (!GetStubArgs(method, out int id, out bool passesMethod)) {
					Logger.w("Babel: virtualized method {0:X8} has no constant method id; left as it is", method.MDToken.ToInt32());
					continue;
				}
				try {
					image.Restore(method, id, passesMethod);
					restored.Add(method);
					Logger.v("Devirtualized method {0:X8} (id {1})", method.MDToken.ToInt32(), id);
				}
				catch (Exception ex) {
					Logger.w("Babel: could not devirtualize method {0:X8} {1} (id {2}): {3}",
						method.MDToken.ToInt32(), Utils.RemoveNewlines(method.FullName), id, ex.Message);
				}
			}
			if (stubs > 0)
				Logger.n("Devirtualized {0}/{1} Babel virtualized methods", restored.Count, stubs);
		}

		bool GetStubArgs(MethodDef method, out int id, out bool passesMethod) {
			id = 0;
			passesMethod = false;
			var instrs = method.Body.Instructions;
			for (int i = 0; i < instrs.Count; i++) {
				if (instrs[i].OpCode.Code != Code.Call || !(instrs[i].Operand is IMethod called) || !MethodEqualityComparer.CompareDeclaringTypes.Equals(called, dispatcher))
					continue;
				var args = MethodStack.GetPushedArgInstructions(instrs, i);
				var idInstr = args.Get(0);
				var mbInstr = args.Get(1);
				if (idInstr == null || !idInstr.IsLdcI4() || mbInstr == null)
					return false;
				id = idInstr.GetLdcI4Value();
				passesMethod = mbInstr.OpCode.Code != Code.Ldnull;
				return true;
			}
			return false;
		}

		static int NameHash(string name, int seed) {
			int hash = seed;
			for (int i = 0, shift = 0; i < name.Length; i++, shift += 8)
				hash ^= name[i] << (shift % 32);
			return hash;
		}

		// The runtime's types, which are only used by the dispatcher once every stub is restored.
		public IEnumerable<TypeDef> GetRuntimeTypes() {
			if (dispatcher == null)
				yield break;
			var cluster = new HashSet<TypeDef>();
			var queue = new Queue<TypeDef>();
			void Add(TypeDef t) {
				while (t?.DeclaringType != null)
					t = t.DeclaringType;
				if (t != null && t.Module == module && !t.IsGlobalModuleType && cluster.Add(t))
					queue.Enqueue(t);
			}
			Add(dispatcher.DeclaringType);
			Add(readerType);
			while (queue.Count > 0) {
				foreach (var referenced in ReferencedTypes(queue.Dequeue()))
					Add(referenced);
			}
			// Keep any type that code outside the runtime still uses, and whatever that type uses in turn.
			var outside = module.GetTypes().Where(t => !cluster.Contains(Outermost(t))).ToList();
			var used = new HashSet<TypeDef>(outside.SelectMany(ReferencedTypes).Select(Outermost).Where(cluster.Contains));
			var work = new Queue<TypeDef>(used);
			while (work.Count > 0) {
				foreach (var t in ReferencedTypes(work.Dequeue()).Select(Outermost))
					if (cluster.Contains(t) && used.Add(t))
						work.Enqueue(t);
			}
			if (used.Contains(dispatcher.DeclaringType) || used.Contains(readerType))
				yield break;
			foreach (var t in cluster.Where(t => !used.Contains(t)))
				yield return t;
		}

		static TypeDef Outermost(TypeDef t) {
			while (t.DeclaringType != null)
				t = t.DeclaringType;
			return t;
		}

		IEnumerable<TypeDef> ReferencedTypes(TypeDef type) {
			var result = new HashSet<TypeDef>();
			void AddSig(TypeSig sig) {
				foreach (var t in TypeDefsIn(sig))
					result.Add(t);
			}
			foreach (var t in new[] { type }.Concat(type.GetTypes())) {
				if (t.BaseType != null)
					AddSig(t.BaseType.ToTypeSig());
				foreach (var i in t.Interfaces)
					AddSig(i.Interface.ToTypeSig());
				foreach (var f in t.Fields)
					AddSig(f.FieldSig?.Type);
				foreach (var m in t.Methods) {
					AddSig(m.MethodSig?.RetType);
					foreach (var p in m.MethodSig?.Params ?? new List<TypeSig>())
						AddSig(p);
					if (m.Body == null)
						continue;
					foreach (var v in m.Body.Variables)
						AddSig(v.Type);
					foreach (var instr in m.Body.Instructions) {
						switch (instr.Operand) {
						case ITypeDefOrRef tdr: AddSig(tdr.ToTypeSig()); break;
						case IMethod im when im.DeclaringType != null: AddSig(im.DeclaringType.ToTypeSig()); break;
						case IField fld when fld.DeclaringType != null: AddSig(fld.DeclaringType.ToTypeSig()); break;
						}
					}
				}
			}
			return result;
		}

		IEnumerable<TypeDef> TypeDefsIn(TypeSig sig) {
			while (sig != null) {
				if (sig is GenericInstSig gis) {
					foreach (var a in gis.GenericArguments)
						foreach (var t in TypeDefsIn(a))
							yield return t;
					sig = gis.GenericType;
					continue;
				}
				if (sig is TypeDefOrRefSig tdrs) {
					if (tdrs.TypeDefOrRef is TypeDef td && td.Module == module)
						yield return td;
					yield break;
				}
				sig = sig.Next;
			}
		}

		// Emulates the integer-only code of the opcode writer, void W(int value, BinaryWriter writer), and
		// returns the bytes it writes for one value.
		class IlEmulator {
			readonly MethodDef method;
			public IlEmulator(MethodDef method) => this.method = method;

			public List<byte> RunWriter(int value) {
				var instrs = method.Body.Instructions;
				var output = new List<byte>();
				var stack = new Stack<long?>();
				var locals = new Dictionary<int, long?>();
				long? Arg(int index) => index == 0 ? value : (long?)null;
				int pc = 0;
				for (int steps = 0; steps < 100000; steps++) {
					if (pc < 0 || pc >= instrs.Count)
						return null;
					var instr = instrs[pc];
					int next = pc + 1;
					int Target() => instrs.IndexOf((Instruction)instr.Operand);
					long? Pop() => stack.Count == 0 ? throw new InvalidOperationException() : stack.Pop();
					try {
						switch (instr.OpCode.Code) {
						case Code.Nop: break;
						case Code.Ret: return output;
						case Code.Ldarg: case Code.Ldarg_S: case Code.Ldarg_0: case Code.Ldarg_1: case Code.Ldarg_2: case Code.Ldarg_3:
							stack.Push(Arg(instr.GetParameterIndex()));
							break;
						case Code.Ldloc: case Code.Ldloc_S: case Code.Ldloc_0: case Code.Ldloc_1: case Code.Ldloc_2: case Code.Ldloc_3:
							stack.Push(locals.TryGetValue(instr.GetLocal(method.Body.Variables).Index, out var lv) ? lv : 0);
							break;
						case Code.Stloc: case Code.Stloc_S: case Code.Stloc_0: case Code.Stloc_1: case Code.Stloc_2: case Code.Stloc_3:
							locals[instr.GetLocal(method.Body.Variables).Index] = Pop();
							break;
						case Code.Starg: case Code.Starg_S:
							if (instr.GetParameterIndex() == 0)
								value = (int)(Pop() ?? throw new InvalidOperationException());
							else
								Pop();
							break;
						case Code.Ldc_I4: case Code.Ldc_I4_S: case Code.Ldc_I4_0: case Code.Ldc_I4_1: case Code.Ldc_I4_2: case Code.Ldc_I4_3:
						case Code.Ldc_I4_4: case Code.Ldc_I4_5: case Code.Ldc_I4_6: case Code.Ldc_I4_7: case Code.Ldc_I4_8: case Code.Ldc_I4_M1:
							stack.Push(instr.GetLdcI4Value());
							break;
						case Code.Dup: { var v = Pop(); stack.Push(v); stack.Push(v); break; }
						case Code.Pop: Pop(); break;
						case Code.Add: case Code.Sub: case Code.Mul: case Code.Xor: case Code.And: case Code.Or: case Code.Shl: case Code.Shr: case Code.Shr_Un:
						case Code.Ceq: case Code.Cgt: case Code.Cgt_Un: case Code.Clt: case Code.Clt_Un: {
							var b = Pop() ?? throw new InvalidOperationException();
							var a = Pop() ?? throw new InvalidOperationException();
							stack.Push(Binary(instr.OpCode.Code, (int)a, (int)b));
							break;
						}
						case Code.Neg: stack.Push(-(int)(Pop() ?? throw new InvalidOperationException())); break;
						case Code.Not: stack.Push(~(int)(Pop() ?? throw new InvalidOperationException())); break;
						case Code.Conv_U1: stack.Push((byte)(Pop() ?? throw new InvalidOperationException())); break;
						case Code.Conv_I1: stack.Push((sbyte)(Pop() ?? throw new InvalidOperationException())); break;
						case Code.Conv_U2: stack.Push((ushort)(Pop() ?? throw new InvalidOperationException())); break;
						case Code.Conv_I2: stack.Push((short)(Pop() ?? throw new InvalidOperationException())); break;
						case Code.Conv_I4: case Code.Conv_U4: stack.Push((int)(Pop() ?? throw new InvalidOperationException())); break;
						case Code.Br: case Code.Br_S:
							next = Target();
							break;
						case Code.Brtrue: case Code.Brtrue_S: case Code.Brfalse: case Code.Brfalse_S: {
							var v = Pop() ?? throw new InvalidOperationException();
							bool taken = (v != 0) == (instr.OpCode.Code == Code.Brtrue || instr.OpCode.Code == Code.Brtrue_S);
							if (taken)
								next = Target();
							break;
						}
						case Code.Beq: case Code.Beq_S: case Code.Bne_Un: case Code.Bne_Un_S: case Code.Bge: case Code.Bge_S: case Code.Bge_Un: case Code.Bge_Un_S:
						case Code.Bgt: case Code.Bgt_S: case Code.Bgt_Un: case Code.Bgt_Un_S: case Code.Ble: case Code.Ble_S: case Code.Ble_Un: case Code.Ble_Un_S:
						case Code.Blt: case Code.Blt_S: case Code.Blt_Un: case Code.Blt_Un_S: {
							var b = (int)(Pop() ?? throw new InvalidOperationException());
							var a = (int)(Pop() ?? throw new InvalidOperationException());
							if (Compare(instr.OpCode.Code, a, b))
								next = Target();
							break;
						}
						case Code.Switch: {
							var v = (int)(Pop() ?? throw new InvalidOperationException());
							var targets = (Instruction[])instr.Operand;
							if ((uint)v < (uint)targets.Length)
								next = instrs.IndexOf(targets[v]);
							break;
						}
						case Code.Call: case Code.Callvirt: {
							var called = instr.Operand as IMethod;
							if (called == null || called.DeclaringType?.FullName != "System.IO.BinaryWriter" || called.Name != "Write" || called.MethodSig.Params.Count != 1)
								return null;
							var type = called.MethodSig.Params[0].ElementType;
							var v = Pop() ?? throw new InvalidOperationException();
							Pop();	// the writer
							if (type == ElementType.U1 || type == ElementType.I1)
								output.Add((byte)v);
							else if (type == ElementType.U2 || type == ElementType.I2)
								output.AddRange(BitConverter.GetBytes((ushort)v));
							else
								return null;
							break;
						}
						default:
							return null;
						}
					}
					catch (InvalidOperationException) {
						return null;
					}
					pc = next;
				}
				return null;
			}

			static long Binary(Code code, int a, int b) {
				switch (code) {
				case Code.Add: return a + b;
				case Code.Sub: return a - b;
				case Code.Mul: return a * b;
				case Code.Xor: return a ^ b;
				case Code.And: return a & b;
				case Code.Or: return a | b;
				case Code.Shl: return a << b;
				case Code.Shr: return a >> b;
				case Code.Shr_Un: return (int)((uint)a >> b);
				case Code.Ceq: return a == b ? 1 : 0;
				case Code.Cgt: return a > b ? 1 : 0;
				case Code.Cgt_Un: return (uint)a > (uint)b ? 1 : 0;
				case Code.Clt: return a < b ? 1 : 0;
				case Code.Clt_Un: return (uint)a < (uint)b ? 1 : 0;
				default: throw new InvalidOperationException();
				}
			}

			static bool Compare(Code code, int a, int b) {
				switch (code) {
				case Code.Beq: case Code.Beq_S: return a == b;
				case Code.Bne_Un: case Code.Bne_Un_S: return a != b;
				case Code.Bge: case Code.Bge_S: return a >= b;
				case Code.Bge_Un: case Code.Bge_Un_S: return (uint)a >= (uint)b;
				case Code.Bgt: case Code.Bgt_S: return a > b;
				case Code.Bgt_Un: case Code.Bgt_Un_S: return (uint)a > (uint)b;
				case Code.Ble: case Code.Ble_S: return a <= b;
				case Code.Ble_Un: case Code.Ble_Un_S: return (uint)a <= (uint)b;
				case Code.Blt: case Code.Blt_S: return a < b;
				case Code.Blt_Un: case Code.Blt_Un_S: return (uint)a < (uint)b;
				default: throw new InvalidOperationException();
				}
			}
		}

		// The decrypted code image: its tables, and the method records.
		class Image {
			readonly VirtualizedMethodsDecrypter owner;
			readonly ModuleDefMD module;
			readonly Config config;
			readonly BinaryReader reader;
			string[] strings;
			string[] assemblies;
			TypeEntry[] typeEntries;
			readonly Dictionary<int, TypeSig> typeCache = new Dictionary<int, TypeSig>();
			readonly HashSet<string> warnedTypes = new HashSet<string>(StringComparer.Ordinal);

			class TypeEntry {
				public int Kind;
				public int Token;
				public string Name;
				public int Assembly;
				public int DeclaringType;
				public int Element;
				public int[] Args;
				public int Rank;
				public int GenericIndex;
				public bool MethodGenericParam;
			}

			class MemberEntry {
				public string Name;
				public int DeclaringType;
				public int ReturnType;
				public int Flags;
				public int[] Params;
				public int[] GenericArgs;
				public bool HasThis => (Flags & 1) != 0;
				public bool IsGeneric => (Flags & 2) != 0;
			}

			public Image(VirtualizedMethodsDecrypter owner, byte[] data, Config config) {
				this.owner = owner;
				module = owner.module;
				this.config = config;
				reader = new BinaryReader(new MemoryStream(data), new UTF8Encoding(false, true));
				reader.BaseStream.Position = data.Length - 16;
				int resourcesOffset = reader.ReadInt32();
				int typesOffset = reader.ReadInt32();
				int assembliesOffset = reader.ReadInt32();
				int stringsOffset = reader.ReadInt32();
				ReadStrings(stringsOffset);
				ReadAssemblies(assembliesOffset);
				ReadTypes(typesOffset);
			}

			int ReadCompressed() {
				byte b = reader.ReadByte();
				if ((b & 0x80) == 0)
					return b;
				if ((b & 0x40) == 0)
					return ((b & 0x3F) << 8) + reader.ReadByte();
				return ((b & 0x3F) << 24) + (reader.ReadByte() << 16) + (reader.ReadByte() << 8) + reader.ReadByte();
			}

			string ReadStringRef() {
				int index = ReadCompressed();
				if (index < 0 || index >= strings.Length)
					throw new ApplicationException($"string index {index} out of range");
				return strings[index];
			}

			int[] ReadTypeRefs() {
				var refs = new int[ReadCompressed()];
				for (int i = 0; i < refs.Length; i++)
					refs[i] = ReadCompressed();
				return refs;
			}

			void ReadStrings(int offset) {
				reader.BaseStream.Position = offset;
				strings = new string[ReadCompressed() + 1];
				for (int i = 1; i < strings.Length; i++)
					strings[i] = reader.ReadString();
			}

			void ReadAssemblies(int offset) {
				reader.BaseStream.Position = offset;
				assemblies = new string[ReadCompressed() + 1];
				for (int i = 1; i < assemblies.Length; i++)
					assemblies[i] = ReadStringRef();
			}

			void ReadTypes(int offset) {
				reader.BaseStream.Position = offset;
				typeEntries = new TypeEntry[ReadCompressed() + 1];
				for (int i = 1; i < typeEntries.Length; i++) {
					var e = new TypeEntry { Kind = reader.ReadByte() };
					switch (e.Kind) {
					case 0:
						if (reader.ReadByte() != 0)
							e.Token = ReadCompressed();
						else
							e.Name = ReadStringRef();
						e.Assembly = ReadCompressed();
						e.DeclaringType = ReadCompressed();
						e.Args = ReadTypeRefs();
						break;
					case 1:
						e.Name = ReadStringRef();
						e.GenericIndex = ReadCompressed();
						ReadCompressed();
						switch (reader.ReadByte()) {
						case 1: ReadCompressed(); break;
						case 2: e.MethodGenericParam = true; ReadMember(); break;
						}
						break;
					case 2:
						e.Element = ReadCompressed();
						e.Args = ReadTypeRefs();
						break;
					case 3:
					case 5:
						e.Element = ReadCompressed();
						break;
					case 4:
						e.Element = ReadCompressed();
						e.Rank = ReadCompressed();
						break;
					default:
						throw new ApplicationException($"Unknown Babel type entry kind {e.Kind}");
					}
					typeEntries[i] = e;
				}
			}

			MemberEntry ReadMember() {
				var m = new MemberEntry { Name = ReadStringRef() };
				ReadMemberSig(m);
				return m;
			}

			void ReadMemberSig(MemberEntry m) {
				m.DeclaringType = ReadCompressed();
				m.ReturnType = ReadCompressed();
				m.Flags = reader.ReadByte();
				m.Params = ReadTypeRefs();
				m.GenericArgs = m.IsGeneric ? ReadTypeRefs() : Array.Empty<int>();
			}

			TypeSig GetType(int index) {
				if (index == 0)
					return null;
				if (typeCache.TryGetValue(index, out var sig))
					return sig;
				if (index < 0 || index >= typeEntries.Length)
					throw new ApplicationException($"type index {index} out of range");
				typeCache[index] = null;	// guards against cycles
				var e = typeEntries[index];
				switch (e.Kind) {
				case 0: sig = ResolveNamedType(e); break;
				case 1: sig = e.MethodGenericParam ? (TypeSig)new GenericMVar(e.GenericIndex) : new GenericVar(e.GenericIndex); break;
				case 2: {
					var generic = GetType(e.Element) as ClassOrValueTypeSig ?? throw new ApplicationException("generic instance of a non-class type");
					sig = new GenericInstSig(generic, e.Args.Select(GetType).ToList());
					break;
				}
				case 3: sig = new PtrSig(GetType(e.Element)); break;
				case 5: sig = new ByRefSig(GetType(e.Element)); break;
				case 4: sig = e.Rank > 1 ? (TypeSig)new ArraySig(GetType(e.Element), (uint)e.Rank) : new SZArraySig(GetType(e.Element)); break;
				}
				typeCache[index] = sig;
				return sig;
			}

			bool IsGlobalType(int index) => index > 0 && index < typeEntries.Length && typeEntries[index].Kind == 0 && typeEntries[index].Name == "<Module>";

			TypeSig ResolveNamedType(TypeEntry e) {
				if (e.Token != 0) {
					var tdr = module.ResolveToken(e.Token) as ITypeDefOrRef ?? throw new ApplicationException($"bad type token {e.Token:X8}");
					return tdr.ToTypeSig();
				}
				if (e.Name == "<Module>")
					return module.GlobalType.ToTypeSig();
				var asmName = e.Assembly > 0 && e.Assembly < assemblies.Length ? assemblies[e.Assembly] : null;
				var own = module.Assembly != null && asmName != null && new AssemblyNameInfo(asmName).Name == module.Assembly.Name;
				if (asmName == null || own) {
					var td = module.Find(e.Name, true);
					if (td != null)
						return td.ToTypeSig();
					if (own)
						throw new ApplicationException($"type {e.Name} not found in this module");
				}
				var names = SplitNested(e.Name);
				var scope = asmName == null ? (IResolutionScope)module.CorLibTypes.AssemblyRef : FindAssemblyRef(asmName);
				ParseNamespace(names[0], out var ns, out var name);
				TypeRef typeRef = new TypeRefUser(module, ns, name, scope);
				for (int i = 1; i < names.Count; i++)
					typeRef = new TypeRefUser(module, "", names[i], typeRef);
				return memberRefConverter.Convert(typeRef);
			}

			MemberRefConverter memberRefConverter => owner.memberRefConverter;

			AssemblyRef FindAssemblyRef(string fullName) {
				var info = new AssemblyNameInfo(fullName);
				var existing = module.GetAssemblyRefs().FirstOrDefault(a => a.FullName == info.FullName) ??
					module.GetAssemblyRefs().FirstOrDefault(a => a.Name == info.Name);
				return existing ?? module.UpdateRowId(new AssemblyRefUser(info));
			}

			static List<string> SplitNested(string name) {
				var parts = new List<string>();
				var sb = new StringBuilder();
				for (int i = 0; i < name.Length; i++) {
					if (name[i] == '\\' && i + 1 < name.Length) {
						sb.Append(name[++i]);
						continue;
					}
					if (name[i] == '+') {
						parts.Add(sb.ToString());
						sb.Clear();
						continue;
					}
					sb.Append(name[i]);
				}
				parts.Add(sb.ToString());
				return parts;
			}

			static void ParseNamespace(string fullName, out string ns, out string name) {
				int index = fullName.LastIndexOf('.');
				ns = index < 0 ? "" : fullName.Substring(0, index);
				name = index < 0 ? fullName : fullName.Substring(index + 1);
			}

			ITypeDefOrRef GetTypeDefOrRef(int index) {
				var sig = GetType(index) ?? throw new ApplicationException("null type operand");
				return sig.ToTypeDefOrRef();
			}

			static TypeDef ResolveTypeDef(TypeSig sig) {
				sig = sig.RemovePinnedAndModifiers();
				if (sig is GenericInstSig gis)
					sig = gis.GenericType;
				return (sig as TypeDefOrRefSig)?.TypeDefOrRef.ResolveTypeDef();
			}

			static readonly SigComparer comparer = new SigComparer(SigComparerOptions.DontCompareTypeScope);

			IMethod ResolveMethod(MemberEntry m) {
				var paramTypes = m.Params.Select(GetType).ToList();
				var returnType = GetType(m.ReturnType) ?? module.CorLibTypes.Void;
				var genericArgs = m.GenericArgs.Select(GetType).ToList();
				bool isCtor = m.Name == ".ctor" || m.Name == ".cctor";

				TypeSig declaring;
				if (IsGlobalType(m.DeclaringType))
					declaring = module.GlobalType.ToTypeSig();
				else
					declaring = GetType(m.DeclaringType) ?? throw new ApplicationException($"method {m.Name} has no declaring type");

				for (var current = declaring; current != null;) {
					var td = ResolveTypeDef(current);
					if (td == null)
						break;
					var gis = current as GenericInstSig;
					var candidates = td.Methods.Where(md => md.Name == m.Name && md.MethodSig.HasThis == m.HasThis &&
						md.MethodSig.Params.Count == paramTypes.Count && md.MethodSig.GenParamCount == genericArgs.Count &&
						MatchesSig(md, gis, genericArgs, paramTypes, isCtor ? null : returnType)).ToList();
					if (candidates.Count > 1)
						throw new ApplicationException($"{candidates.Count} methods named {m.Name} in {td.FullName} match");
					if (candidates.Count == 1)
						return MakeMethodRef(candidates[0], current, genericArgs);
					if (isCtor || td.BaseType == null)
						break;
					current = GenericArgsSubstitutor.Create(td.BaseType.ToTypeSig(), gis?.GenericArguments);
				}

				// The declaring type's assembly is not available: reference the method as the record gives it.
				Warn(declaring);
				var sig = m.HasThis ? MethodSig.CreateInstance(returnType, paramTypes.ToArray()) : MethodSig.CreateStatic(returnType, paramTypes.ToArray());
				var mr = module.UpdateRowId(new MemberRefUser(module, m.Name, sig, declaring.ToTypeDefOrRef()));
				if (genericArgs.Count == 0)
					return mr;
				sig.GenParamCount = (uint)genericArgs.Count;
				sig.CallingConvention |= DR.CallingConvention.Generic;
				return module.UpdateRowId(new MethodSpecUser(mr, new GenericInstMethodSig(genericArgs)));
			}

			static bool MatchesSig(MethodDef md, GenericInstSig gis, IList<TypeSig> genericArgs, IList<TypeSig> paramTypes, TypeSig returnType) {
				var typeArgs = gis?.GenericArguments;
				var methodArgs = genericArgs.Count > 0 ? genericArgs : null;
				for (int i = 0; i < paramTypes.Count; i++) {
					var p = GenericArgsSubstitutor.Create(md.MethodSig.Params[i], typeArgs, methodArgs);
					if (!comparer.Equals(p, paramTypes[i]))
						return false;
				}
				if (returnType != null && !comparer.Equals(GenericArgsSubstitutor.Create(md.MethodSig.RetType, typeArgs, methodArgs), returnType))
					return false;
				return true;
			}

			IMethod MakeMethodRef(MethodDef md, TypeSig declaring, IList<TypeSig> genericArgs) {
				IMethodDefOrRef method;
				if (declaring is GenericInstSig) {
					var sig = memberRefConverter.Convert(md).MethodSig.Clone();
					method = module.UpdateRowId(new MemberRefUser(module, md.Name, sig, declaring.ToTypeDefOrRef()));
				}
				else
					method = memberRefConverter.Convert(md);
				if (genericArgs.Count == 0)
					return method;
				return module.UpdateRowId(new MethodSpecUser(method, new GenericInstMethodSig(genericArgs)));
			}

			IField ResolveField(string name, int declaringIndex) {
				TypeSig declaring = IsGlobalType(declaringIndex) ? module.GlobalType.ToTypeSig() : GetType(declaringIndex);
				if (declaring == null)
					throw new ApplicationException($"field {name} has no declaring type");
				for (var current = declaring; current != null;) {
					var td = ResolveTypeDef(current);
					if (td == null)
						break;
					var fields = td.Fields.Where(f => f.Name == name).ToList();
					if (fields.Count > 1)
						throw new ApplicationException($"{fields.Count} fields named {name} in {td.FullName}");
					if (fields.Count == 1) {
						if (current is GenericInstSig) {
							var sig = memberRefConverter.Convert(fields[0]).FieldSig.Clone();
							return module.UpdateRowId(new MemberRefUser(module, name, sig, current.ToTypeDefOrRef()));
						}
						return memberRefConverter.Convert(fields[0]);
					}
					if (td.BaseType == null)
						break;
					current = GenericArgsSubstitutor.Create(td.BaseType.ToTypeSig(), (current as GenericInstSig)?.GenericArguments);
				}
				throw new ApplicationException($"field {name} not found in {declaring.FullName}");
			}

			void Warn(TypeSig type) {
				if (warnedTypes.Add(type.FullName))
					Logger.w("Babel: could not resolve {0}; its members are referenced by the signatures the code image gives", Utils.RemoveNewlines(type.FullName));
			}

			MethodSig ReadCallSite() {
				var paramTypes = ReadTypeRefs().Select(GetType).ToArray();
				var returnType = GetType(ReadCompressed()) ?? module.CorLibTypes.Void;
				DR.CallingConvention cc;
				switch ((CR.CallingConvention)reader.ReadByte()) {
				case CR.CallingConvention.Winapi: cc = DR.CallingConvention.StdCall; break;
				case CR.CallingConvention.Cdecl: cc = DR.CallingConvention.C; break;
				case CR.CallingConvention.StdCall: cc = DR.CallingConvention.StdCall; break;
				case CR.CallingConvention.ThisCall: cc = DR.CallingConvention.ThisCall; break;
				case CR.CallingConvention.FastCall: cc = DR.CallingConvention.FastCall; break;
				default: throw new ApplicationException("unknown unmanaged calling convention");
				}
				return new MethodSig(cc, 0, returnType, paramTypes);
			}

			object ReadToken(OperandKind kind) {
				switch (kind) {
				case OperandKind.Type: return GetTypeDefOrRef(ReadCompressed());
				case OperandKind.Method: return ResolveMethod(ReadMember());
				case OperandKind.Field: {
					var name = ReadStringRef();
					return ResolveField(name, ReadCompressed());
				}
				case OperandKind.Sig: return ReadCallSite();
				case OperandKind.Token: {
					int tag = reader.ReadByte();
					if (!config.TokenTags.TryGetValue(tag, out var tagKind) || tagKind == OperandKind.Token)
						throw new ApplicationException($"token tag {tag} is not known (tags inferred: {config.TokenTags.Count})");
					return ReadToken(tagKind);
				}
				default: throw new ApplicationException("unknown operand kind");
				}
			}

			OperandKind KindFor(int code, OpCode opCode) {
				if (config.Kinds.TryGetValue(code, out var kind))
					return kind;
				// The emitter's switch could not be classified: fall back to the opcode's own operand type.
				switch (opCode.OperandType) {
				case OperandType.InlineType: return OperandKind.Type;
				case OperandType.InlineMethod: return OperandKind.Method;
				case OperandType.InlineField: return OperandKind.Field;
				case OperandType.InlineSig: return OperandKind.Sig;
				case OperandType.InlineTok: return OperandKind.Token;
				default: return OperandKind.Unknown;
				}
			}

			public void Restore(MethodDef method, int id, bool passesMethod) {
				long offset = id ^ config.RecordKey;
				if (offset < 0 || offset >= reader.BaseStream.Length)
					throw new ApplicationException($"record offset {offset:X} is outside the code image");
				reader.BaseStream.Position = offset;
				bool shared = reader.ReadByte() == 1;
				if (shared)
					reader.BaseStream.Position = reader.ReadInt32() + 1L;

				ReadStringRef();	// name
				var sig = new MemberEntry();
				ReadMemberSig(sig);
				int maxStack = ReadCompressed();
				int flags = reader.ReadUInt16();
				bool isStatic = (flags & 0x10) != 0;
				bool initLocals = (flags & 0x40) != 0;
				if (isStatic != method.IsStatic || sig.Params.Length != method.MethodSig.Params.Count)
					throw new ApplicationException($"record (static={isStatic}, {sig.Params.Length} params) does not match the stub");

				var localTypes = ReadTypeRefs();
				int numClauses = ReadCompressed();
				var clauses = new List<(int flags, int handlerStart, int handlerLength, int tryStart, int tryLength, int filter, int catchType)>();
				for (int i = 0; i < numClauses; i++)
					clauses.Add((reader.ReadByte(), ReadCompressed(), ReadCompressed(), ReadCompressed(), ReadCompressed(), ReadCompressed(), ReadCompressed()));

				// The runtime keys 32-bit operands with the name hash only when the stub passes its MethodBase.
				int key = passesMethod && !shared ? NameHash(method.Name, config.NameSeed) : 0;

				var body = new CilBody { MaxStack = (ushort)maxStack, InitLocals = initLocals, KeepOldMaxStack = true };
				foreach (var index in localTypes)
					body.Variables.Add(new Local(GetType(index) ?? throw new ApplicationException("null local type")));

				int count = reader.ReadInt32() ^ key;
				if (count < 0 || count > 0x100000)
					throw new ApplicationException($"implausible instruction count {count}");
				var instrs = new List<Instruction>(count);
				var branchDeltas = new Dictionary<Instruction, object>();
				uint pos = 0;
				for (int i = 0; i < count; i++) {
					int code = ReadCompressed();
					if (!config.Opcodes.TryGetValue(code, out var opCode))
						throw new ApplicationException($"virtual opcode {code} is not in the inferred table");
					int kindCode = reader.ReadByte();
					var instr = new Instruction(opCode) { Offset = pos };
					int switchCount = 0;
					switch (opCode.OperandType) {
					case OperandType.InlineNone:
						break;
					case OperandType.ShortInlineBrTarget:
						branchDeltas[instr] = (int)(sbyte)reader.ReadByte();
						break;
					case OperandType.InlineBrTarget:
						branchDeltas[instr] = reader.ReadInt32() ^ key;
						break;
					case OperandType.ShortInlineI:
						if (opCode.Code == Code.Ldc_I4_S)
							instr.Operand = (sbyte)reader.ReadByte();
						else
							instr.Operand = reader.ReadByte();
						break;
					case OperandType.ShortInlineVar:
						instr.Operand = GetVariable(method, body, opCode, reader.ReadByte());
						break;
					case OperandType.InlineVar:
						instr.Operand = GetVariable(method, body, opCode, reader.ReadUInt16());
						break;
					case OperandType.InlineI:
						instr.Operand = reader.ReadInt32() ^ key;
						break;
					case OperandType.InlineI8:
						instr.Operand = reader.ReadInt64();
						break;
					case OperandType.ShortInlineR:
						instr.Operand = reader.ReadSingle();
						break;
					case OperandType.InlineR:
						instr.Operand = reader.ReadDouble();
						break;
					case OperandType.InlineString:
						instr.Operand = ReadStringRef();
						break;
					case OperandType.InlineSwitch: {
						var deltas = new int[switchCount = ReadCompressed()];
						for (int j = 0; j < deltas.Length; j++)
							deltas[j] = reader.ReadInt32();
						branchDeltas[instr] = deltas;
						break;
					}
					case OperandType.InlineType:
					case OperandType.InlineMethod:
					case OperandType.InlineField:
					case OperandType.InlineSig:
					case OperandType.InlineTok: {
						var kind = KindFor(kindCode, opCode);
						if (kind == OperandKind.Unknown)
							throw new ApplicationException($"operand kind {kindCode} of {opCode.Name} is not known");
						instr.Operand = ReadToken(kind);
						break;
					}
					default:
						throw new ApplicationException($"unsupported operand type {opCode.OperandType}");
					}
					pos += (uint)Size(opCode, switchCount);
					instrs.Add(instr);
				}

				var byOffset = instrs.ToDictionary(i => i.Offset);
				Instruction At(long target, bool allowEnd = false) {
					if (byOffset.TryGetValue((uint)target, out var t))
						return t;
					if (allowEnd && target == pos)
						return null;
					throw new ApplicationException($"no instruction at offset {target:X4}");
				}
				foreach (var kv in branchDeltas) {
					uint next = kv.Key.Offset + (uint)Size(kv.Key.OpCode, (kv.Value as int[])?.Length ?? 0);
					if (kv.Value is int delta)
						kv.Key.Operand = At(next + delta);
					else
						kv.Key.Operand = ((int[])kv.Value).Select(d => At(next + d)).ToArray();
				}

				foreach (var instr in instrs)
					body.Instructions.Add(instr);
				foreach (var c in clauses) {
					var eh = new ExceptionHandler((ExceptionHandlerType)c.flags) {
						TryStart = At(c.tryStart),
						TryEnd = At(c.tryStart + c.tryLength, true),
						HandlerStart = At(c.handlerStart),
						HandlerEnd = At(c.handlerStart + c.handlerLength, true),
					};
					if (eh.IsCatch)
						eh.CatchType = GetTypeDefOrRef(c.catchType);
					else if (eh.IsFilter)
						eh.FilterStart = At(c.filter);
					body.ExceptionHandlers.Add(eh);
				}
				method.Body = body;
			}

			static int Size(OpCode opCode, int switchCount) {
				switch (opCode.OperandType) {
				case OperandType.InlineNone: return opCode.Size;
				case OperandType.ShortInlineBrTarget: case OperandType.ShortInlineI: case OperandType.ShortInlineVar: return opCode.Size + 1;
				case OperandType.InlineVar: return opCode.Size + 2;
				case OperandType.InlineI8: case OperandType.InlineR: return opCode.Size + 8;
				case OperandType.InlineSwitch: return opCode.Size + 4 + 4 * switchCount;
				default: return opCode.Size + 4;
				}
			}

			static object GetVariable(MethodDef method, CilBody body, OpCode opCode, int index) {
				switch (opCode.Code) {
				case Code.Ldarg: case Code.Ldarg_S: case Code.Ldarga: case Code.Ldarga_S: case Code.Starg: case Code.Starg_S:
					if (index >= method.Parameters.Count)
						throw new ApplicationException($"argument {index} out of range");
					return method.Parameters[index];
				default:
					if (index >= body.Variables.Count)
						throw new ApplicationException($"local {index} out of range");
					return body.Variables[index];
				}
			}
		}
	}
}
