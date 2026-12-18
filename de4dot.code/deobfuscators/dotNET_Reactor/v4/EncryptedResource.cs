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
using System.Security.Cryptography;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using de4dot.blocks;
using de4dot.blocks.cflow;
using dnlib.IO;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4 {
	enum DnrDecrypterType {
		Unknown,
		V1,
		V2,
		V3,
		V4,
		V5,
	}

	class EncryptedResource {
		ModuleDefMD module;
		MethodDef resourceDecrypterMethod;
		EmbeddedResource encryptedDataResource;
		IDecrypter decrypter;

		// Optional stronger per-method deobfuscation than ISimpleDeobfuscator.Deobfuscate: it also folds
		// boolean/constant opaque predicates, so a key guarded by them becomes statically readable.
		// Supplied by the .NET Reactor deobfuscator; null elsewhere (plain deobfuscation is used).
		public Action<MethodDef> DeepDeobfuscator { get; set; }

		public DnrDecrypterType DecrypterTypeVersion => decrypter == null ? DnrDecrypterType.Unknown : decrypter.DecrypterType;
		public TypeDef Type => resourceDecrypterMethod?.DeclaringType;

		public MethodDef Method {
			get => resourceDecrypterMethod;
			set => resourceDecrypterMethod = value;
		}

		public EmbeddedResource Resource => encryptedDataResource;
		public bool FoundResource => encryptedDataResource != null;
		public EncryptedResource(ModuleDefMD module) => this.module = module;

		public EncryptedResource(ModuleDefMD module, EncryptedResource oldOne) {
			this.module = module;
			resourceDecrypterMethod = Lookup(oldOne.resourceDecrypterMethod, "Could not find resource decrypter method");
			if (oldOne.encryptedDataResource != null)
				encryptedDataResource = DotNetUtils.GetResource(module, oldOne.encryptedDataResource.Name.String) as EmbeddedResource;
			decrypter = oldOne.decrypter;

			if (encryptedDataResource == null && oldOne.encryptedDataResource != null)
				throw new ApplicationException("Could not initialize EncryptedResource");
		}

		public void SetNewResource(byte[] data) {
			var dataReaderFactory = ByteArrayDataReaderFactory.Create(data, filename: null);
			var newResource = new EmbeddedResource(encryptedDataResource.Name, dataReaderFactory, 0, (uint)data.Length, encryptedDataResource.Attributes);
			int index = module.Resources.IndexOf(encryptedDataResource);
			encryptedDataResource = newResource;
			module.Resources[index] = encryptedDataResource;
		}

		T Lookup<T>(T def, string errorMessage) where T : class, ICodedToken =>
			DeobUtils.Lookup(module, def, errorMessage);

		public bool CouldBeResourceDecrypter(MethodDef method, IList<string> additionalTypes) =>
			CouldBeResourceDecrypter(method, additionalTypes, true);

		public bool CouldBeResourceDecrypter(MethodDef method, IList<string> additionalTypes, bool checkResource) {
			if (GetDecrypterType(method, additionalTypes) == DnrDecrypterType.Unknown)
				return false;

			if (checkResource && FindMethodsDecrypterResource(method) == null)
				return false;

			return true;
		}

		public DnrDecrypterType GuessDecrypterType() => GetDecrypterType(resourceDecrypterMethod, null);

		static DnrDecrypterType GetDecrypterType(MethodDef method, IList<string> additionalTypes) {
			if (method == null || !method.IsStatic || method.Body == null)
				return DnrDecrypterType.Unknown;

			additionalTypes ??= Array.Empty<string>();
			var localTypes = new LocalTypes(method);
			if (DecrypterV1.CouldBeResourceDecrypter(method, localTypes, additionalTypes))
				return DnrDecrypterType.V1;
			if (DecrypterV3.CouldBeResourceDecrypter(method, localTypes, additionalTypes))
				return DnrDecrypterType.V3;
			if (DecrypterV4.CouldBeResourceDecrypter(method, localTypes, additionalTypes))
				return DnrDecrypterType.V4;
			if (DecrypterV5.CouldBeResourceDecrypter(method, localTypes, additionalTypes))
				return DnrDecrypterType.V5;
			if (DecrypterV2.CouldBeResourceDecrypter(method, localTypes, additionalTypes))
				return DnrDecrypterType.V2;

			return DnrDecrypterType.Unknown;
		}

		public void Initialize(ISimpleDeobfuscator simpleDeobfuscator) {
			if (resourceDecrypterMethod == null)
				return;

			// Deobfuscate small methods to trigger inlining of Array::Reverse().
			foreach (var method in resourceDecrypterMethod.DeclaringType.Methods) {
				if (method.IsStatic && method.HasBody
				                    && method.Body.Instructions.Count is > 10 and < 40
				                    && (method.Body.Instructions[0].OpCode == OpCodes.Br_S || method.Body.Instructions[1].OpCode == OpCodes.Br_S))
					simpleDeobfuscator.Deobfuscate(method);
			}

			simpleDeobfuscator.Deobfuscate(resourceDecrypterMethod, SimpleDeobfuscatorFlags.Force);

			encryptedDataResource = FindMethodsDecrypterResource(resourceDecrypterMethod);
			if (encryptedDataResource == null)
				return;

			var decrypterType = GetDecrypterType(resourceDecrypterMethod, Array.Empty<string>());
			Logger.n("DNR decrypterType: {0}, method: {1}", decrypterType, Utils.RemoveNewlines(resourceDecrypterMethod));

			if (decrypterType == DnrDecrypterType.V3) {
				decrypter = new DecrypterV3(resourceDecrypterMethod);
			}
			else if (decrypterType == DnrDecrypterType.V4) {
				decrypter = new DecrypterV4(module, simpleDeobfuscator, resourceDecrypterMethod, DeepDeobfuscator);
			}
			else if (decrypterType == DnrDecrypterType.V5) {
				decrypter = new DecrypterV5(module, simpleDeobfuscator, resourceDecrypterMethod, DeepDeobfuscator);
			}
			else {
				// The key/IV arrays can be assembled across a switch-dispatch control flow guarded by constant
				// opaque predicates. Emulating that linearly mixes values written in different states, so fold
				// the predicates and collapse the dispatch first, then read the arrays.
				DeepDeobfuscator?.Invoke(resourceDecrypterMethod);
				var key = GetInitializedByteArrayAnyNewarr(resourceDecrypterMethod, 32);
				var iv = key == null ? null : GetInitializedByteArrayAnyNewarr(resourceDecrypterMethod, 16);
				if (key == null || iv == null) {
					// Newer builds write several different values to the same index from different dispatch
					// states, so which one survives depends on the order the states run in and no amount of
					// pattern matching can recover it. Run the state machine instead. Both arrays are taken
					// from that run or neither is, so they cannot come from two different readings.
					var encryptedBytes = encryptedDataResource?.CreateReader().ToArray();
					var evaluated = DispatchEvaluator.Evaluate(module, resourceDecrypterMethod, encryptedBytes);

					// Best case the run got far enough to decrypt the payload itself, which beats any
					// reconstruction: no key, no keystream function, no guess about which variant this
					// build is. The plaintext is the buffer the decrypter filled, so it is payload-sized.
					var plaintext = encryptedBytes == null ? null : FindArrayOfSize(evaluated, encryptedBytes.Length);
					if (plaintext != null && !AllZero(plaintext)) {
						Logger.v("Decrypted DNR resource by evaluating the decrypter's switch dispatch");
						decrypter = new DecrypterPlaintext(plaintext);
						return;
					}

					var evaluatedKey = FindArrayOfSize(evaluated, 32);
					var evaluatedIv = FindArrayOfSize(evaluated, 16);
					if (evaluatedKey != null && evaluatedIv != null) {
						Logger.v("Recovered DNR key/IV by evaluating the decrypter's switch dispatch");
						key = evaluatedKey;
						iv = evaluatedIv;
					}
				}
				if (key == null)
					throw new ApplicationException("Could not find resource decrypter key");
				if (iv == null)
					throw new ApplicationException("Could not find resource decrypter IV");
				if (NeedReverse())
					Array.Reverse(iv);  // DNR 4.5.0.0
				if (UsesPublicKeyToken()) {
					var publicKeyToken = module.Assembly.PublicKeyToken;
					if (publicKeyToken != null && publicKeyToken.Data.Length > 0) {
						for (int i = 0; i < 8; i++)
							iv[i * 2 + 1] = publicKeyToken.Data[i];
					}
				}
				Logger.v("Key: {0}, IV: {1}", BitConverter.ToString(key).Replace("-", ""), BitConverter.ToString(iv).Replace("-", ""));

				switch (decrypterType) {
				case DnrDecrypterType.V1: decrypter = new DecrypterV1(iv, key); break;
				case DnrDecrypterType.V2: decrypter = new DecrypterV2(iv, key, resourceDecrypterMethod); break;
				default: throw new ApplicationException("Unknown decrypter type");
				}
			}
		}

		// The decrypter allocates a number of byte arrays; pick the one the caller asked for. More than
		// one array of the same size would make the choice a guess, so that yields nothing.
		// A buffer the decrypter allocated but never filled reads as all zeroes, which would look like
		// a successful decryption and produce a silently wrong result.
		static bool AllZero(byte[] data) {
			foreach (var b in data) {
				if (b != 0)
					return false;
			}
			return true;
		}

		static byte[] FindArrayOfSize(List<byte[]> arrays, int size) {
			byte[] found = null;
			if (arrays == null)
				return null;
			foreach (var arr in arrays) {
				if (arr.Length != size)
					continue;
				if (found != null)
					return null;
				found = arr;
			}
			return found;
		}

		// ArrayFinder.GetInitializedByteArray only inspects the first newarr of the requested size and
		// stops at the next newarr. Walk every newarr of the size and take the first that fully resolves,
		// then fall back to a local-tracking literal scan.
		static byte[] GetInitializedByteArrayAnyNewarr(MethodDef method, int size) {
			for (int i = 0; ; i++) {
				if (!ArrayFinder.FindNewarr(method, ref i, out int found))
					break;
				if (found != size)
					continue;
				int idx = i;
				var arr = ArrayFinder.GetInitializedByteArray(size, method, ref idx);
				if (arr != null && arr.Length == size && arr.Length > 0)
					return arr;
			}
			return GetByteArrayByLocal(method, size);
		}

		// Fallback: track the byte[] by the local it is stored into and collect every
		// `ldloc L; ldc.i4 idx; ldc.i4 val; stelem.i1` write (last-write-wins). This is robust to
		// up-front allocation of multiple arrays and to the per-index overwrite obfuscation DNR emits.
		static byte[] GetByteArrayByLocal(MethodDef method, int size) {
			var instrs = method.Body.Instructions;
			var locals = method.Body.Variables;
			for (int i = 0; i + 2 < instrs.Count; i++) {
				if (!instrs[i].IsLdcI4() || instrs[i].GetLdcI4Value() != size)
					continue;
				if (instrs[i + 1].OpCode.Code != Code.Newarr)
					continue;
				if (!instrs[i + 2].IsStloc())
					continue;
				var arrayLocal = instrs[i + 2].GetLocal(locals);
				if (arrayLocal == null)
					continue;

				var result = new byte[size];
				var set = new bool[size];
				for (int j = i + 3; j + 3 < instrs.Count; j++) {
					if (instrs[j + 3].OpCode.Code != Code.Stelem_I1)
						continue;
					if (!instrs[j].IsLdloc() || instrs[j].GetLocal(locals) != arrayLocal)
						continue;
					if (!instrs[j + 1].IsLdcI4() || !instrs[j + 2].IsLdcI4())
						continue;
					int idx = instrs[j + 1].GetLdcI4Value();
					if (idx < 0 || idx >= size)
						continue;
					result[idx] = (byte)instrs[j + 2].GetLdcI4Value();
					set[idx] = true;
				}

				bool complete = true;
				foreach (var b in set) {
					if (!b) { complete = false; break; }
				}
				if (complete)
					return result;
			}
			return null;
		}

		static int[] pktIndexes = new int[16] { 1, 0, 3, 1, 5, 2, 7, 3, 9, 4, 11, 5, 13, 6, 15, 7 };
		bool UsesPublicKeyToken() {
			int pktIndex = 0;
			foreach (var instr in resourceDecrypterMethod.Body.Instructions) {
				if (instr.OpCode.FlowControl != FlowControl.Next) {
					pktIndex = 0;
					continue;
				}
				if (!instr.IsLdcI4())
					continue;
				int val = instr.GetLdcI4Value();
				if (val != pktIndexes[pktIndex++]) {
					pktIndex = 0;
					continue;
				}
				if (pktIndex >= pktIndexes.Length)
					return true;
			}
			return false;
		}

		bool NeedReverse() => DotNetUtils.CallsMethodContains(resourceDecrypterMethod, "System.Array::Reverse");

		EmbeddedResource FindMethodsDecrypterResource(MethodDef method) {
			foreach (var s in DotNetUtils.GetCodeStrings(method)) {
				if (DotNetUtils.GetResource(module, s) is EmbeddedResource resource)
					return resource;
			}
			return null;
		}

		// Wraps a payload the evaluator already decrypted. Encrypt is not supported: nothing is known
		// about the transform that produced it, only its result.
		class DecrypterPlaintext : IDecrypter {
			readonly byte[] plaintext;

			public DecrypterPlaintext(byte[] plaintext) => this.plaintext = plaintext;

			public DnrDecrypterType DecrypterType => DnrDecrypterType.V2;

			public byte[] Decrypt(EmbeddedResource resource) => plaintext;

			public byte[] Encrypt(byte[] data) =>
				throw new NotSupportedException("Can't re-encrypt a resource recovered by evaluation");
		}

		interface IDecrypter {
			DnrDecrypterType DecrypterType { get; }
			byte[] Decrypt(EmbeddedResource resource);
			byte[] Encrypt(byte[] data);
		}

		class DecrypterV1 : IDecrypter {
			readonly byte[] key, iv;

			public DnrDecrypterType DecrypterType => DnrDecrypterType.V1;

			public DecrypterV1(byte[] iv, byte[] key) {
				this.iv = iv;
				this.key = key;
			}

			public static bool CouldBeResourceDecrypter(MethodDef method, LocalTypes localTypes, IList<string> additionalTypes) {
				var requiredTypes = new List<string> {
					"System.Byte[]",
					"System.Security.Cryptography.CryptoStream",
					"System.Security.Cryptography.ICryptoTransform",
					"System.String",
					"System.Boolean",
				};
				var requiredTypes2 = new List<string> {
					"System.Security.Cryptography.ICryptoTransform",
					"System.IO.Stream",
					"System.Int32",
					"System.Byte[]",
					"System.Boolean",
				};
				requiredTypes.AddRange(additionalTypes);
				if (!localTypes.All(requiredTypes) && !localTypes.All(requiredTypes2))
					return false;

				if (DotNetUtils.GetMethod(method.DeclaringType, "System.Security.Cryptography.SymmetricAlgorithm", "()") != null) {
					if (localTypes.Exists("System.UInt64") || (localTypes.Exists("System.UInt32") && !localTypes.Exists("System.Reflection.Assembly")))
						return false;
				}

				return true;
			}

			public byte[] Decrypt(EmbeddedResource resource) => DeobUtils.AesDecrypt(resource.CreateReader().ToArray(), key, iv);

			public byte[] Encrypt(byte[] data) {
				using (var aes = Aes.Create()) {
					using (var transform = aes.CreateEncryptor(key, iv)) {
						return transform.TransformFinalBlock(data, 0, data.Length);
					}
				}
			}
		}

		private abstract class EmulatingDecrypterBase
		{
			protected MethodDef method;
			protected List<Instruction> instructions;
			protected List<Local> locals;
			protected readonly InstructionEmulator instrEmulator = new();
			protected Local emuLocal;

			/**
			 * Locates the instructions that are responsible for producing the key stream for decrypting the resource.
			 */
			protected bool FindStartEnd(IList<Instruction> instrs, out int startIndex, out int endIndex, out Local tmpLocal) {
				for (int i = 0; i + 8 < instrs.Count; i++) {
					if (instrs[i].OpCode.Code != Code.Conv_R_Un)
						continue;
					if (instrs[i + 1].OpCode.Code != Code.Conv_R8)
						continue;
					if (instrs[i + 2].OpCode.Code != Code.Conv_U4)
						continue;
					if (instrs[i + 3].OpCode.Code != Code.Add)
						continue;
					int newEndIndex = i + 3;
					int newStartIndex = -1;
					for (int j = newEndIndex; j >= 0; j--) {
						// Search upwards for array access or br.
						if (instrs[j].OpCode.Code != Code.Ldelem_U1
								&& (!instrs[j].IsBr() || instrs[j - 1].OpCode.Code == Code.Bne_Un_S)
								&& instrs[j].OpCode.Code != Code.Blt_S)
							continue;

						// Go down to next local load, where the actual decryption should begin.
						for (int k = j + 1; k < newEndIndex; k++) {
							if (instrs[k].IsLdloc()) {
								newStartIndex = k;
								break;
							}
						}
						break;
					}
					if (newStartIndex < 0)
						continue;
					endIndex = newEndIndex;
					startIndex = newStartIndex;
					tmpLocal = CheckLocal(instrs[startIndex], true);
					return true;
				}
				endIndex = 0;
				startIndex = 0;
				tmpLocal = null;
				return false;
			}

			protected abstract uint CalculateMagic(uint input);

			protected delegate bool WindowFinder(IList<Instruction> instrs, out int startIndex, out int endIndex, out Local tmpLocal);

			// The keystream step can be gone from the cleaned body. When a build's step does not use its
			// input (it overwrites the running sum with constants before mixing), cflow cleanup correctly
			// folds the whole step to `sum + C` and the patterns no longer match. The method's IL in the
			// file still has the step, so search that instead. The window is emulated linearly, so it is
			// only used if it has no branches (apart from the zero-check branches the V3 emulation handles
			// when `allowBneUn` is set) and if it gives a fully known value.
			protected bool FindInOriginalBody(WindowFinder find, bool allowBneUn, ref IList<Instruction> origInstrs, out int startIndex, out int endIndex) {
				startIndex = endIndex = 0;
				if (method.Module is not ModuleDefMD mod || method.RVA == 0)
					return false;
				CilBody body;
				try {
					body = mod.ReadCilBody(method.Parameters, method.RVA, new GenericParamContext(method.DeclaringType, method));
				}
				catch (Exception ex) when (ex is BadImageFormatException || ex is System.IO.IOException || ex is ArgumentException) {
					return false;
				}
				if (body?.Instructions == null || body.Instructions.Count == 0)
					return false;

				var savedLocals = locals;
				var savedEmuLocal = emuLocal;
				var savedInstructions = instructions;
				locals = new List<Local>(body.Variables);
				var instrs = body.Instructions;
				if (find(instrs, out startIndex, out endIndex, out var local) && local != null &&
						IsLinear(instrs, startIndex, endIndex, allowBneUn)) {
					emuLocal = local;
					instructions = instrs.Skip(startIndex).Take(endIndex - startIndex + 1).Select(x => x.Clone()).ToList();
					if (MagicIsKnown()) {
						instructions = savedInstructions;
						origInstrs = instrs;
						Logger.v("Using the DNR resource keystream step from the method's original IL");
						return true;
					}
				}
				locals = savedLocals;
				emuLocal = savedEmuLocal;
				instructions = savedInstructions;
				return false;
			}

			static bool IsLinear(IList<Instruction> instrs, int start, int end, bool allowBneUn) {
				if (start < 0 || end < start || end >= instrs.Count)
					return false;
				for (int i = start; i <= end; i++) {
					var instr = instrs[i];
					if (instr.OpCode.FlowControl == FlowControl.Next)
						continue;
					if (allowBneUn && (instr.OpCode.Code == Code.Bne_Un || instr.OpCode.Code == Code.Bne_Un_S))
						continue;
					return false;
				}
				return true;
			}

			bool MagicIsKnown() {
				try {
					CalculateMagic(0x12345678);
					return true;
				}
				catch (Exception ex) when (ex is ApplicationException || ex is InvalidOperationException || ex is NullReferenceException ||
					ex is ArgumentException || ex is IndexOutOfRangeException || ex is InvalidCastException) {
					return false;
				}
			}

			/**
			 * Gets the Local referenced by the instruction if it's either ldloc or stloc (determined by isLdloc).
			 */
			protected Local CheckLocal(Instruction instr, bool isLdloc) {
				if (isLdloc && !instr.IsLdloc())
					return null;
				if (!isLdloc && !instr.IsStloc())
					return null;

				return instr.GetLocal(locals);
			}

			public virtual byte[] Encrypt(byte[] data) {
				//TODO: Support re-encryption
				Logger.e("Re-encryption is not supported. Assembly will probably crash at runtime.");
				return (byte[])data.Clone();
			}

			internal static uint ReadUInt32(byte[] ary, int index) {
				int sizeLeft = ary.Length - index;
				if (sizeLeft >= 4)
					return BitConverter.ToUInt32(ary, index);
				switch (sizeLeft) {
				case 1: return ary[index];
				case 2: return (uint)(ary[index] | (ary[index + 1] << 8));
				case 3: return (uint)(ary[index] | (ary[index + 1] << 8) | (ary[index + 2] << 16));
				default: throw new ApplicationException("Can't read data");
				}
			}

			internal static void WriteUInt32(byte[] ary, int index, uint value) {
				int sizeLeft = ary.Length - index;
				if (sizeLeft >= 1)
					ary[index] = (byte)value;
				if (sizeLeft >= 2)
					ary[index + 1] = (byte)(value >> 8);
				if (sizeLeft >= 3)
					ary[index + 2] = (byte)(value >> 16);
				if (sizeLeft >= 4)
					ary[index + 3] = (byte)(value >> 24);
			}
		}

		class DecrypterV2 : EmulatingDecrypterBase, IDecrypter {
			readonly byte[] key, iv;
			Parameter emuArg;
			MethodDef emuMethod;
			bool isNewDecrypter;

			public DnrDecrypterType DecrypterType => DnrDecrypterType.V2;

			public DecrypterV2(byte[] iv, byte[] key, MethodDef method) {
				this.iv = iv;
				this.key = key;
				this.method = method;
				locals = new List<Local>(method.Body.Variables);
				if (!Initialize())
					throw new ApplicationException("Could not initialize decrypter");
			}

			public static bool CouldBeResourceDecrypter(MethodDef method, LocalTypes localTypes, IList<string> additionalTypes) {
				var requiredTypes = new List<string> {
					"System.Int32",
					"System.Byte[]",
				};
				requiredTypes.AddRange(additionalTypes);
				if (!localTypes.All(requiredTypes))
					return false;

				return true;
			}

			bool Initialize() {
				var origInstrs = method.Body.Instructions;

				if (!Find(origInstrs, out int emuStartIndex, out int emuEndIndex, out emuLocal)) {
					if (!FindStartEnd(origInstrs, out emuStartIndex, out emuEndIndex, out emuLocal))
						if (FindStartEnd2(ref origInstrs, out emuStartIndex, out emuEndIndex, out emuLocal, out emuArg, ref emuMethod, ref locals))
							isNewDecrypter = true;
						else if (!FindInOriginalBody(FindWindow, false, ref origInstrs, out emuStartIndex, out emuEndIndex)) {
							Logger.w("Could not find the DNR resource keystream step in {0}", method);
							return false;
						}
				}

				if (!isNewDecrypter) {
					for (int i = 0; i < iv.Length; i++)
						key[i] ^= iv[i];
				}

				int count = emuEndIndex - emuStartIndex + 1;
				instructions = new List<Instruction>(count);
				for (int i = 0; i < count; i++)
					instructions.Add(origInstrs[emuStartIndex + i].Clone());

				return true;
			}

			bool FindWindow(IList<Instruction> instrs, out int startIndex, out int endIndex, out Local tmpLocal) =>
				Find(instrs, out startIndex, out endIndex, out tmpLocal) || FindStartEnd(instrs, out startIndex, out endIndex, out tmpLocal);

			bool Find(IList<Instruction> instrs, out int startIndex, out int endIndex, out Local tmpLocal) {
				startIndex = 0;
				endIndex = 0;
				tmpLocal = null;

				if (!FindStart(instrs, out int emuStartIndex, out emuLocal))
					return false;
				if (!FindEnd(instrs, emuStartIndex, out int emuEndIndex))
					return false;
				startIndex = emuStartIndex;
				endIndex = emuEndIndex;
				tmpLocal = emuLocal;
				return true;
			}

			bool FindStartEnd2(ref IList<Instruction> instrs, out int startIndex, out int endIndex, out Local tmpLocal, out Parameter tmpArg, ref MethodDef methodDef, ref List<Local> locals) {
				foreach (var instr in instrs) {
					if (instr.OpCode == OpCodes.Call) {
						if (instr.Operand is MethodDef method && method.ReturnType.FullName == "System.Byte[]") {
							foreach (var call in DotNetUtils.GetMethodCalls(method)) {
								if (call is MethodDef calledMethod && calledMethod.Parameters.Count == 2) {
									instrs = calledMethod.Body.Instructions;
									methodDef = calledMethod;
									locals = new List<Local>(calledMethod.Body.Variables);

									startIndex = 0;
									endIndex = instrs.Count - 1;
									tmpLocal = null;
									tmpArg = calledMethod.Parameters[1];
									return true;
								}
							}
						}
					}
				}

				endIndex = 0;
				startIndex = 0;
				tmpLocal = null;
				tmpArg = null;
				return false;
			}

			bool FindStart(IList<Instruction> instrs, out int startIndex, out Local tmpLocal) {
				for (int i = 0; i + 8 < instrs.Count; i++) {
					if (instrs[i].OpCode.Code != Code.Conv_U)
						continue;
					if (instrs[i + 1].OpCode.Code != Code.Ldelem_U1)
						continue;
					if (instrs[i + 2].OpCode.Code != Code.Or)
						continue;
					if (CheckLocal(instrs[i + 3], false) == null)
						continue;
					Local local;
					if ((local = CheckLocal(instrs[i + 4], true)) == null)
						continue;
					if (CheckLocal(instrs[i + 5], true) == null)
						continue;
					if (instrs[i + 6].OpCode.Code != Code.Add)
						continue;
					if (CheckLocal(instrs[i + 7], false) != local)
						continue;
					var instr = instrs[i + 8];
					int newStartIndex = i + 8;
					if (instr.IsBr()) {
						instr = instr.Operand as Instruction;
						newStartIndex = instrs.IndexOf(instr);
					}
					if (newStartIndex < 0 || instr == null)
						continue;
					if (CheckLocal(instr, true) != local)
						continue;

					startIndex = newStartIndex;
					tmpLocal = local;
					return true;
				}

				startIndex = 0;
				tmpLocal = null;
				return false;
			}

			bool FindEnd(IList<Instruction> instrs, int startIndex, out int endIndex) {
				for (int i = startIndex; i < instrs.Count; i++) {
					var instr = instrs[i];
					if (instr.OpCode.FlowControl != FlowControl.Next)
						break;
					if (instr.IsStloc() && instr.GetLocal(locals) == emuLocal) {
						endIndex = i - 1;
						return true;
					}
				}

				endIndex = 0;
				return false;
			}

			public byte[] Decrypt(EmbeddedResource resource) {
				var encrypted = resource.CreateReader().ToArray();
				var decrypted = new byte[encrypted.Length];

				uint sum = 0;
				if (isNewDecrypter) {
					for (int i = 0; i < encrypted.Length; i += 4) {
						var value = ReadUInt32(key, i % key.Length);
						sum += value + CalculateMagic(sum + value);
						WriteUInt32(decrypted, i, sum ^ ReadUInt32(encrypted, i));
					}
				}
				else {
					for (int i = 0; i < encrypted.Length; i += 4) {
						sum = CalculateMagic(sum + ReadUInt32(key, i % key.Length));
						WriteUInt32(decrypted, i, sum ^ ReadUInt32(encrypted, i));
					}
				}

				return decrypted;
			}

			protected override uint CalculateMagic(uint input) {
				if (emuArg == null) {
					instrEmulator.Initialize(method, method.Parameters, locals, method.Body.InitLocals, false);
					instrEmulator.SetLocal(emuLocal, new Int32Value((int)input));
				}
				else {
					instrEmulator.Initialize(emuMethod, emuMethod.Parameters, locals, emuMethod.Body.InitLocals, false);
					instrEmulator.SetArg(emuArg, new Int32Value((int)input));
				}

				foreach (var instr in instructions)
					instrEmulator.Emulate(instr);

				var tos = instrEmulator.Pop() as Int32Value;
				if (tos == null || !tos.AllBitsValid())
					throw new ApplicationException("Couldn't calculate magic value");
				return (uint)tos.Value;
			}
		}

		class DecrypterV3 : EmulatingDecrypterBase, IDecrypter {
			public DnrDecrypterType DecrypterType => DnrDecrypterType.V3;

			public DecrypterV3(MethodDef method) {
				this.method = method;
				locals = new List<Local>(method.Body.Variables);
				if (!Initialize())
					throw new ApplicationException("Could not initialize decrypter");
			}

			public static bool CouldBeResourceDecrypter(MethodDef method, LocalTypes localTypes, IList<string> additionalTypes) {
				var requiredTypes = new List<string> {
					"System.Reflection.Emit.DynamicMethod",
					"System.Reflection.Emit.ILGenerator",
				};
				requiredTypes.AddRange(additionalTypes);
				if (!localTypes.All(requiredTypes))
					return false;

				return true;
			}

			bool Initialize() {
				var origInstrs = method.Body.Instructions;

				if (!Find(origInstrs, out int emuStartIndex, out int emuEndIndex, out emuLocal)) {
					if (!FindStartEnd(origInstrs, out emuStartIndex, out emuEndIndex, out emuLocal) &&
							!FindInOriginalBody(FindWindow, true, ref origInstrs, out emuStartIndex, out emuEndIndex)) {
						Logger.w("Could not find the DNR resource keystream step in {0}", method);
						return false;
					}
				}

				int count = emuEndIndex - emuStartIndex + 1;
				instructions = new List<Instruction>(count);
				for (int i = 0; i < count; i++) {
					var ins = origInstrs[emuStartIndex + i];
					instructions.Add(ins.Clone());
				}

				return true;
			}

			bool FindWindow(IList<Instruction> instrs, out int startIndex, out int endIndex, out Local tmpLocal) =>
				Find(instrs, out startIndex, out endIndex, out tmpLocal) || FindStartEnd(instrs, out startIndex, out endIndex, out tmpLocal);

			bool Find(IList<Instruction> instrs, out int startIndex, out int endIndex, out Local tmpLocal) {
				startIndex = 0;
				endIndex = 0;
				tmpLocal = null;

				if (!FindStart(instrs, out int emuStartIndex, out emuLocal))
					return false;
				if (!FindEnd(instrs, emuStartIndex, out int emuEndIndex))
					return false;
				startIndex = emuStartIndex;
				endIndex = emuEndIndex;
				tmpLocal = emuLocal;
				return true;
			}

			bool FindStart(IList<Instruction> instrs, out int startIndex, out Local tmpLocal) {
				for (int i = 0; i + 8 < instrs.Count; i++) {
					if (instrs[i].OpCode.Code != Code.Conv_U)
						continue;
					if (instrs[i + 1].OpCode.Code != Code.Ldelem_U1)
						continue;
					if (instrs[i + 2].OpCode.Code != Code.Or)
						continue;
					if (CheckLocal(instrs[i + 3], false) == null)
						continue;
					Local local;
					if ((local = CheckLocal(instrs[i + 4], true)) == null)
						continue;
					if (CheckLocal(instrs[i + 5], true) == null)
						continue;
					if (instrs[i + 6].OpCode.Code != Code.Add)
						continue;
					if (CheckLocal(instrs[i + 7], false) != local)
						continue;
					var instr = instrs[i + 8];
					int newStartIndex = i + 8;
					if (instr.IsBr()) {
						instr = instr.Operand as Instruction;
						newStartIndex = instrs.IndexOf(instr);
					}
					if (newStartIndex < 0 || instr == null)
						continue;
					if (CheckLocal(instr, true) != local)
						continue;

					startIndex = newStartIndex;
					tmpLocal = local;
					return true;
				}

				startIndex = 0;
				tmpLocal = null;
				return false;
			}

			bool FindEnd(IList<Instruction> instrs, int startIndex, out int endIndex) {
				for (int i = startIndex; i < instrs.Count; i++) {
					var instr = instrs[i];
					if (instr.OpCode.FlowControl != FlowControl.Next)
						break;
					if (instr.IsStloc() && instr.GetLocal(locals) == emuLocal) {
						endIndex = i - 1;
						return true;
					}
				}

				endIndex = 0;
				return false;
			}

			public byte[] Decrypt(EmbeddedResource resource) {
				var encrypted = resource.CreateReader().ToArray();
				var decrypted = new byte[encrypted.Length];

				uint sum = 0;
				for (int i = 0; i < encrypted.Length; i += 4) {
					sum = CalculateMagic(sum);
					WriteUInt32(decrypted, i, sum ^ ReadUInt32(encrypted, i));
				}

				return decrypted;
			}

			protected override uint CalculateMagic(uint input) {
				instrEmulator.Initialize(method, method.Parameters, locals, method.Body.InitLocals, false);
				instrEmulator.SetLocal(emuLocal, new Int32Value((int)input));

				foreach (var instr in instructions) {
					if (instr.OpCode == OpCodes.Bne_Un || instr.OpCode == OpCodes.Bne_Un_S) {
						/* The emulator doesn't handle branches, and some DNR builds have a zero-check branch gating a division
						   //                         if (num12 == 0U)
						   /* 0x00002E98 FE0C2900     * / IL_01E4: ldloc     V_41
						   /* 0x00002E9C 16           * / IL_01E8: ldc.i4.0
						   /* 0x00002E9D 400A000000   * / IL_01E9: bne.un    IL_01F8
						   //                             num12 -= 1U;
						   /* 0x00002EA2 FE0C2900     * / IL_01EE: ldloc     V_41
						   /* 0x00002EA6 17           * / IL_01F2: ldc.i4.1
						   /* 0x00002EA7 59           * / IL_01F3: sub
						   /* 0x00002EA8 FE0E2900     * / IL_01F4: stloc     V_41
						*/
						var rhs = instrEmulator.Pop();
						var lhs = instrEmulator.Pop();
						if ((rhs is Int32Value rhsInt && lhs is Int32Value lhsInt && rhsInt.IsZero() && lhsInt.IsZero()) ||
						    (rhs is Int64Value rhsLong && lhs is Int64Value lhsLong && rhsLong.IsZero() && lhsLong.IsZero())) {
							var local = (Local)instructions[instructions.IndexOf(instr) - 2].Operand;
							instrEmulator.SetLocal(local, lhs is Int32Value ? new Int32Value(-1) : new Int64Value(-1));
						}
					}
					else {
						instrEmulator.Emulate(instr);
					}
				}

				var tos = instrEmulator.Pop() as Int32Value;
				if (tos == null || !tos.AllBitsValid())
					throw new ApplicationException("Couldn't calculate magic value");
				return (uint)tos.Value;
			}
		}

		/// This is used for methods which don't do decryption themselves, but retrieve a resource stream and
		/// paes it to the actual decrypter method. Mostly used by string decryption, where origMethod is "System.String (System.Int32)".
		class DecrypterV4 : EmulatingDecrypterBase, IDecrypter {
			readonly byte[] key, iv;
			MethodDef decryptMethod;
			MethodDef emuMethod;

			public DnrDecrypterType DecrypterType => DnrDecrypterType.V4;

			public DecrypterV4(ModuleDefMD module, ISimpleDeobfuscator simpleDeobfuscator, MethodDef origMethod, Action<MethodDef> deepDeobfuscator = null) {
				if (!FindDecrypterMethod(origMethod))
					throw new ApplicationException("Could not find decrypter method");
				if (deepDeobfuscator != null)
					deepDeobfuscator(decryptMethod);
				else
					simpleDeobfuscator.Deobfuscate(decryptMethod);

				if (!FindEmulateMethod(decryptMethod))
					throw new ApplicationException("Could not find emulate method");
				simpleDeobfuscator.Deobfuscate(emuMethod);

				key = GetInitializedByteArrayAnyNewarr(decryptMethod, 32);
				if (key == null)
					throw new ApplicationException("Could not find resource decrypter key");
				iv = GetInitializedByteArrayAnyNewarr(decryptMethod, 16);
				if (iv == null)
					throw new ApplicationException("Could not find resource decrypter IV");
				if (NeedReverse())
					Array.Reverse(iv);  // DNR 4.5.0.0
				if (UsesPublicKeyToken()) {
					var publicKeyToken = module.Assembly.PublicKeyToken;
					if (publicKeyToken != null && publicKeyToken.Data.Length > 0) {
						for (int i = 0; i < 8; i++)
							iv[i * 2 + 1] = publicKeyToken.Data[i];
					}
				}

				locals = new List<Local>(emuMethod.Body.Variables);
				if (!Initialize())
					throw new ApplicationException("Could not initialize decrypter");
			}
	
			public static bool CouldBeResourceDecrypter(MethodDef method, LocalTypes localTypes, IList<string> additionalTypes) {
				var requiredTypes = new List<string> {
					"System.Int32",
					"System.Byte[]",
				};
				requiredTypes.AddRange(additionalTypes);
				if (!localTypes.All(requiredTypes))
					return false;

				var instrs = method.Body.Instructions;

				foreach (var instr in instrs) {
					if (instr.OpCode != OpCodes.Newobj)
						continue;

					if (instr.Operand is IMethod newObj 
					    && newObj.FullName == "System.Void System.Diagnostics.StackFrame::.ctor(System.Int32)")
						return true;
				}

				return false;
			}

			bool FindDecrypterMethod(MethodDef method) {
				var instrs = method.Body.Instructions;
				for (var i = 0; i < instrs.Count; i++) {
					if (instrs[i].OpCode != OpCodes.Ldsfld)
						continue;
					if (instrs[i + 1].OpCode != OpCodes.Ldstr)
						continue;
					if (instrs[i + 2].OpCode != OpCodes.Callvirt)
						continue;
					if (instrs[i + 3].OpCode != OpCodes.Ldarg_0)
						continue;
					var call = instrs[i + 4];
					if (call.OpCode != OpCodes.Call)
						continue;

					decryptMethod = call.Operand as MethodDef;
					return true;
				}

				return false;
			}

			bool FindEmulateMethod(MethodDef method) {
				var instrs = method.Body.Instructions;
				for (var i = 0; i < instrs.Count; i++) {
					if (instrs[i].OpCode != OpCodes.Newobj)
						continue;
					if (!instrs[i + 1].IsLdloc())
						continue;
					if (!instrs[i + 2].IsLdloc())
						continue;
					if (!instrs[i + 3].IsLdloc())
						continue;
					var call = instrs[i + 4];
					if (call.OpCode != OpCodes.Call)
						continue;

					emuMethod = call.Operand as MethodDef;
					return true;
				}

				return false;
			}

			bool Initialize() {
				var origInstrs = emuMethod.Body.Instructions;

				if (!Find(origInstrs, out int emuStartIndex, out int emuEndIndex, out emuLocal)) {
					if (!FindStartEnd(origInstrs, out emuStartIndex, out emuEndIndex, out emuLocal))
							return false;
				}

				for (int i = 0; i < iv.Length; i++)
					key[i] ^= iv[i];

				int count = emuEndIndex - emuStartIndex + 1;
				instructions = new List<Instruction>(count);
				for (int i = 0; i < count; i++)
					instructions.Add(origInstrs[emuStartIndex + i].Clone());

				return true;
			}

			bool Find(IList<Instruction> instrs, out int startIndex, out int endIndex, out Local tmpLocal) {
				startIndex = 0;
				endIndex = 0;
				tmpLocal = null;

				if (!FindStart(instrs, out int emuStartIndex, out emuLocal))
					return false;
				if (!FindEnd(instrs, emuStartIndex, out int emuEndIndex))
					return false;
				startIndex = emuStartIndex;
				endIndex = emuEndIndex;
				tmpLocal = emuLocal;
				return true;
			}

			bool FindStart(IList<Instruction> instrs, out int startIndex, out Local tmpLocal) {
				for (int i = 0; i + 8 < instrs.Count; i++) {
					if (instrs[i].OpCode.Code != Code.Conv_U)
						continue;
					if (instrs[i + 1].OpCode.Code != Code.Ldelem_U1)
						continue;
					if (instrs[i + 2].OpCode.Code != Code.Or)
						continue;
					if (CheckLocal(instrs[i + 3], false) == null)
						continue;
					Local local;
					if ((local = CheckLocal(instrs[i + 4], true)) == null)
						continue;
					if (CheckLocal(instrs[i + 5], true) == null)
						continue;
					if (instrs[i + 6].OpCode.Code != Code.Add)
						continue;
					if (CheckLocal(instrs[i + 7], false) != local)
						continue;
					var instr = instrs[i + 8];
					int newStartIndex = i + 8;
					if (instr.IsBr()) {
						instr = instr.Operand as Instruction;
						newStartIndex = instrs.IndexOf(instr);
					}
					if (newStartIndex < 0 || instr == null)
						continue;
					if (CheckLocal(instr, true) != local)
						continue;

					startIndex = newStartIndex;
					tmpLocal = local;
					return true;
				}

				startIndex = 0;
				tmpLocal = null;
				return false;
			}

			bool FindEnd(IList<Instruction> instrs, int startIndex, out int endIndex) {
				for (int i = startIndex; i < instrs.Count; i++) {
					var instr = instrs[i];
					if (instr.OpCode.FlowControl != FlowControl.Next)
						break;
					if (instr.IsStloc() && instr.GetLocal(locals) == emuLocal) {
						endIndex = i - 1;
						return true;
					}
				}

				endIndex = 0;
				return false;
			}

			public byte[] Decrypt(EmbeddedResource resource) {
				var encrypted = resource.CreateReader().ToArray();
				var decrypted = new byte[encrypted.Length];

				uint sum = 0;
				for (int i = 0; i < encrypted.Length; i += 4) {
					sum = CalculateMagic(sum + ReadUInt32(key, i % key.Length));
					WriteUInt32(decrypted, i, sum ^ ReadUInt32(encrypted, i));
				}

				return decrypted;
			}

			protected override uint CalculateMagic(uint input) {
				instrEmulator.Initialize(emuMethod, emuMethod.Parameters, locals, emuMethod.Body.InitLocals, false);
				instrEmulator.SetLocal(emuLocal, new Int32Value((int)input));

				foreach (var instr in instructions)
					instrEmulator.Emulate(instr);

				var tos = instrEmulator.Pop() as Int32Value;
				if (tos == null || !tos.AllBitsValid())
					throw new ApplicationException("Couldn't calculate magic value (V4)");
				return (uint)tos.Value;
			}

			bool UsesPublicKeyToken() {
				int pktIndex = 0;
				foreach (var instr in decryptMethod.Body.Instructions) {
					if (instr.OpCode.FlowControl != FlowControl.Next) {
						pktIndex = 0;
						continue;
					}
					if (!instr.IsLdcI4())
						continue;
					int val = instr.GetLdcI4Value();
					if (val != pktIndexes[pktIndex++]) {
						pktIndex = 0;
						continue;
					}
					if (pktIndex >= pktIndexes.Length)
						return true;
				}
				return false;
			}

			bool NeedReverse() => DotNetUtils.CallsMethodContains(decryptMethod, "System.Array::Reverse");
		}

		/// Similar to DecrypterV4, but in CoreCLR samples everything is slightly different.
		class DecrypterV5 : EmulatingDecrypterBase, IDecrypter {
			readonly byte[] _key;
			MethodDef _decryptMethod;
			MethodDef _emuMethod;

			public DnrDecrypterType DecrypterType => DnrDecrypterType.V5;

			public DecrypterV5(ModuleDefMD module, ISimpleDeobfuscator simpleDeobfuscator, MethodDef origMethod, Action<MethodDef> deepDeobfuscator = null) {
				if (!FindDecrypterMethod(origMethod))
					throw new ApplicationException("Could not find decrypter method");
				if (deepDeobfuscator != null)
					deepDeobfuscator(_decryptMethod);
				else
					simpleDeobfuscator.Deobfuscate(_decryptMethod);

				if (!FindEmulateMethod(_decryptMethod))
					throw new ApplicationException("Could not find emulate method");
				simpleDeobfuscator.Deobfuscate(_emuMethod);

				_key = GetInitializedByteArrayAnyNewarr(_decryptMethod, 32);
				if (_key == null)
					throw new ApplicationException("Could not find resource decrypter key");
				// iv is initialized but unused by algorithm

				locals = new List<Local>(_emuMethod.Body.Variables);
				if (!Initialize())
					throw new ApplicationException("Could not initialize decrypter");
			}

			public static bool CouldBeResourceDecrypter(MethodDef method, LocalTypes localTypes, IList<string> additionalTypes) {
				var requiredTypes = new List<string> {
					"System.Int32",
					"System.Byte[]",
				};
				requiredTypes.AddRange(additionalTypes);
				if (!localTypes.All(requiredTypes))
					return false;

				var instrs = method.Body.Instructions;

				return instrs
					.Where(instr => instr.OpCode == OpCodes.Call)
					.Any(instr => instr.Operand is IMethod
						{ FullName: "System.Reflection.TypeInfo System.Reflection.IntrospectionExtensions::GetTypeInfo(System.Type)" });
			}

			// G0vd4aKE04kuyjm5l0V.yORKBYkd2T(IntrospectionExtensions.GetTypeInfo(typeof(G0vd4aKE04kuyjm5l0V)).Assembly.GetManifestResourceStream("orTiEoc4ipdVGb8Nhl.Vk5QTEweACssDoIlI6"));
			bool FindDecrypterMethod(MethodDef caller) {
				var instrs = caller.Body.Instructions;
				for (var i = 0; i < instrs.Count; i++) {
					if (instrs[i].OpCode != OpCodes.Call)
						continue;
					if (instrs[i + 1].OpCode != OpCodes.Callvirt)
						continue;
					if (instrs[i + 2].OpCode != OpCodes.Ldstr)
						continue;
					if (instrs[i + 3].OpCode != OpCodes.Callvirt)
						continue;
					var call = instrs[i + 4];
					if (call.OpCode != OpCodes.Call)
						continue;

					_decryptMethod = call.Operand as MethodDef;
					return true;
				}

				return false;
			}

			// G0vd4aKE04kuyjm5l0V.kj6au9ypKv = new G0vd4aKE04kuyjm5l0V(array, obj5).VPeKFdDrjA(obj2);
			//                                                                       ^-- dataProcessingMethod
			// in there: num4 += this.hSIK5IkfF8(num4);
			//                        ^-- emuMethod
			bool FindEmulateMethod(MethodDef decrypt) {
				var instrs = decrypt.Body.Instructions;
				MethodDef dataProcessingMethod = null;
				for (var i = 0; i < instrs.Count; i++) {
					if (!instrs[i].IsLdloc())
						continue;
					if (instrs[i + 1].OpCode != OpCodes.Newobj)
						continue;
					if (!instrs[i + 2].IsLdloc())
						continue;
					var call = instrs[i + 3];
					if (call.OpCode != OpCodes.Call)
						continue;

					dataProcessingMethod = call.Operand as MethodDef;
					break;
				}
				if (dataProcessingMethod == null)
					return false;

				_emuMethod = DotNetUtils.GetCalledMethods(dataProcessingMethod.Module, dataProcessingMethod)
					.FirstOrDefault(m => !m.IsStatic && m.Parameters.Count == 2 && m.ReturnType.FullName == "System.UInt32");
				return _emuMethod != null;
			}

			bool Initialize() {
				var origInstrs = _emuMethod.Body.Instructions;

				int count = origInstrs.Count - 1; // skip ret
				instructions = new List<Instruction>(count);
				for (int i = 0; i < count; i++)
					instructions.Add(origInstrs[i].Clone());

				return true;
			}

			public byte[] Decrypt(EmbeddedResource resource) {
				var encrypted = resource.CreateReader().ToArray();
				var decrypted = new byte[encrypted.Length];

				uint sum = 0;
				for (int i = 0; i < encrypted.Length; i += 4) {
					sum += ReadUInt32(_key, i % _key.Length);
					sum += CalculateMagic(sum);
					WriteUInt32(decrypted, i, sum ^ ReadUInt32(encrypted, i));
				}

				return decrypted;
			}

			protected override uint CalculateMagic(uint input) {
				instrEmulator.Initialize(_emuMethod, _emuMethod.Parameters, locals, _emuMethod.Body.InitLocals, true);
				instrEmulator.SetArg(new Parameter(1), new Int32Value((int)input));

				foreach (var instr in instructions)
					instrEmulator.Emulate(instr);

				var tos = instrEmulator.Pop() as Int32Value;
				if (tos == null || !tos.AllBitsValid())
					throw new ApplicationException("Couldn't calculate magic value (V5)");
				return (uint)tos.Value;
			}
		}

		// Runs the decrypter method under the dispatch evaluator and returns every byte array it fully
		// built. The caller decides which, if any, is the plaintext - it knows the format, this does not.
		public List<byte[]> EvaluateArrays(int?[] intArgs = null, Func<List<byte[]>, bool> accept = null) {
			if (resourceDecrypterMethod == null || encryptedDataResource == null)
				return null;
			return DispatchEvaluator.Evaluate(module, resourceDecrypterMethod, encryptedDataResource.CreateReader().ToArray(),
				intArgs, accept);
		}

		public byte[] Decrypt() {
			if (encryptedDataResource == null || decrypter == null)
				throw new ApplicationException("Can't decrypt resource");
			return decrypter.Decrypt(encryptedDataResource);
		}

		public byte[] Encrypt(byte[] data) {
			if (decrypter == null)
				throw new ApplicationException("Can't encrypt resource");
			return decrypter.Encrypt(data);
		}
	}
}
