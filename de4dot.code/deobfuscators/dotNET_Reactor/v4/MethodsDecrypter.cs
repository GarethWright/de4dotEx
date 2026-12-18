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
using System.IO;
using System.Linq;
using dnlib.IO;
using dnlib.DotNet;
using dnlib.DotNet.MD;
using dnlib.DotNet.Emit;
using dnlib.DotNet.Writer;
using de4dot.blocks;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4 {
	class MethodsDecrypter {
		ModuleDefMD module;
		EncryptedResource encryptedResource;
		Dictionary<uint, byte[]> tokenToNativeMethod = new Dictionary<uint, byte[]>();
		Dictionary<MethodDef, byte[]> methodToNativeMethod = new Dictionary<MethodDef, byte[]>();
		List<MethodDef> validNativeMethods;
		int totalEncryptedNativeMethods = 0;
		long xorKey;

		public Action<MethodDef> DeepDeobfuscator { get; set; }

		public bool Detected => encryptedResource.Method != null;
		public bool HasNativeMethods => methodToNativeMethod.Count > 0;
		public TypeDef DecrypterType => encryptedResource.Type;
		public MethodDef Method => encryptedResource.Method;
		public EmbeddedResource Resource => encryptedResource.Resource;
		public DnrDecrypterType DecrypterTypeVersion => encryptedResource.GuessDecrypterType();

		public MethodsDecrypter(ModuleDefMD module) {
			this.module = module;
			encryptedResource = new EncryptedResource(module);
		}

		public MethodsDecrypter(ModuleDefMD module, MethodsDecrypter oldOne) {
			this.module = module;
			encryptedResource = new EncryptedResource(module, oldOne.encryptedResource);
			tokenToNativeMethod = oldOne.tokenToNativeMethod;
			totalEncryptedNativeMethods = oldOne.totalEncryptedNativeMethods;
			xorKey = oldOne.xorKey;
		}

		public void Find() {
			var additionalTypes = new string[] {
				"System.IntPtr",
//				"System.Reflection.Assembly",		//TODO: Not in unknown DNR version with jitter support
			};
			var checkedMethods = new Dictionary<IMethod, bool>(MethodEqualityComparer.CompareDeclaringTypes);
			var callCounter = new CallCounter();
			int typesLeft = 30;
			foreach (var type in module.GetTypes()) {
				var cctor = type.FindStaticConstructor();
				if (cctor == null || cctor.Body == null)
					continue;
				if (typesLeft-- <= 0)
					break;

				foreach (var method in DotNetUtils.GetCalledMethods(module, cctor)) {
					if (!checkedMethods.ContainsKey(method)) {
						checkedMethods[method] = false;
						if (method.DeclaringType.BaseType == null || method.DeclaringType.BaseType.FullName != "System.Object")
							continue;
						if (!DotNetUtils.IsMethod(method, "System.Void", "()"))
							continue;
						if (!encryptedResource.CouldBeResourceDecrypter(method, additionalTypes))
							continue;
						checkedMethods[method] = true;
					}
					else if (!checkedMethods[method])
						continue;
					callCounter.Add(method);
				}
			}

			encryptedResource.Method = (MethodDef)callCounter.Most();
		}

		void XorEncrypt(byte[] data) {
			if (xorKey == 0)
				return;

			var stream = new MemoryStream(data);
			var reader = new BinaryReader(stream);
			var writer = new BinaryWriter(stream);
			int count = data.Length / 8;
			for (int i = 0; i < count; i++) {
				long val = reader.ReadInt64();
				val ^= xorKey;
				stream.Position -= 8;
				writer.Write(val);
			}
		}

		readonly static short[] nativeLdci4 = new short[] { 0x55, 0x8B, 0xEC, 0xB8, -1, -1, -1, -1, 0x5D, 0xC3 };
		readonly static short[] nativeLdci4_0 = new short[] { 0x55, 0x8B, 0xEC, 0x33, 0xC0, 0x5D, 0xC3 };
		public bool Decrypt(MyPEImage peImage, ISimpleDeobfuscator simpleDeobfuscator, ref DumpedMethods dumpedMethods, Dictionary<uint, byte[]> tokenToNativeCode, bool unpackedNativeFile) {
			if (encryptedResource.Method == null)
				return false;

			encryptedResource.DeepDeobfuscator = DeepDeobfuscator;
			encryptedResource.Initialize(simpleDeobfuscator);
			if (!encryptedResource.FoundResource)
				return false;
			var methodsData = encryptedResource.Decrypt();

			bool hooksJitter = FindDnrCompileMethod(encryptedResource.Method.DeclaringType) != null;

			xorKey = GetXorKey();
			XorEncrypt(methodsData);

			var methodsDataReader = ByteArrayDataReaderFactory.CreateReader(methodsData);
			// Set when the entry layout was decided by the data rather than by the decrypter's IL.
			bool? entryOldCode = null;

			int tmp;
			bool hasReadMethod = FindBinaryReaderMethod(simpleDeobfuscator, out var popCallsCount);
			if (hasReadMethod && popCallsCount > 3)
				for (var i = 0; i < popCallsCount; i++)
					methodsDataReader.ReadInt32();
			else {
				tmp = methodsDataReader.ReadInt32();
				if ((tmp & 0xFF000000) == 0x06000000)
					methodsDataReader.ReadInt32();
				else
					methodsDataReader.Position -= 4;
			}

			if (hasReadMethod && popCallsCount == 1) {  // 7.5.0.0 / CoreCLR
				methodsDataReader.Position += 8;
			}

			int patchCount = methodsDataReader.ReadInt32();
			if (patchCount > methodsDataReader.BytesLeft / 8)
				patchCount = methodsDataReader.ReadInt32();

			int mode = methodsDataReader.ReadInt32();
			if (hasReadMethod && popCallsCount > 0 && mode == 0)  // CoreCLR (FindDnrCompileMethod doesn't work for it)
				hooksJitter = true;

			tmp = methodsDataReader.ReadInt32();
			methodsDataReader.Position -= 4;

			// The header-skip heuristic above counts BinaryReader pop calls in the decrypter. Newer builds hide
			// those ReadInt32 calls behind proxy wrappers, so it can under-count and mis-read the method count as
			// the patch count. For the DNR 4.0+ (non-jitter) layout, verify that the parsed header yields a clean
			// entry walk to end-of-data; if not, search for the header size that does. The current parse is
			// judged by the layout its own mode selects: a mis-read header also mis-reads the mode, so gating on
			// `mode == 1` would skip the re-sync exactly when the jitter is hooked and the header is longer.
			if ((tmp & 0xFF000000) != 0x06000000) {
				bool newer45 = IsNewer45Decryption(encryptedResource.Method);
				bool currentValid = !hooksJitter || mode == 1
					? IsValidEntryLayout(methodsData, (int)methodsDataReader.Position, patchCount, !newer45)
					: IsValidJitterEntryLayout(methodsData, (int)methodsDataReader.Position, patchCount);
				if (!currentValid) {
					uint origPos = methodsDataReader.Position;
					int headerInts = FindValidHeaderInts(methodsData, !newer45);
					if (headerInts >= 0) {
						methodsDataReader.Position = (uint)(headerInts * 4);
						int newPatchCount = methodsDataReader.ReadInt32();
						int newMode = methodsDataReader.ReadInt32();
						if (!hooksJitter || newMode == 1) {
							Logger.v("Methods data header re-synced: {0} leading ints, patchCount={1}, mode={2}", headerInts, newPatchCount, newMode);
							patchCount = newPatchCount;
							mode = newMode;
							tmp = methodsDataReader.ReadInt32();
							methodsDataReader.Position -= 4;
						}
						else
							methodsDataReader.Position = origPos;
					}
				}
			}

			// Sanity-check the parsed data before acting on it. Find() locates the decrypter heuristically and
			// can latch onto an unrelated method (a large application method that also reads an embedded
			// resource), in which case the "decrypted" bytes are noise: the sizes read from them are garbage,
			// which both corrupts the image being patched and throws out of the dnlib reader, aborting the whole
			// run. Bail out instead - the caller then simply continues without method decryption.
			if (!MethodsDataLooksSane(methodsData, (int)methodsDataReader.Position, patchCount, mode, hooksJitter, tmp)) {
				if (!TryRuntimeHeader(methodsData, hooksJitter, out int headerEnd, out patchCount, out mode, out entryOldCode)) {
					Logger.w("Encrypted methods data does not match a known layout; skipping method decryption");
					return false;
				}
				methodsDataReader.Position = (uint)headerEnd;
				tmp = 0;
			}

			if ((tmp & 0xFF000000) == 0x06000000) {
				// It's method token + rva. DNR 3.7.0.3 (and earlier?) - 3.9.0.1
				methodsDataReader.Position += 8 * (uint)patchCount;
				patchCount = methodsDataReader.ReadInt32();
				mode = methodsDataReader.ReadInt32();

				PatchDwords(peImage, ref methodsDataReader, patchCount);
				while (methodsDataReader.Position < methodsData.Length - 1) {
					/*uint token =*/ methodsDataReader.ReadUInt32();
					int numDwords = methodsDataReader.ReadInt32();
					PatchDwords(peImage, ref methodsDataReader, numDwords / 2);
				}
			}
			else if (!hooksJitter || mode == 1) {
				// DNR 3.9.8.0, 4.0+

				PatchDwords(peImage, ref methodsDataReader, patchCount);
				bool oldCode = entryOldCode ?? !IsNewer45Decryption(encryptedResource.Method);
				bool isUsingOffset = !IsUsingRva(encryptedResource.Method);
				while (methodsDataReader.Position < methodsData.Length - 1) {
					uint rva = (uint) methodsDataReader.ReadInt32();
					int size;
					if (oldCode) {
						methodsDataReader.ReadInt32();	// token, unknown, or index
						size = methodsDataReader.ReadInt32();
					}
					else
						size = methodsDataReader.ReadInt32() * 4;

					var newData = methodsDataReader.ReadBytes(size);
					if (unpackedNativeFile && isUsingOffset)
						peImage.DotNetSafeWriteOffset(rva, newData);
					else
						peImage.DotNetSafeWrite(rva, newData);
				}
			}
			else {
				// DNR 4.0+ (jitter is hooked)

				var methodDef = peImage.Metadata.TablesStream.MethodTable;
				var rvaToIndex = new Dictionary<uint, int>((int)methodDef.Rows);
				uint offset = (uint)methodDef.StartOffset;
				for (int i = 0; i < methodDef.Rows; i++) {
					uint rva = peImage.OffsetReadUInt32(offset);
					offset += methodDef.RowSize;
					if (rva == 0)
						continue;

					if ((peImage.ReadByte(rva) & 3) == 2)
						rva++;
					else
						rva += (uint)(4 * (peImage.ReadByte(rva + 1) >> 4));
					rvaToIndex[rva] = i;
				}

				PatchDwords(peImage, ref methodsDataReader, patchCount);
				/*int count =*/ methodsDataReader.ReadInt32();
				dumpedMethods = new DumpedMethods();
				while (methodsDataReader.Position < methodsData.Length - 1) {
					uint rva = methodsDataReader.ReadUInt32();
					uint index = methodsDataReader.ReadUInt32();
					bool isNativeCode = index >= 0x70000000;
					int size = methodsDataReader.ReadInt32();
					var methodData = methodsDataReader.ReadBytes(size);

					if (!rvaToIndex.TryGetValue(rva, out int methodIndex)) {
						Logger.w("Could not find method having code RVA {0:X8}", rva);
						continue;
					}

					uint methodToken = 0x06000001 + (uint)methodIndex;

					if (isNativeCode) {
						totalEncryptedNativeMethods++;
						if (tokenToNativeCode != null)
							tokenToNativeCode[methodToken] = methodData;

						// Convert return true / false methods. The others are converted to
						// throw 0xDEADCODE.
						if (DeobUtils.IsCode(nativeLdci4, methodData)) {
							uint val = BitConverter.ToUInt32(methodData, 4);
							// ldc.i4 XXXXXXXXh / ret
							methodData = new byte[] { 0x20, 0, 0, 0, 0, 0x2A };
							methodData[1] = (byte)val;
							methodData[2] = (byte)(val >> 8);
							methodData[3] = (byte)(val >> 16);
							methodData[4] = (byte)(val >> 24);
						}
						else if (DeobUtils.IsCode(nativeLdci4_0, methodData)) {
							// ldc.i4.0 / ret
							methodData = new byte[] { 0x16, 0x2A };
						}
						else {
							tokenToNativeMethod[methodToken] = methodData;

							// ldc.i4 0xDEADCODE / conv.u4 / throw
							methodData = new byte[] { 0x20, 0xDE, 0xC0, 0xAD, 0xDE, 0x6D, 0x7A };
						}
					}

					var dm = new DumpedMethod();
					peImage.ReadMethodTableRowTo(dm, MDToken.ToRID(methodToken));
					dm.code = methodData;

					var codeReader = peImage.Reader;
					codeReader.Position = peImage.RvaToOffset(dm.mdRVA);
					var mbHeader = MethodBodyParser.ParseMethodBody(ref codeReader, out var code, out dm.extraSections);
					peImage.UpdateMethodHeaderInfo(dm, mbHeader);

					dumpedMethods.Add(dm);
				}
			}

			return true;
		}

		// Adapted from SychicBoy's NETReactorSlayer
		// Finds:
		// internal int obfuscatedname() => this.lAMWbJ7URR.ReadInt32();
		// ...and returns how often it's called with an ignored result in the initial parsing portion.
		private bool FindBinaryReaderMethod(ISimpleDeobfuscator simpleDeobfuscator, out int popCallsCount) {
			popCallsCount = 0;
			var decrypterMethodInsns = encryptedResource.Method.Body.Instructions;

			var calls = decrypterMethodInsns
				.Where(x => x.OpCode == OpCodes.Callvirt && x.Operand is MethodDef md && md.MethodSig.RetType.FullName == "System.Int32")
				.Select(x => x.Operand)
				.Cast<MethodDef>();
			foreach (var method in calls)
				try {
					simpleDeobfuscator.Deobfuscate(method);
					if (method.Body.Instructions.Count != 4)
						continue;

					if (!method.Body.Instructions[0].IsLdarg()
						|| method.Body.Instructions[1].OpCode != OpCodes.Ldfld
						|| method.Body.Instructions[2].OpCode.Code is not (Code.Callvirt or Code.Call)
						|| method.Body.Instructions[3].OpCode != OpCodes.Ret)
						continue;

					if (!method.Body.Instructions[2].Operand.ToString()!.Contains("System.Int32"))
						continue;
					Logger.v("Method encryption ReadInt32() method: {0}", Utils.RemoveNewlines(method));

					for (var i = 0; i < decrypterMethodInsns.Count - 3; i++)
						try {
							if (popCallsCount > 0 && decrypterMethodInsns[i].IsConditionalBranch())
								break; // we're mostly interested in the first bunch of reads
							if (!decrypterMethodInsns[i].IsLdloc()
								|| decrypterMethodInsns[i + 1].OpCode != OpCodes.Callvirt
								|| decrypterMethodInsns[i + 1].Operand is not MethodDef calledMethod
								|| decrypterMethodInsns[i + 2].OpCode != OpCodes.Pop)
								continue;

							if (MethodEqualityComparer.CompareDeclaringTypes.Equals(calledMethod, method))
								popCallsCount++;
						}
						catch {
							// ignored
						}

					return true;
				}
				catch {
					// ignored
				}

			return false;
		}

		// Returns true if, starting at patchesPos, skipping patchCount (rva,value) patches and then walking method
		// entries — (rva, index, size) when oldCode, else (rva, dwordCount) with dwordCount*4 bytes — consumes the
		// data exactly to its end (allowing one trailing byte, matching the parse loop's "Length - 1" bound).
		// Walks the jitter-hooked entry list: (rva, index, size) followed by size bytes, after an int32 count.
		static bool IsValidJitterEntryLayout(byte[] data, int patchesPos, int patchCount) {
			if (patchesPos < 0 || patchCount < 0)
				return false;
			long p = patchesPos + (long)patchCount * 8;
			int end = data.Length;
			if (p + 4 > end)
				return false;
			p += 4;			// the entry count
			int entries = 0;
			while (p < end - 1) {
				if (p + 12 > end)
					return false;
				uint rva = BitConverter.ToUInt32(data, (int)p);
				long size = BitConverter.ToInt32(data, (int)p + 8);
				if (rva == 0 || size < 0)
					return false;
				p += 12;
				if (p + size > end)
					return false;
				p += size;
				entries++;
			}
			return entries > 0;
		}

		// Newer builds encode the methods data header: each Int32 is XORed with a value derived from its
		// index and the ints are stored in a shuffled order, so none of the plain-header parses above can
		// read it. The runtime decodes it with a helper that takes its reader class (a wrapper around a
		// BinaryReader) and returns an object of Int32 fields, so find that helper by its shape and run it
		// on the data. That gives the header's length and values without knowing the encoding.
		//
		// Which value is the patch count is not known either, so it is checked: a candidate is accepted
		// only if it makes the rest of the data walk exactly to its end as an entry list, and only if no
		// other candidate does. The same goes for the entry layout (12-byte or 8-byte entry headers): the
		// IL patterns that pick it are build-specific too, so both are tried.
		bool TryRuntimeHeader(byte[] data, bool hooksJitter, out int headerEnd, out int patchCount, out int mode, out bool? oldCodeLayout) {
			headerEnd = patchCount = mode = 0;
			oldCodeLayout = null;
			var decrypter = encryptedResource.Method;
			if (decrypter?.Body == null)
				return false;
			var tried = new HashSet<MethodDef>();
			foreach (var instr in decrypter.Body.Instructions) {
				if (instr.OpCode.Code != Code.Call || instr.Operand is not MethodDef reader || !tried.Add(reader))
					continue;
				var readerCtor = GetReaderClassCtor(reader);
				if (readerCtor == null || !ReturnsInt32Record(reader))
					continue;
				var header = DispatchEvaluator.RunReader(module, readerCtor, reader, data, out long bytesRead);
				if (header == null || bytesRead <= 0 || bytesRead > data.Length)
					continue;

				int pos = (int)bytesRead;
				int found = 0;
				foreach (int candidate in header.Distinct()) {
					if (candidate < 0 || (long)pos + (long)candidate * 8 > data.Length)
						continue;
					foreach (bool oldCode in new[] { false, true }) {
						if (IsValidEntryLayout(data, pos, candidate, oldCode)) {
							found++;
							patchCount = candidate;
							mode = 1;
							oldCodeLayout = oldCode;
						}
					}
					if (hooksJitter && IsValidJitterEntryLayout(data, pos, candidate)) {
						found++;
						patchCount = candidate;
						mode = 0;
						oldCodeLayout = null;
					}
				}
				if (found == 1) {
					headerEnd = pos;
					Logger.v("Methods data header decoded by running {0}: {1} bytes, patchCount={2}, mode={3}, entry headers={4}",
						reader, pos, patchCount, mode, oldCodeLayout == null ? "jitter" : oldCodeLayout.Value ? "12 bytes" : "8 bytes");
					return true;
				}
				Logger.v("Methods data header read by {0} ({1} bytes: {2}) gives {3} valid layouts", reader, pos,
					string.Join(", ", header.Select(v => "0x" + v.ToString("X"))), found);
				oldCodeLayout = null;
			}
			return false;
		}

		// The runtime's reader class: a module class with a BinaryReader field and a constructor taking a
		// Stream. Returns that constructor if `method`'s only parameter is such a class.
		static MethodDef GetReaderClassCtor(MethodDef method) {
			if (!method.IsStatic || !method.HasBody || method.Parameters.Count != 1)
				return null;
			var type = method.Parameters[0].Type.TryGetTypeDef();
			if (type == null || type.IsValueType || type.Module != method.Module)
				return null;
			if (!type.Fields.Any(f => !f.IsStatic && f.FieldType.FullName == "System.IO.BinaryReader"))
				return null;
			return type.FindConstructors().FirstOrDefault(c => c.Parameters.Count == 2 && c.Parameters[1].Type.FullName == "System.IO.Stream");
		}

		static bool ReturnsInt32Record(MethodDef method) {
			var type = method.ReturnType.TryGetTypeDef();
			if (type == null || type.Module != method.Module)
				return false;
			var fields = type.Fields.Where(f => !f.IsStatic).ToList();
			return fields.Count >= 3 && fields.All(f => f.FieldType.ElementType == ElementType.I4);
		}

		// True if the header we parsed yields an entry list that consumes the data exactly, for whichever of
		// the three layouts is about to be used.
		bool MethodsDataLooksSane(byte[] data, int pos, int patchCount, int mode, bool hooksJitter, int tmp) {
			if (pos < 0 || pos > data.Length)
				return false;
			if (patchCount < 0 || (long)pos + (long)patchCount * 8 > data.Length)
				return false;
			if ((tmp & 0xFF000000) == 0x06000000)
				return true;			// old token+rva layout: bounds above are all we can cheaply check
			if (!hooksJitter || mode == 1)
				return IsValidEntryLayout(data, pos, patchCount, !IsNewer45Decryption(encryptedResource.Method));
			return IsValidJitterEntryLayout(data, pos, patchCount);
		}

		static bool IsValidEntryLayout(byte[] data, int patchesPos, int patchCount, bool oldCode) {
			if (patchesPos < 0 || patchCount < 0)
				return false;
			long p = patchesPos + (long)patchCount * 8;
			int end = data.Length;
			if (p > end)
				return false;
			int entries = 0;
			while (p < end - 1) {
				long hdr = oldCode ? 12 : 8;
				if (p + hdr > end)
					return false;
				uint rva = BitConverter.ToUInt32(data, (int)p);
				long size = oldCode ? BitConverter.ToInt32(data, (int)p + 8) : (long)BitConverter.ToUInt32(data, (int)p + 4) * 4;
				if (rva == 0 || size < 0)
					return false;
				p += hdr;
				if (p + size > end)
					return false;
				p += size;
				entries++;
			}
			return entries > 0;
		}

		// Finds how many leading Int32s precede (patchCount, mode) such that the rest parses as a valid entry
		// layout. Returns -1 if no candidate validates.
		static int FindValidHeaderInts(byte[] data, bool oldCode) {
			for (int n = 0; n <= 8; n++) {
				int pos = n * 4;
				if (pos + 8 > data.Length)
					break;
				int patchCount = BitConverter.ToInt32(data, pos);
				if (IsValidEntryLayout(data, pos + 8, patchCount, oldCode))
					return n;
			}
			return -1;
		}

		public static bool IsNewer45Decryption(MethodDef method) {
			if (method == null || method.Body == null)
				return false;

			var instrs = method.Body.Instructions;
			for (int i = 0; i < instrs.Count - 4; i++) {
				var ldci4 = instrs[i];
				if (!ldci4.IsLdcI4() || ldci4.GetLdcI4Value() != 4)
					continue;
				if (instrs[i + 1].OpCode.Code != Code.Mul)
					continue;
				ldci4 = instrs[i + 2];
				if (!ldci4.IsLdcI4() || ldci4.GetLdcI4Value() != 4)
					continue;
				if (instrs[i + 3].OpCode.Code != Code.Ldloca_S && instrs[i + 3].OpCode.Code != Code.Ldloca)
					continue;
				var call = instrs[i + 4];
				if (call.OpCode.Code != Code.Call)
					continue;

				return true;
			}
			return false;
		}

		public static bool IsUsingRva(MethodDef method) {
			if (method?.Body == null)
				return false;

			var instrs = method.Body.Instructions;
			for (int i = 0; i < instrs.Count; i++) {
				if (instrs[i].OpCode != OpCodes.Ldloca_S)
					continue;
				if (instrs[i + 1].OpCode != OpCodes.Ldsfld)
					continue;
				if (instrs[i + 2].OpCode != OpCodes.Ldloc_S)
					continue;
				if (instrs[i + 3].OpCode != OpCodes.Conv_I8)
					continue;
				if (instrs[i + 4].OpCode != OpCodes.Add)
					continue;
				if (instrs[i + 5].OpCode != OpCodes.Ldloc_S)
					continue;
				if (instrs[i + 6].OpCode != OpCodes.Conv_I8)
					continue;
				if (instrs[i + 7].OpCode != OpCodes.Sub)
					continue;
				if (instrs[i + 8].OpCode.Code != Code.Call)
					continue;

				return true;
			}
			return false;
		}

		static void PatchDwords(MyPEImage peImage, ref DataReader reader, int count) {
			for (int i = 0; i < count; i++) {
				uint rva = reader.ReadUInt32();
				uint data = reader.ReadUInt32();
				peImage.DotNetSafeWrite(rva, BitConverter.GetBytes(data));
			}
		}

		long GetXorKey() {
			var instructions = encryptedResource.Method.Body.Instructions;
			for (int i = 0; i < instructions.Count - 1; i++) {
				if (instructions[i].OpCode.Code != Code.Ldind_I8)
					continue;
				var ldci4 = instructions[i + 1];
				if (ldci4.IsLdcI4())
					return ldci4.GetLdcI4Value();
				if (ldci4.OpCode.Code == Code.Ldc_I8)
					return (long)ldci4.Operand;
			}
			return 0;
		}

		public void Reloaded() {
			foreach (var pair in tokenToNativeMethod) {
				int token = (int)pair.Key;
				var method = module.ResolveToken(token) as MethodDef;
				if (method == null)
					throw new ApplicationException($"Could not find method {token:X8}");
				methodToNativeMethod[method] = pair.Value;
			}
			tokenToNativeMethod = null;
		}

		public void PrepareEncryptNativeMethods(ModuleWriterBase moduleWriter) {
			if (methodToNativeMethod.Count == 0)
				return;

			validNativeMethods = new List<MethodDef>(methodToNativeMethod.Count);
			int len = 12;
			foreach (var kv in methodToNativeMethod) {
				if (kv.Key.DeclaringType == null)
					continue;	// Method was removed
				if (kv.Key.DeclaringType.Module != module)
					continue;	// method.DeclaringType was removed
				validNativeMethods.Add(kv.Key);
				len += 3 * 4 + kv.Value.Length;
			}
			if (validNativeMethods.Count == 0)
				return;

			len = (len & ~15) + 16;
			encryptedResource.SetNewResource(new byte[len]);
		}

		public void EncryptNativeMethods(ModuleWriterBase moduleWriter) {
			if (validNativeMethods == null || validNativeMethods.Count == 0)
				return;

			Logger.v("Encrypting native methods");

			var stream = new MemoryStream();
			var writer = new BinaryWriter(stream);
			writer.Write((uint)0);	// patch count
			writer.Write((uint)0);	// mode
			writer.Write(validNativeMethods.Count);

			int index = 0;
			foreach (var method in validNativeMethods) {
				var code = methodToNativeMethod[method];

				var mb = moduleWriter.Metadata.GetMethodBody(method);
				if (mb == null) {
					Logger.e("Could not find method body for method {0} ({1:X8})", method, method.MDToken.Raw);
					continue;
				}

				uint codeRva = (uint)mb.RVA;
				if (mb.IsTiny)
					codeRva++;
				else
					codeRva += (uint)(4 * (mb.Code[1] >> 4));

				Logger.v("Native method {0:X8}, code RVA {1:X8}", new MDToken(Table.Method, moduleWriter.Metadata.GetRid(method)).Raw, codeRva);

				writer.Write(codeRva);
				writer.Write(0x70000000 + index++);
				writer.Write(code.Length);
				writer.Write(code);
			}

			if (index != 0)
				Logger.n("Re-encrypted {0}/{1} native methods", index, totalEncryptedNativeMethods);

			var resourceChunk = moduleWriter.Metadata.GetChunk(encryptedResource.Resource);
			var resourceData = resourceChunk.CreateReader();

			var encrypted = stream.ToArray();
			XorEncrypt(encrypted);

			encrypted = encryptedResource.Encrypt(encrypted);
			if (encrypted.Length != resourceData.Length)
				Logger.e("Encrypted native methods array is not same size as original array");
			resourceChunk.SetData(ByteArrayDataReaderFactory.CreateReader(encrypted));
		}

		enum CompileMethodType {
			Unknown,
			V1,	// <= DNR 4.5.0.0 (2012-11-06 <= endDate < 2013-01-31)
			V2,	// >= DNR 4.5.0.0 (2012-11-06 < startDate <= 2013-01-31)
		}

		public static MethodDef FindDnrCompileMethod(TypeDef type) {
			foreach (var method in type.Methods) {
				if (!method.IsStatic || method.Body == null)
					continue;
				var sig = method.MethodSig;
				if (sig == null || sig.Params.Count != 6)
					continue;
				if (GetCompileMethodType(method) == CompileMethodType.Unknown)
					continue;
				return method;
			}
			return null;
		}

		static CompileMethodType GetCompileMethodType(MethodDef method) {
			if (DotNetUtils.IsMethod(method, "System.UInt32", "(System.UInt64&,System.IntPtr,System.IntPtr,System.UInt32,System.IntPtr&,System.UInt32&)"))
				return CompileMethodType.V1;
			if (DotNetUtils.IsMethod(method, "System.UInt32", "(System.IntPtr,System.IntPtr,System.IntPtr,System.UInt32,System.IntPtr,System.UInt32&)"))
				return CompileMethodType.V2;
			return CompileMethodType.Unknown;
		}
	}
}
