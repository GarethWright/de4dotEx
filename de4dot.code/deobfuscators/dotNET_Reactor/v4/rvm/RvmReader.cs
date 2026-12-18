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
using System.IO.Compression;
using System.Text;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4.rvm {
	sealed class RvmFormatException : Exception {
		public RvmFormatException(string message) : base(message) { }
	}

	// Reads the method resource of the register-based VM.
	//
	// Layout: u64 seed, u16 flags (xor-masked with the seed), then the payload. The payload bytes are
	// scattered over interleaved stripes, then block-encrypted with a splitmix keystream; its last
	// 8 bytes are a checksum of the rest, which is raw Deflate data holding varint-encoded method
	// records. Every per-method/per-block key is derived from the seed and an ASCII tag.
	static class RvmReader {
		const ulong Prime1 = 0x9E3779B185EBCA87, Prime2 = 0xC2B2AE3D27D4EB4F, Prime3 = 0x165667B19E3779F9;
		const ulong Golden = 0x9E3779B97F4A7C15;
		const uint TagOpcodes = 0x4F504344;   // "OPCD"
		const uint TagSchema = 0x5343484D;    // "SCHM"
		const uint TagGlobal = 0x474C4F42;    // "GLOB"
		const uint TagLocal = 0x4C4F4341;     // "LOCA"
		const uint TagTargets = 0x43464754;   // "CFGT"
		const int FormatVersion = 55;

		// Register-operand kinds: 0 = plain value, 1 = by-ref slot, 2 = long register, 3 = object register.
		const int KindLong = 2, KindObject = 3, KindByRef = 1;

		// Operand kinds of slots a, b, c, d for opcodes 0..254 (opcode 255 and slot b of 17/254 are computed).
		const string KindsA = "031122230133123221322222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222232233220302233220202222232022222232210332230322223022032030232333320032300222223330223321230";
		const string KindsB = "000100012010310012322222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222233323333213132120233333322232313320312233333133322033223030323223232301123333332320333033000";
		const string KindsC = "000000030000220000022222022222222222222202222222222222222222220222022222222222222222222222222220200000000000000000000000000000000000000000000000000000000000000000022000220002230000200222202022212200200002220022300020002020203000020001300222220000222022000";
		const string KindsD = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000032000220000000000200202000022000200000000000002000000000030000000000000000220220000200022000";

		public static Dictionary<int, RvmMethod> Read(byte[] resource, ICollection<int> ids) {
			if (resource.Length < 10)
				throw new RvmFormatException("resource too small");
			ulong seed = BitConverter.ToUInt64(resource, 0);
			int flags = UnmaskFlags(BitConverter.ToUInt16(resource, 8), seed);
			if ((flags & 0x40) == 0)
				throw new RvmFormatException("unsupported payload layout");
			bool compact = (flags & 0x80) != 0;
			if ((flags & ~0xC0) != FormatVersion)
				throw new RvmFormatException($"unknown format version {flags & ~0xC0}");

			var payload = Unstripe(resource, 10, resource.Length - 10, seed);
			DecryptBlocks(payload, seed);
			if (payload.Length < 8)
				throw new RvmFormatException("payload too small");
			int dataLen = payload.Length - 8;
			if (Checksum(payload, dataLen, seed) != BitConverter.ToUInt64(payload, dataLen))
				throw new RvmFormatException("checksum mismatch (unknown key schedule)");

			byte[] data;
			using (var input = new MemoryStream(payload, 0, dataLen, false))
			using (var deflate = new DeflateStream(input, CompressionMode.Decompress))
			using (var output = new MemoryStream()) {
				deflate.CopyTo(output);
				data = output.ToArray();
			}

			var reader = new VarReader(data);
			int count = reader.Count();
			if (count != ids.Count)
				throw new RvmFormatException($"resource has {count} methods, registration has {ids.Count}");
			var result = new Dictionary<int, RvmMethod>();
			for (int i = 0; i < count; i++) {
				int id = reader.Int();
				result[id] = ReadMethod(reader, id, seed, compact);
			}
			return result;
		}

		static int UnmaskFlags(ushort raw, ulong seed) {
			uint x = (uint)((int)seed ^ (int)(seed >> 32));
			x ^= 0xA511E9B3;
			x ^= x >> 16;
			x *= 0x7FEB352D;
			x ^= x >> 15;
			return (ushort)(raw ^ x ^ (x >> 16));
		}

		// The payload was written stripe by stripe (6 interleaved stripes, some reversed).
		static byte[] Unstripe(byte[] src, int offset, int length, ulong seed) {
			const int stripes = 6, step = 5, start = 5, reversedMask = 57;
			var dst = new byte[length];
			int first = (start + (int)(Mix64(seed ^ 0x504859534C414E45) % stripes)) % stripes;
			int pos = offset;
			for (int i = 0; i < stripes; i++) {
				int stripe = (first + i * step) % stripes;
				int n = stripe >= length ? 0 : (length - stripe + stripes - 1) / stripes;
				bool reversed = (reversedMask & (1 << stripe)) != 0;
				for (int j = 0; j < n; j++) {
					int k = reversed ? n - 1 - j : j;
					dst[stripe + k * stripes] = src[pos++];
				}
			}
			if (pos != offset + length)
				throw new RvmFormatException("bad stripe layout");
			return dst;
		}

		static void DecryptBlocks(byte[] data, ulong seed) {
			var tmp = new byte[512];
			for (int pos = 0, block = 0; pos < data.Length; block++) {
				ulong key = Mix64(seed ^ (uint)block * Prime1 ^ (uint)pos * Prime2);
				int n = Math.Min(256 + (int)(key & 0xFF), data.Length - pos);
				int rotate = (int)((key >> 27) % (uint)n);
				int shift = (int)((key >> 11) & 7);
				if (shift == 0)
					shift = 5;
				ulong state = key ^ 0x589965CC75374CC3;
				ulong stream = 0;
				for (int i = 0; i < n; i++) {
					if ((i & 7) == 0) {
						state += Golden;
						stream = Mix64(state);
					}
					byte b = data[pos + (rotate + n - 1 - i) % n];
					tmp[i] = (byte)(((b >> shift) | (b << (8 - shift))) ^ (byte)(stream >> ((i & 7) * 8)));
				}
				Buffer.BlockCopy(tmp, 0, data, pos, n);
				pos += n;
			}
		}

		static ulong Checksum(byte[] data, int length, ulong seed) {
			ulong h = seed ^ 0xCBF29CE484222325 ^ (uint)length;
			for (int i = 0; i < length; i++) {
				h ^= data[i];
				h *= 0x100000001B3;
				h = (h << 9) | (h >> 55);
			}
			return Mix64(h ^ (ulong)(long)length * Golden);
		}

		static ulong Mix64(ulong x) {
			x ^= x >> 30;
			x *= 0xBF58476D1CE4E5B9;
			x ^= x >> 27;
			x *= 0x94D049BB133111EB;
			return x ^ (x >> 31);
		}

		static ulong DeriveKey(ulong seed, int a, int b, int kind, uint tag) =>
			Mix64(seed ^ (uint)a * Prime1 ^ (uint)b * Prime2 ^ (ulong)(long)kind * Prime3 ^ (((ulong)tag << 32) | tag));

		// Keyed permutation: element i of 0..n-1 moves to (m*i + c) mod n.
		static int[] Permutation(int n, ulong key) {
			var result = new int[n];
			if (n <= 1) {
				for (int i = 0; i < n; i++)
					result[i] = i;
				return result;
			}
			ulong x = key;
			x ^= x >> 33;
			x *= 0xFF51AFD7ED558CCD;
			x ^= x >> 33;
			x *= 0xC4CEB9FE1A85EC53;
			x ^= x >> 33;
			uint u = (uint)(x ^ (x >> 32));
			int m = (int)(u % (uint)n);
			if (m == 0)
				m = 1;
			while (Gcd(m, n) != 1) {
				if (++m == n)
					m = 1;
			}
			int c = (int)((u >> 16) % (uint)n);
			for (int i = 0; i < n; i++)
				result[(int)(((long)m * i + c) % n)] = i;
			return result;
		}

		static int Gcd(int a, int b) {
			while (b != 0) {
				int t = a % b;
				a = b;
				b = t;
			}
			return a;
		}

		static RvmMethod ReadMethod(VarReader r, int id, ulong seed, bool compact) {
			var m = new RvmMethod { Id = id };
			m.LongRegs = r.Count();
			m.LongArgs = r.Count();
			m.ObjRegs = r.Count();
			m.ByRefs = r.Count();
			m.LongArgRegs = r.IntList();
			m.ObjArgRegs = r.IntList();
			m.ByRefSlots = r.IntList();
			m.ArgKinds = r.ByteList();
			m.ReturnKind = r.Byte();
			m.LocalKinds = r.ByteList();

			int instrCount = r.Count();
			int blockCount = r.Count();
			if (instrCount != 0 && blockCount == 0)
				throw new RvmFormatException("method without blocks");
			m.Code = new RvmInstr[instrCount];
			int pc = 0;
			for (int block = 0; block < blockCount; block++) {
				int n = r.Count();
				if (n == 0 || n > instrCount - pc)
					throw new RvmFormatException("bad block size");
				ReadBlock(r, m, ref pc, n, id, block, seed);
			}
			if (pc != instrCount)
				throw new RvmFormatException("instruction count mismatch");

			m.SwitchTables = new int[r.Count()][];
			for (int i = 0; i < m.SwitchTables.Length; i++)
				m.SwitchTables[i] = r.IntList();

			int rangeCount = r.Count();
			if (rangeCount != 0) {
				m.ClauseLists = new RvmClause[r.Count()][];
				for (int i = 0; i < m.ClauseLists.Length; i++) {
					var list = new RvmClause[r.Count()];
					if (list.Length == 0)
						throw new RvmFormatException("empty clause list");
					for (int j = 0; j < list.Length; j++) {
						list[j] = new RvmClause {
							HandlerEnc = r.Int(), Kind = r.Byte(), CatchKind = r.Byte(), Salt1 = r.Int(), Salt2 = r.Int(),
							FilterEnc = r.Int(), ExceptionReg = r.Int(), TypeIndex = r.Int(),
						};
					}
					m.ClauseLists[i] = list;
				}
				m.Ranges = new RvmProtectedRange[rangeCount];
				int end = 0;
				for (int i = 0; i < rangeCount; i++) {
					int start = checked(end + r.Count());
					var range = new RvmProtectedRange { Start = start, Length = r.Count(), ClauseList = r.Count() };
					if (range.Length <= 0 || range.End > instrCount || (uint)range.ClauseList >= (uint)m.ClauseLists.Length)
						throw new RvmFormatException("bad protected range");
					m.Ranges[i] = range;
					end = range.End;
				}
			}

			m.Leaves = new RvmLeave[r.Count()];
			for (int i = 0; i < m.Leaves.Length; i++)
				m.Leaves[i] = new RvmLeave { TargetEnc = r.Int(), Finallys = r.IntList() };

			m.Strings = new string[r.Count()];
			for (int i = 0; i < m.Strings.Length; i++) {
				int tag = r.Byte();
				m.Strings[i] = tag switch {
					0 => null,
					1 => r.String(),
					_ => throw new RvmFormatException("bad string tag"),
				};
			}

			m.Table9 = new int[r.Count()][];
			for (int i = 0; i < m.Table9.Length; i++)
				m.Table9[i] = new[] { compact ? 0 : r.Int(), r.Byte(), r.Byte(), r.Byte() };

			m.Table10 = new int[r.Count()][];
			for (int i = 0; i < m.Table10.Length; i++) {
				int x0 = compact ? 0 : r.Int();
				int x1 = r.Byte(), x2 = r.Byte();
				int x3 = r.Int(), x4 = r.Int(), x5 = r.Int(), x6 = r.Int();
				int x7 = compact ? (x6 != 0 ? 1 : 0) : r.Int();
				int x8 = compact ? 0 : r.Int();
				m.Table10[i] = new[] { x0, x1, x2, x3, x4, x5, x6, x7, x8, r.Byte() };
			}

			m.CallSites = new RvmCallSite[r.Count()];
			for (int i = 0; i < m.CallSites.Length; i++)
				m.CallSites[i] = new RvmCallSite { StubIndex = r.Int(), Dest = r.Int(), ThisReg = r.Int(), Args = r.IntList(), Extra = r.Int() };

			m.Table13 = new int[r.Count()][];
			for (int i = 0; i < m.Table13.Length; i++)
				m.Table13[i] = new[] { compact ? 0 : r.Int(), r.Byte(), r.Byte() };
			m.Table14 = new int[r.Count()][];
			for (int i = 0; i < m.Table14.Length; i++)
				m.Table14[i] = new[] { compact ? 0 : r.Int(), r.Byte() };
			m.Table15 = new int[r.Count()][];
			for (int i = 0; i < m.Table15.Length; i++)
				m.Table15[i] = new[] { compact ? 0 : r.Int(), r.Byte() };

			m.TargetKey = DeriveKey(seed, id, 0, 0, TagTargets);
			int mask = Math.Max(0, instrCount - 1);
			mask |= mask >> 1; mask |= mask >> 2; mask |= mask >> 4; mask |= mask >> 8; mask |= mask >> 16;
			m.TargetMask = mask;
			foreach (var instr in m.Code) {
				if (instr.Op == 254 || (instr.Op == 255 && RvmFused.IsValid(instr.Imm) && RvmFused.Form(instr.Imm) == 0 && RvmFused.EncryptedTarget(instr.Imm))) {
					m.TargetsEncrypted = true;
					break;
				}
			}
			return m;
		}

		static void ReadBlock(VarReader r, RvmMethod m, ref int pc, int count, int id, int block, ulong seed) {
			var longRegs = ReadRegisterMap(r, m.LongRegs, id, block, KindLong, seed);
			var objRegs = ReadRegisterMap(r, m.ObjRegs, id, block, KindObject, seed);
			var byRefs = ReadRegisterMap(r, m.ByRefs, id, block, KindByRef, seed);
			var operands = new NibbleReader(r.Bytes(r.Count()));
			var opcodes = Permutation(255, DeriveKey(seed, id, block, 0, TagOpcodes));
			int schema = (int)(DeriveKey(seed, id, block, 0, TagSchema) & 3);

			for (int i = 0; i < count; i++) {
				int here = pc++;
				int x = r.Byte(), y = r.Byte();
				int opByte = (schema & 1) != 0 ? y : x;
				int mode = (schema & 1) != 0 ? x : y;
				int op;
				if (opByte != 255)
					op = opcodes[opByte];
				else {
					// Extended opcode page; this VM version has a single extended opcode.
					if (r.Byte() != 0)
						throw new RvmFormatException("bad extended opcode");
					op = 255;
				}
				if ((mode & 0xC0) != 0 || ((mode & 0x20) != 0 && (mode & 0x10) == 0))
					throw new RvmFormatException("bad operand mode");
				bool immFirst = (schema & 2) != 0;
				long imm = immFirst ? ReadImm(r, mode) : 0;
				int a = (mode & 1) != 0 ? r.Int() : 0;
				int b = (mode & 2) != 0 ? r.Int() : 0;
				int c = (mode & 4) != 0 ? r.Int() : 0;
				int d = (mode & 8) != 0 ? r.Int() : 0;
				if (!immFirst)
					imm = ReadImm(r, mode);

				var raw = new RvmInstr(op, a, b, c, d, imm);
				for (int slot = 0; slot < 5; slot++) {
					int kind = SlotKind(raw, slot);
					if (kind == 0)
						continue;
					var map = kind switch { KindLong => longRegs, KindObject => objRegs, KindByRef => byRefs, _ => null };
					int reg = map[operands.Read(map.Length)];
					switch (slot) {
					case 0: a = reg; break;
					case 1: b = reg; break;
					case 2: c = reg; break;
					case 3: d = reg; break;
					default: imm = RvmFused.WithExtraReg(imm, reg); break;
					}
				}
				// Relative operands
				if (op == 221 || op == 245)
					b = checked(b + here);
				if (op == 170 || op == 181 || op == 189 || op == 206 || op == 216 || op == 235)
					c = checked(c + here);
				m.Code[here] = new RvmInstr(op, a, b, c, d, imm);
			}
			operands.Finish();
		}

		static long ReadImm(VarReader r, int mode) {
			if ((mode & 0x10) == 0)
				return 0;
			if ((mode & 0x20) != 0)
				return r.Int64Raw();
			return r.Int64();
		}

		static int[] ReadRegisterMap(VarReader r, int size, int id, int block, int kind, ulong seed) {
			int header = r.Count();
			bool explicitList = (header & 1) != 0;
			if (!explicitList && header != 0)
				throw new RvmFormatException("bad register map header");
			int n = explicitList ? header >> 1 : size;
			if (n > size || (explicitList && n == 0))
				throw new RvmFormatException("bad register map size");
			var regs = new int[n];
			if (!explicitList) {
				for (int i = 0; i < n; i++)
					regs[i] = i;
			}
			else {
				var global = Permutation(size, DeriveKey(seed, id, block, kind, TagGlobal));
				var used = new bool[size];
				for (int i = 0; i < n; i++) {
					int index = r.Count();
					if ((uint)index >= (uint)size || used[global[index]])
						throw new RvmFormatException("bad register map entry");
					used[global[index]] = true;
					regs[i] = global[index];
				}
			}
			var local = Permutation(n, DeriveKey(seed, id, block, kind, TagLocal));
			var result = new int[n];
			for (int i = 0; i < n; i++)
				result[i] = regs[local[i]];
			return result;
		}

		// Kind of register held by an operand slot (0..3 = a..d, 4 = extra register in the immediate).
		internal static int SlotKind(RvmInstr instr, int slot) {
			int op = instr.Op;
			if (slot == 4)
				return op == 255 && RvmFused.HasExtraReg(instr.Imm) ? KindLong : 0;
			if (op == 255)
				return FusedSlotKind(instr, slot);
			if (slot == 1) {
				if (op == 17)
					return instr.Imm == 1 || instr.Imm == 8 ? KindObject : KindLong;
				if (op == 254) {
					return (instr.Imm & 7) switch {
						3 or 4 or 6 => KindObject,
						1 or 2 or 5 => KindLong,
						_ => 0,
					};
				}
			}
			var table = slot switch { 0 => KindsA, 1 => KindsB, 2 => KindsC, _ => KindsD };
			return table[op] - '0';
		}

		static int FusedSlotKind(RvmInstr instr, int slot) {
			bool IsIn(params int[] slots) => Array.IndexOf(slots, slot) >= 0;
			if (RvmFused.TryGetConstantForm(instr.B, instr.C, instr.D, out long cdesc)) {
				if (slot == 0)
					return KindLong;
				int p = RvmFused.Perm(cdesc);
				return slot == p + 1 ? KindLong : 0;
			}
			long d = instr.Imm;
			if (!RvmFused.IsValid(d))
				throw new RvmFormatException("bad fused descriptor");
			int perm = RvmFused.Perm(d);
			int form = RvmFused.Form(d);
			if (form == 0) {
				// compare+branch on two of a/b/c; d is the target
				bool r = perm switch { 3 => IsIn(0, 2), 2 => IsIn(1, 2), _ => IsIn(0, 1) };
				return r ? KindLong : 0;
			}
			if (slot == 0)
				return KindLong;
			if (RvmFused.IsTwoOperandAlu(d) || RvmFused.IsCompare(d)) {
				bool r = perm switch { 1 => IsIn(2, 3), 2 => IsIn(1, 3), _ => IsIn(1, 2) };
				return r ? KindLong : 0;
			}
			if (RvmFused.IsUnary(d)) {
				int s = perm switch { 1 => 2, 2 => 3, _ => 1 };
				return slot == s ? KindLong : 0;
			}
			if (form == 3 && !RvmFused.BinaryCompare(d) && !RvmFused.IsUnaryBinaryCompare(d)) {
				bool r = perm switch { 3 => IsIn(1, 3), 2 => IsIn(2, 3), _ => IsIn(1, 2) };
				return r ? KindLong : 0;
			}
			return KindLong;
		}

		sealed class VarReader {
			readonly byte[] data;
			int pos;

			public VarReader(byte[] data) => this.data = data;

			public int Byte() {
				if (pos >= data.Length)
					throw new RvmFormatException("unexpected end of data");
				return data[pos++];
			}

			public byte[] Bytes(int n) {
				if (n > data.Length - pos)
					throw new RvmFormatException("unexpected end of data");
				var result = new byte[n];
				Buffer.BlockCopy(data, pos, result, 0, n);
				pos += n;
				return result;
			}

			uint UInt32() {
				uint v = 0;
				for (int shift = 0; shift < 35; shift += 7) {
					int b = Byte();
					if (shift == 28 && (b & 0xF0) != 0)
						throw new RvmFormatException("bad varint");
					v |= (uint)(b & 0x7F) << shift;
					if ((b & 0x80) == 0)
						return v;
				}
				throw new RvmFormatException("bad varint");
			}

			ulong UInt64() {
				ulong v = 0;
				for (int shift = 0; shift < 70; shift += 7) {
					int b = Byte();
					if (shift == 63 && (b & 0xFE) != 0)
						throw new RvmFormatException("bad varint");
					v |= (ulong)(b & 0x7F) << shift;
					if ((b & 0x80) == 0)
						return v;
				}
				throw new RvmFormatException("bad varint");
			}

			public int Count() {
				uint v = UInt32();
				if (v > 0x1000000)
					throw new RvmFormatException("count too large");
				return (int)v;
			}

			public int Int() {
				uint v = UInt32();
				return (int)((v >> 1) ^ (0 - (v & 1)));
			}

			public long Int64() {
				ulong v = UInt64();
				return (long)((v >> 1) ^ (0 - (v & 1)));
			}

			public long Int64Raw() {
				long v = BitConverter.ToInt64(Bytes(8), 0);
				return v;
			}

			public int[] IntList() {
				var a = new int[Count()];
				for (int i = 0; i < a.Length; i++)
					a[i] = Int();
				return a;
			}

			public int[] ByteList() {
				var a = new int[Count()];
				for (int i = 0; i < a.Length; i++)
					a[i] = Byte();
				return a;
			}

			// BinaryReader.ReadString format: 7-bit encoded byte length + UTF-8.
			public string String() {
				int len = 0;
				for (int shift = 0; ; shift += 7) {
					if (shift >= 35)
						throw new RvmFormatException("bad string length");
					int b = Byte();
					len |= (b & 0x7F) << shift;
					if ((b & 0x80) == 0)
						break;
				}
				return Encoding.UTF8.GetString(Bytes(len));
			}
		}

		// Register operands are stored as indexes into the block's register maps: nibbles for small
		// maps, bytes for maps up to 256 entries, varints above that.
		sealed class NibbleReader {
			readonly byte[] data;
			int pos;
			int pending = -1;

			public NibbleReader(byte[] data) => this.data = data;

			public int Read(int n) {
				if (n <= 0)
					throw new RvmFormatException("operand of an empty register map");
				int v;
				if (n > 16) {
					DropPending();
					v = n > 256 ? (int)UInt32() : NextByte();
				}
				else if (pending < 0) {
					int b = NextByte();
					v = b & 0xF;
					pending = b >> 4;
				}
				else {
					v = pending;
					pending = -1;
				}
				if ((uint)v >= (uint)n)
					throw new RvmFormatException("register operand out of range");
				return v;
			}

			public void Finish() {
				DropPending();
				if (pos != data.Length)
					throw new RvmFormatException("unused operand data");
			}

			void DropPending() {
				if (pending > 0)
					throw new RvmFormatException("bad operand padding");
				pending = -1;
			}

			int NextByte() {
				if (pos >= data.Length)
					throw new RvmFormatException("operand data exhausted");
				return data[pos++];
			}

			uint UInt32() {
				uint v = 0;
				for (int shift = 0; shift < 35; shift += 7) {
					int b = NextByte();
					v |= (uint)(b & 0x7F) << shift;
					if ((b & 0x80) == 0)
						return v;
				}
				throw new RvmFormatException("bad varint");
			}
		}
	}
}
