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
	// Register conventions: every int32 result (signed or unsigned) is stored sign-extended in a
	// long register, u1/u2/char/bool values are zero-extended, and floating point values are stored
	// as the bits of a double (float values are widened first). Object values live in o[].
	sealed partial class RvmLifter {
		// Instructions after which execution never continues at the next pc.
		static readonly HashSet<int> flowEnders = new() { 172, 200, 213, 230, 231, 236, 245 };

		// Instructions that cannot throw: they may be moved across a try boundary.
		static readonly HashSet<int> nonThrowing = new() {
			0, 1, 4, 6, 8, 11, 14, 15, 18,
			19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 34, 35, 36, 39, 40, 41, 45, 49,
			50, 51, 53, 55, 61, 62, 63, 64, 65, 66, 68, 69, 71, 72, 73, 74, 75, 76, 78, 79, 80,
			81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96,
			97, 107, 109, 110, 111, 115, 119, 121, 124, 126, 127, 131, 133, 135, 136, 137, 140,
			143, 146, 147, 148, 150, 151, 154, 155, 158, 160,
			170, 181, 189, 210, 216, 221, 224, 255,
		};

		internal bool EndsFlow(int op) => flowEnders.Contains(op);

		internal bool CannotThrow(RvmInstr ins) {
			if (ins.Op == 254)
				return (ins.Imm & 7) <= 5;
			return nonThrowing.Contains(ins.Op);
		}

		internal int CheckPc(int pc) => (uint)pc < (uint)vm.Code.Length ? pc : throw new RvmLiftException($"branch target {pc} out of range");

		internal int[] PlainSwitchTable(long imm) {
			if (imm < 0 || imm >= vm.SwitchTables.Length)
				throw new RvmLiftException("bad switch table");
			return vm.SwitchTables[imm];
		}

		// ---- ALU tables ----
		enum AluKind { Binary, Compare, Raw, Unary }

		readonly struct Alu {
			public readonly AluKind Kind;
			public readonly int Code;
			public readonly OpCode Op;
			public Alu(AluKind kind, int code, OpCode op = null) { Kind = kind; Code = code; Op = op; }
		}

		static Alu Bin(int code) => new(AluKind.Binary, code);
		static Alu Cmp(int code) => new(AluKind.Compare, code);
		static Alu Raw(OpCode op) => new(AluKind.Raw, 0, op);
		static Alu Un(int code) => new(AluKind.Unary, code);

		// Binary codes: 0 add 1 sub 2 mul 3 and 4 or 5 xor 6 shl 7 shr 8 shr.un
		// Compare codes: 0 eq 1 ne 2 lt 3 lt.un 4 le 5 le.un 6 gt 7 gt.un 8 ge 9 ge.un
		static readonly Dictionary<int, Alu> int32Ops = new() {
			[19] = Bin(0), [20] = Bin(2), [21] = Bin(7), [22] = Cmp(8), [23] = Bin(6), [24] = Un(1), [25] = Bin(5),
			[26] = Cmp(6), [27] = Cmp(4), [28] = Cmp(2), [29] = Bin(3), [30] = Bin(1), [31] = Bin(8), [32] = Raw(OpCodes.Div),
			[33] = Raw(OpCodes.Rem_Un), [34] = Bin(4), [35] = Cmp(1), [36] = Cmp(7), [37] = Raw(OpCodes.Add_Ovf_Un),
			[38] = Raw(OpCodes.Sub_Ovf), [39] = Cmp(0), [40] = Un(0), [41] = Cmp(5), [42] = Raw(OpCodes.Rem),
			[43] = Raw(OpCodes.Add_Ovf), [44] = Raw(OpCodes.Sub_Ovf_Un), [45] = Cmp(3), [46] = Raw(OpCodes.Div_Un),
			[47] = Raw(OpCodes.Mul_Ovf), [48] = Raw(OpCodes.Mul_Ovf_Un), [49] = Cmp(9),
		};

		static readonly Dictionary<int, Alu> int64Ops = new() {
			[50] = Bin(0), [51] = Cmp(7), [52] = Raw(OpCodes.Sub_Ovf), [53] = Cmp(5), [54] = Raw(OpCodes.Add_Ovf_Un),
			[55] = Bin(2), [56] = Raw(OpCodes.Add_Ovf), [57] = Raw(OpCodes.Div_Un), [58] = Raw(OpCodes.Div),
			[59] = Raw(OpCodes.Mul_Ovf), [60] = Raw(OpCodes.Mul_Ovf_Un), [61] = Cmp(8), [62] = Un(1), [63] = Cmp(3),
			[64] = Cmp(6), [65] = Cmp(4), [66] = Un(0), [67] = Raw(OpCodes.Sub_Ovf_Un), [68] = Cmp(1), [69] = Bin(5),
			[70] = Raw(OpCodes.Rem), [71] = Bin(8), [72] = Bin(3), [73] = Bin(6), [74] = Cmp(0), [75] = Bin(7),
			[76] = Bin(1), [77] = Raw(OpCodes.Rem_Un), [78] = Cmp(2), [79] = Bin(4), [80] = Cmp(9),
		};

		static readonly Dictionary<int, OpCode> doubleOps = new() {
			[81] = OpCodes.Add, [84] = OpCodes.Sub, [89] = OpCodes.Div, [91] = OpCodes.Mul, [92] = OpCodes.Rem,
		};

		// Floating point comparisons: (opcode, negate)
		static readonly Dictionary<int, (OpCode op, bool negate)> doubleCompares = new() {
			[82] = (OpCodes.Clt, false),     // a < b
			[83] = (OpCodes.Ceq, false),     // a == b
			[85] = (OpCodes.Clt_Un, false),  // !(a >= b)
			[86] = (OpCodes.Cgt, false),     // a > b
			[87] = (OpCodes.Clt_Un, true),   // a >= b
			[88] = (OpCodes.Cgt_Un, true),   // a <= b
			[90] = (OpCodes.Ceq, true),      // a != b
			[93] = (OpCodes.Cgt_Un, false),  // !(a <= b)
			[94] = (OpCodes.Cgt, true),      // !(a > b)
			[96] = (OpCodes.Clt, true),      // !(a < b)
		};

		void EmitAlu(Alu alu, int a, int b, int c, bool wide) {
			Ld(b, wide);
			if (alu.Kind == AluKind.Unary) {
				Unary(alu.Code);
				StAlu(a, wide);
				return;
			}
			Ld(c, wide);
			switch (alu.Kind) {
			case AluKind.Binary: Binary(alu.Code, wide); StAlu(a, wide); break;
			case AluKind.Raw: Emit(alu.Op); StAlu(a, wide); break;
			case AluKind.Compare: Compare(alu.Code); StCompare(a); break;
			}
		}

		void LdD(int reg) {
			LdR(reg);
			Emit(OpCodes.Call, Int64BitsToDouble);
		}

		void StD(int reg) {
			Emit(OpCodes.Call, DoubleToInt64Bits);
			StR(reg);
		}

		// ---- conversions ----
		enum Src { I4, I8, R }
		enum Res { I4, U4Zero, I8, U8Small, R4, R8 }

		static readonly Dictionary<int, (Src src, OpCode[] ops, Res res)> conversions = new() {
			[97] = (Src.I8, new[] { OpCodes.Conv_I4 }, Res.I4),
			[98] = (Src.I4, new[] { OpCodes.Conv_Ovf_U1_Un }, Res.U8Small),
			[99] = (Src.I8, new[] { OpCodes.Conv_Ovf_U4 }, Res.I4),
			[100] = (Src.I8, new[] { OpCodes.Conv_Ovf_U4_Un }, Res.I4),
			[101] = (Src.I4, new[] { OpCodes.Conv_Ovf_I1_Un }, Res.I4),
			[102] = (Src.I4, new[] { OpCodes.Conv_Ovf_I2 }, Res.I4),
			[103] = (Src.R, new[] { OpCodes.Conv_Ovf_U1 }, Res.U8Small),
			[104] = (Src.R, new[] { OpCodes.Conv_Ovf_I1 }, Res.I4),
			[105] = (Src.I4, new[] { OpCodes.Conv_Ovf_U2_Un }, Res.U8Small),
			[106] = (Src.I8, new[] { OpCodes.Conv_Ovf_U1_Un }, Res.U8Small),
			[107] = (Src.I8, new[] { OpCodes.Conv_U4 }, Res.U4Zero),
			[108] = (Src.R, new[] { OpCodes.Conv_Ovf_U4 }, Res.I4),
			[109] = (Src.R, new[] { OpCodes.Conv_U8 }, Res.I8),
			[110] = (Src.R, new[] { OpCodes.Conv_I8 }, Res.I8),
			[112] = (Src.I4, new[] { OpCodes.Conv_Ovf_U8 }, Res.I8),
			[114] = (Src.I8, new[] { OpCodes.Conv_Ovf_I2_Un }, Res.I4),
			[115] = (Src.I4, new[] { OpCodes.Conv_R4 }, Res.R4),
			[116] = (Src.I8, new[] { OpCodes.Conv_Ovf_U8 }, Res.I8),
			[117] = (Src.I8, new[] { OpCodes.Conv_Ovf_I8_Un }, Res.I8),
			[119] = (Src.R, new[] { OpCodes.Conv_U4 }, Res.I4),
			[120] = (Src.I4, new[] { OpCodes.Conv_Ovf_U1 }, Res.U8Small),
			[121] = (Src.I4, new[] { OpCodes.Conv_R_Un }, Res.R8),
			[122] = (Src.I8, new[] { OpCodes.Conv_Ovf_U1 }, Res.U8Small),
			[123] = (Src.I4, new[] { OpCodes.Conv_Ovf_U2 }, Res.U8Small),
			[124] = (Src.I4, new OpCode[0], Res.I4),
			[125] = (Src.I4, new[] { OpCodes.Conv_Ovf_I4_Un }, Res.I4),
			[126] = (Src.I8, new OpCode[0], Res.I8),
			[128] = (Src.I8, new[] { OpCodes.Conv_Ovf_I1_Un }, Res.I4),
			[129] = (Src.R, new[] { OpCodes.Conv_Ovf_I2 }, Res.I4),
			[130] = (Src.I8, new[] { OpCodes.Conv_Ovf_I4_Un }, Res.I4),
			[131] = (Src.I8, new[] { OpCodes.Conv_U2 }, Res.U8Small),
			[132] = (Src.I4, new[] { OpCodes.Conv_Ovf_U4 }, Res.I4),
			[133] = (Src.I8, new[] { OpCodes.Conv_U1 }, Res.U8Small),
			[135] = (Src.I8, new[] { OpCodes.Conv_I1 }, Res.I4),
			[136] = (Src.I8, new[] { OpCodes.Conv_I2 }, Res.I4),
			[137] = (Src.I4, new[] { OpCodes.Conv_R_Un, OpCodes.Conv_R4 }, Res.R4),
			[138] = (Src.R, new[] { OpCodes.Conv_Ovf_I8 }, Res.I8),
			[139] = (Src.I8, new[] { OpCodes.Conv_Ovf_I1 }, Res.I4),
			[140] = (Src.R, new[] { OpCodes.Conv_I4 }, Res.I4),
			[141] = (Src.I8, new[] { OpCodes.Conv_Ovf_I4 }, Res.I4),
			[142] = (Src.I8, new[] { OpCodes.Conv_Ovf_U2_Un }, Res.U8Small),
			[143] = (Src.R, new[] { OpCodes.Conv_R4 }, Res.R4),
			[144] = (Src.I4, new[] { OpCodes.Conv_Ovf_I2_Un }, Res.I4),
			[145] = (Src.I4, new[] { OpCodes.Conv_Ovf_I1 }, Res.I4),
			[146] = (Src.I8, new[] { OpCodes.Conv_R4 }, Res.R4),
			[148] = (Src.I8, new[] { OpCodes.Conv_R_Un, OpCodes.Conv_R4 }, Res.R4),
			[152] = (Src.I8, new[] { OpCodes.Conv_Ovf_U2 }, Res.U8Small),
			[153] = (Src.R, new[] { OpCodes.Conv_Ovf_U2 }, Res.U8Small),
			[155] = (Src.I8, new[] { OpCodes.Conv_R_Un }, Res.R8),
			[156] = (Src.R, new[] { OpCodes.Conv_Ovf_I4 }, Res.I4),
			[157] = (Src.R, new[] { OpCodes.Conv_Ovf_U8 }, Res.I8),
			[158] = (Src.I8, new[] { OpCodes.Conv_R8 }, Res.R8),
			[159] = (Src.I8, new[] { OpCodes.Conv_Ovf_I2 }, Res.I4),
			[160] = (Src.I4, new[] { OpCodes.Conv_R8 }, Res.R8),
			[162] = (Src.R, new[] { OpCodes.Ckfinite }, Res.R8),
		};

		// Opcodes whose handlers are identical to another one.
		static readonly Dictionary<int, int> aliases = new() {
			[111] = 107, [113] = 99, [127] = 97, [134] = 130, [147] = 126, [149] = 141, [150] = 97, [151] = 97,
			[154] = 107, [161] = 100, [202] = 167, [243] = 167, [4] = 15,
		};

		void PushSource(Src src, int reg) {
			LdR(reg);
			if (src == Src.I4)
				Emit(OpCodes.Conv_I4);
			else if (src == Src.R)
				Emit(OpCodes.Call, Int64BitsToDouble);
		}

		void StoreResult(Res res, int a) {
			switch (res) {
			case Res.I4: Emit(OpCodes.Conv_I8); break;
			case Res.U4Zero: case Res.U8Small: Emit(OpCodes.Conv_U8); break;
			case Res.I8: break;
			case Res.R4: Emit(OpCodes.Conv_R8); Emit(OpCodes.Call, DoubleToInt64Bits); break;
			case Res.R8: Emit(OpCodes.Conv_R8); Emit(OpCodes.Call, DoubleToInt64Bits); break;
			}
			StR(a);
		}

		// Spec-driven conversion: target = spec & 0xF, source = (spec >> 4) & 3, 0x40 checked, 0x80 unsigned source.
		void EmitGenericConversion(int a, int b, int spec) {
			int target = spec & 0xF, srcKind = (spec >> 4) & 3;
			bool ovf = (spec & 0x40) != 0, un = (spec & 0x80) != 0;
			Src src = srcKind switch { 0 => Src.I4, 1 => Src.R, 2 => Src.I8, _ => throw new RvmLiftException("conversion source " + srcKind) };
			if (src == Src.R)
				un = false;
			PushSource(src, b);
			Res res;
			if (target == 5 || target == 9) {
				if (ovf)
					throw new RvmLiftException("checked floating point conversion");
				if (src != Src.R)
					Emit(un ? OpCodes.Conv_R_Un : OpCodes.Conv_R8);
				if (target == 9)
					Emit(OpCodes.Conv_R4);
				res = target == 9 ? Res.R4 : Res.R8;
			}
			else {
				(OpCode plain, OpCode chk, OpCode chkUn, Res r) = target switch {
					0 => (OpCodes.Conv_I1, OpCodes.Conv_Ovf_I1, OpCodes.Conv_Ovf_I1_Un, Res.I4),
					1 => (OpCodes.Conv_I2, OpCodes.Conv_Ovf_I2, OpCodes.Conv_Ovf_I2_Un, Res.I4),
					2 => (OpCodes.Conv_I8, OpCodes.Conv_Ovf_I8, OpCodes.Conv_Ovf_I8_Un, Res.I8),
					3 => (OpCodes.Conv_U8, OpCodes.Conv_Ovf_U8, OpCodes.Conv_Ovf_U8_Un, Res.I8),
					4 => (OpCodes.Conv_U4, OpCodes.Conv_Ovf_U4, OpCodes.Conv_Ovf_U4_Un, Res.I4),
					6 => (OpCodes.Conv_I4, OpCodes.Conv_Ovf_I4, OpCodes.Conv_Ovf_I4_Un, Res.I4),
					7 => (OpCodes.Conv_U1, OpCodes.Conv_Ovf_U1, OpCodes.Conv_Ovf_U1_Un, Res.U8Small),
					8 => (OpCodes.Conv_U2, OpCodes.Conv_Ovf_U2, OpCodes.Conv_Ovf_U2_Un, Res.U8Small),
					_ => throw new RvmLiftException("conversion target " + target),
				};
				Emit(ovf ? (un ? chkUn : chk) : plain);
				res = r;
			}
			StoreResult(res, a);
		}

		// ---- element kinds (0 I1, 1 object, 2 I8, 3 native int, 4 char, 5 I2, 6 U8, 7 U4, 8 value type,
		//      9 R4, 10 native uint, 11 I4, 12 bool, 13 R8, 14 U2, 15 U1) ----
		(TypeSig type, OpCode ldelem, OpCode stelem, OpCode ldind, OpCode stind) ElementKind(int kind) => kind switch {
			0 => (cor.SByte, OpCodes.Ldelem_I1, OpCodes.Stelem_I1, OpCodes.Ldind_I1, OpCodes.Stind_I1),
			2 => (cor.Int64, OpCodes.Ldelem_I8, OpCodes.Stelem_I8, OpCodes.Ldind_I8, OpCodes.Stind_I8),
			3 => (cor.IntPtr, OpCodes.Ldelem_I, OpCodes.Stelem_I, OpCodes.Ldind_I, OpCodes.Stind_I),
			4 => (cor.Char, OpCodes.Ldelem_U2, OpCodes.Stelem_I2, OpCodes.Ldind_U2, OpCodes.Stind_I2),
			5 => (cor.Int16, OpCodes.Ldelem_I2, OpCodes.Stelem_I2, OpCodes.Ldind_I2, OpCodes.Stind_I2),
			6 => (cor.UInt64, OpCodes.Ldelem_I8, OpCodes.Stelem_I8, OpCodes.Ldind_I8, OpCodes.Stind_I8),
			7 => (cor.UInt32, OpCodes.Ldelem_U4, OpCodes.Stelem_I4, OpCodes.Ldind_I4, OpCodes.Stind_I4),
			9 => (cor.Single, OpCodes.Ldelem_R4, OpCodes.Stelem_R4, OpCodes.Ldind_R4, OpCodes.Stind_R4),
			10 => (cor.UIntPtr, OpCodes.Ldelem_I, OpCodes.Stelem_I, OpCodes.Ldind_I, OpCodes.Stind_I),
			11 => (cor.Int32, OpCodes.Ldelem_I4, OpCodes.Stelem_I4, OpCodes.Ldind_I4, OpCodes.Stind_I4),
			12 => (cor.Boolean, OpCodes.Ldelem_U1, OpCodes.Stelem_I1, OpCodes.Ldind_U1, OpCodes.Stind_I1),
			13 => (cor.Double, OpCodes.Ldelem_R8, OpCodes.Stelem_R8, OpCodes.Ldind_R8, OpCodes.Stind_R8),
			14 => (cor.UInt16, OpCodes.Ldelem_U2, OpCodes.Stelem_I2, OpCodes.Ldind_U2, OpCodes.Stind_I2),
			15 => (cor.Byte, OpCodes.Ldelem_U1, OpCodes.Stelem_I1, OpCodes.Ldind_U1, OpCodes.Stind_I1),
			_ => throw new RvmLiftException("element kind " + kind),
		};

		// Value of element kind `kind` on the stack -> long register representation.
		void ElementToLong(int kind) {
			switch (kind) {
			case 2: case 6: break;
			case 0: case 3: case 5: case 7: case 11: Emit(OpCodes.Conv_I8); break;
			case 9: Emit(OpCodes.Conv_R8); Emit(OpCodes.Call, DoubleToInt64Bits); break;
			case 13: Emit(OpCodes.Call, DoubleToInt64Bits); break;
			default: Emit(OpCodes.Conv_U8); break;
			}
		}

		// long on the stack -> the long representation of that value truncated to the element kind.
		void NormalizeLong(int kind) {
			switch (kind) {
			case 0: Emit(OpCodes.Conv_I1); Emit(OpCodes.Conv_I8); break;
			case 15: Emit(OpCodes.Conv_U1); Emit(OpCodes.Conv_U8); break;
			case 5: Emit(OpCodes.Conv_I2); Emit(OpCodes.Conv_I8); break;
			case 4: case 14: Emit(OpCodes.Conv_U2); Emit(OpCodes.Conv_U8); break;
			case 7: case 11: Emit(OpCodes.Conv_I4); Emit(OpCodes.Conv_I8); break;
			case 12: Emit(OpCodes.Conv_U1); Emit(OpCodes.Ldc_I4_0); Emit(OpCodes.Cgt_Un); Emit(OpCodes.Conv_U8); break;
			case 9:
				Emit(OpCodes.Call, Int64BitsToDouble);
				Emit(OpCodes.Conv_R4);
				Emit(OpCodes.Conv_R8);
				Emit(OpCodes.Call, DoubleToInt64Bits);
				break;
			}
		}

		// Pushes r[reg] as a value of element kind `kind` (for stelem/stind).
		void PushElement(int kind, int reg) {
			LdR(reg);
			switch (kind) {
			case 2: case 6: break;
			case 3: Emit(OpCodes.Conv_I); break;
			case 10: Emit(OpCodes.Conv_U); break;
			case 9: Emit(OpCodes.Call, Int64BitsToDouble); Emit(OpCodes.Conv_R4); break;
			case 13: Emit(OpCodes.Call, Int64BitsToDouble); break;
			case 12: Emit(OpCodes.Conv_U1); Emit(OpCodes.Ldc_I4_0); Emit(OpCodes.Cgt_Un); break;
			default: Emit(OpCodes.Conv_I4); break;
			}
		}

		ITypeDefOrRef ArrayType(TypeSig element) => new TypeSpecUser(new SZArraySig(element));

		void LdArray(int reg, int kind) {
			LdO(reg);
			Emit(OpCodes.Castclass, ArrayType(ElementKind(kind).type));
		}

		void LdIndexChecked(int reg) {
			LdR(reg);
			Emit(OpCodes.Conv_Ovf_I4);
		}

		void EmitArrayLoad(int a, int b, int c, int kind) {
			var k = ElementKind(kind);
			LdArray(b, kind);
			LdI4(c);
			Emit(k.ldelem);
			ElementToLong(kind);
			StR(a);
		}

		void EmitArrayStore(int a, int b, int c, int d, int kind) {
			var k = ElementKind(kind);
			LdArray(b, kind);
			LdI4(c);
			PushElement(kind, d);
			Emit(k.stelem);
			LdR(d);
			NormalizeLong(kind);
			StR(a);
		}

		void EmitNewArray(int a, int b, TypeSig element) {
			LdIndexChecked(b);
			Emit(OpCodes.Newarr, element.ToTypeDefOrRef());
			StO(a);
		}

		static readonly Dictionary<int, int> typedLoads = new() {
			[184] = 2, [186] = 4, [192] = 14, [194] = 9, [198] = 5, [203] = 11, [204] = 0, [214] = 6,
			[222] = 12, [229] = 13, [239] = 15, [247] = 7,
		};
		static readonly Dictionary<int, int> typedStores = new() {
			[164] = 4, [168] = 9, [169] = 7, [185] = 14, [190] = 11, [195] = 12, [209] = 6, [237] = 5,
			[238] = 0, [241] = 15, [246] = 13, [250] = 2,
		};
		static readonly Dictionary<int, int> typedNewArrays = new() {
			[166] = 2, [171] = 13, [176] = 11, [187] = 7, [201] = 14, [212] = 9, [217] = 12, [223] = 6,
			[225] = 4, [226] = 5, [228] = 15, [244] = 0,
		};

		// ---- stubs ----
		MethodDef StubOf(RvmArrayValue table, long imm, int argc) {
			var m = Stub(Table(table), imm);
			if (m.MethodSig.Params.Count != argc || m.MethodSig.HasThis)
				throw new RvmLiftException($"stub {m.Name} has an unexpected signature");
			return m;
		}

		void StoreStubLong(MethodDef m, int a) {
			switch (m.MethodSig.RetType.RemovePinnedAndModifiers().ElementType) {
			case ElementType.I8: case ElementType.U8: break;
			case ElementType.I4: case ElementType.I2: case ElementType.I1: Emit(OpCodes.Conv_I8); break;
			case ElementType.U4: Emit(OpCodes.Conv_I8); break;
			case ElementType.U2: case ElementType.U1: case ElementType.Char: case ElementType.Boolean: Emit(OpCodes.Conv_U8); break;
			default: throw new RvmLiftException($"stub {m.Name} does not return an integer");
			}
			StR(a);
		}

		void StoreStubObject(MethodDef m, int a) {
			var rt = m.MethodSig.RetType.RemovePinnedAndModifiers();
			if (rt.ElementType == ElementType.Void)
				throw new RvmLiftException($"stub {m.Name} returns nothing");
			if (rt.IsValueType || rt.IsGenericParameter)
				Emit(OpCodes.Box, rt.ToTypeDefOrRef());
			StO(a);
		}

		void EmitInstr(int pc, RvmInstr ins) {
			int op = aliases.TryGetValue(ins.Op, out var alias) ? alias : ins.Op;
			int a = ins.A, b = ins.B, c = ins.C, d = ins.D;
			long imm = ins.Imm;

			if (int32Ops.TryGetValue(op, out var alu32)) {
				EmitAlu(alu32, a, b, c, false);
				return;
			}
			if (int64Ops.TryGetValue(op, out var alu64)) {
				EmitAlu(alu64, a, b, c, true);
				return;
			}
			if (doubleOps.TryGetValue(op, out var dop)) {
				LdD(b);
				LdD(c);
				Emit(dop);
				StD(a);
				return;
			}
			if (doubleCompares.TryGetValue(op, out var dcmp)) {
				LdD(b);
				LdD(c);
				Emit(dcmp.op);
				if (dcmp.negate) {
					Emit(OpCodes.Ldc_I4_0);
					Emit(OpCodes.Ceq);
				}
				StCompare(a);
				return;
			}
			if (conversions.TryGetValue(op, out var conv)) {
				PushSource(conv.src, b);
				foreach (var x in conv.ops)
					Emit(x);
				StoreResult(conv.res, a);
				return;
			}
			if (typedLoads.TryGetValue(op, out int lk)) {
				EmitArrayLoad(a, b, c, lk);
				return;
			}
			if (typedStores.TryGetValue(op, out int sk)) {
				EmitArrayStore(a, b, c, d, sk);
				return;
			}
			if (typedNewArrays.TryGetValue(op, out int nk)) {
				EmitNewArray(a, b, ElementKind(nk).type);
				return;
			}

			switch (op) {
			case 0: Emit(OpCodes.Nop); break;
			case 1: // o[a] = string literal
				if (imm < 0 || imm >= vm.Strings.Length)
					throw new RvmLiftException("bad string index");
				if (vm.Strings[imm] == null)
					Emit(OpCodes.Ldnull);
				else
					Emit(OpCodes.Ldstr, vm.Strings[imm]);
				StO(a);
				break;
			case 6: Emit(OpCodes.Ldc_I8, (long)(int)imm); StR(a); break;
			case 8: LdR(b); StR(a); break;
			case 11: Emit(OpCodes.Ldnull); StO(a); break;
			case 14: {
				var consts = Table(reg.Constants);
				if (imm < 0 || imm >= consts.Length)
					throw new RvmLiftException("bad constant index");
				EmitConst(consts[imm]);
				StO(a);
				break;
			}
			case 15: Emit(OpCodes.Ldc_I8, imm); StR(a); break;
			case 18: LdO(b); StO(a); break;
			case 95: // 0.0 - x
				Emit(OpCodes.Ldc_R8, 0.0);
				LdD(b);
				Emit(OpCodes.Sub);
				StD(a);
				break;
			case 107: LdR(b); Emit(OpCodes.Conv_U4); Emit(OpCodes.Conv_U8); StR(a); break;
			case 118: EmitGenericConversion(a, b, (int)imm); break;

			// branches with plain targets
			case 170: LdO(b); Jump(OpCodes.Brfalse, pc, CheckPc(c)); break;
			case 181: LdO(b); Jump(OpCodes.Brtrue, pc, CheckPc(c)); break;
			case 189: LdI4(b); Jump(OpCodes.Brtrue, pc, CheckPc(c)); break;
			case 216: LdI4(b); Jump(OpCodes.Brfalse, pc, CheckPc(c)); break;
			case 221: Jump(OpCodes.Br, pc, CheckPc(b)); break;
			case 206:
			case 235: {
				var table = PlainSwitchTable(imm);
				var targets = Array.ConvertAll(table, t => SwitchTarget(pc, CheckPc(t)));
				if (op == 235)
					LdI4(b);
				else
					EmitEnumToInt32(b);
				il.Add(Instruction.Create(OpCodes.Switch, targets));
				Jump(OpCodes.Br, pc, CheckPc(c));
				break;
			}
			case 179: Jump(OpCodes.Br, pc, flow.LeaveTarget(pc, checked((int)imm))); break;
			case 245: Emit(OpCodes.Endfinally); break;
			case 254: EmitBranch(pc, ins); break;
			case 255: EmitFused(pc, ins); break;

			// returns / throw
			case 213:
				if (target.MethodSig.RetType.ElementType != ElementType.Void)
					throw new RvmLiftException("void return in a non-void method");
				EmitReturn(pc, null);
				break;
			case 230: EmitReturnLong(pc, b); break;
			case 236: EmitReturnObject(pc, b); break;
			case 231: LdO(b); Emit(OpCodes.Castclass, CorType("System", "Exception")); Emit(OpCodes.Throw); break;

			// arrays
			case 173: EmitArrayLoad(a, b, c, (int)imm); break;
			case 183: EmitArrayStore(a, b, c, d, (int)imm); break;
			case 182:
				LdO(b);
				Emit(OpCodes.Castclass, CorType("System", "Array"));
				Emit(OpCodes.Callvirt, CorMethod("System", "Array", "get_LongLength", true, cor.Int64));
				StR(a);
				break;
			case 205:
				LdO(b);
				Emit(OpCodes.Castclass, CorType("System", "Array"));
				LdIndexChecked(c);
				Emit(OpCodes.Callvirt, CorMethod("System", "Array", "GetValue", true, cor.Object, cor.Int32));
				StO(a);
				break;
			case 220:
				LdO(b);
				Emit(OpCodes.Castclass, CorType("System", "Array"));
				LdO(d);
				LdIndexChecked(c);
				Emit(OpCodes.Callvirt, CorMethod("System", "Array", "SetValue", true, cor.Void, cor.Object, cor.Int32));
				LdO(d);
				StO(a);
				break;

			// object comparisons
			case 210: LdO(b); LdO(c); Emit(OpCodes.Ceq); Emit(OpCodes.Ldc_I4_0); Emit(OpCodes.Ceq); StCompare(a); break;
			case 224: LdO(b); LdO(c); Emit(OpCodes.Ceq); StCompare(a); break;

			// unmanaged memory
			case 178: {
				var k = ElementKind((int)imm);
				LdR(b);
				Emit(OpCodes.Conv_I);
				Emit(k.ldind);
				ElementToLong((int)imm);
				StR(a);
				break;
			}
			case 188: {
				var k = ElementKind((int)imm);
				LdR(b);
				Emit(OpCodes.Conv_I);
				PushElement((int)imm, c);
				Emit(k.stind);
				LdR(c);
				NormalizeLong((int)imm);
				StR(a);
				break;
			}
			case 180:
				LdR(b); Emit(OpCodes.Conv_I);
				LdR(c); Emit(OpCodes.Conv_U1);
				LdR(d); Emit(OpCodes.Conv_Ovf_U4);
				Emit(OpCodes.Initblk);
				LdR(b); StR(a);
				break;
			case 191:
				LdR(b); Emit(OpCodes.Conv_I);
				LdR(c); Emit(OpCodes.Conv_I);
				LdR(d); Emit(OpCodes.Conv_Ovf_U4);
				Emit(OpCodes.Cpblk);
				LdR(b); StR(a);
				break;

			// calls
			case 219: EmitCall(checked((int)imm)); break;

			// field accessor stubs
			case 165: { var m = StubOf(reg.Stubs, imm, 1); EmitStubCall(m, ArgO(b)); StoreStubLong(m, a); break; }
			case 175: { var m = StubOf(reg.Stubs, imm, 2); EmitStubCall(m, ArgO(b), ArgO(c)); PopStubResult(m); LdO(c); StO(a); break; }
			case 197: { var m = StubOf(reg.Stubs, imm, 1); EmitStubCall(m, ArgR(b)); PopStubResult(m); LdR(b); StR(a); break; }
			case 218: { var m = StubOf(reg.Stubs, imm, 2); EmitStubCall(m, ArgO(b), ArgR(c)); PopStubResult(m); LdR(c); StR(a); break; }
			case 227: { var m = StubOf(reg.Stubs, imm, 1); EmitStubCall(m, ArgO(b)); StoreStubObject(m, a); break; }
			case 249: { var m = StubOf(reg.Stubs, imm, 1); EmitStubCall(m, ArgO(b)); PopStubResult(m); LdO(b); StO(a); break; }
			case 252: { var m = StubOf(reg.Stubs, imm, 0); EmitStubCall(m); StoreStubLong(m, a); break; }
			case 253: { var m = StubOf(reg.Stubs, imm, 0); EmitStubCall(m); StoreStubObject(m, a); break; }

			// type operation stubs (cast, isinst, box, unbox, sizeof, newobj, ...)
			case 5: { var m = StubOf(reg.ObjectStubs, imm, 0); EmitStubCall(m); StoreStubLong(m, a); break; }
			case 167: { var m = StubOf(reg.ObjectStubs, imm, 1); EmitStubCall(m, ArgO(b)); StoreStubObject(m, a); break; }
			case 215: { var m = StubOf(reg.ObjectStubs, imm, 1); EmitStubCall(m, ArgO(b)); StoreStubLong(m, a); break; }
			case 232: { var m = StubOf(reg.ObjectStubs, imm, 0); EmitStubCall(m); StoreStubObject(m, a); break; }
			case 242: { var m = StubOf(reg.ObjectStubs, imm, 1); EmitStubCall(m, ArgR(b)); StoreStubObject(m, a); break; }

			// typed array stubs
			case 163: { var m = StubOf(reg.MoreStubs, imm, 3); EmitStubCall(m, ArgO(b), ArgI4(c), ArgO(d)); PopStubResult(m); LdO(d); StO(a); break; }
			case 196: { var m = StubOf(reg.MoreStubs, imm, 1); EmitStubCall(m, ArgIndex(b)); StoreStubObject(m, a); break; }
			case 208: { var m = StubOf(reg.MoreStubs, imm, 2); EmitStubCall(m, ArgO(b), ArgIndex(c)); StoreStubLong(m, a); break; }
			case 240: { var m = StubOf(reg.MoreStubs, imm, 3); EmitStubCall(m, ArgO(b), ArgIndex(c), ArgR(d)); PopStubResult(m); LdR(d); StR(a); break; }
			case 248: { var m = StubOf(reg.MoreStubs, imm, 2); EmitStubCall(m, ArgO(b), ArgI4(c)); StoreStubObject(m, a); break; }

			// managed references (ref locals, out arguments, field/element addresses)
			case 2: case 3: case 7: case 9: case 10: case 12: case 13: case 16: case 17:
			case 174: case 177: case 193: case 199: case 207: case 233: case 234: case 251:
				throw new RvmLiftException($"managed reference opcode {op} is not supported");
			case 200:
				throw new RvmLiftException("exception filters are not supported");
			case 211:
				throw new RvmLiftException("localloc is not supported");
			default:
				throw new RvmLiftException($"opcode {op} is not supported");
			}
		}

		void EmitEnumToInt32(int reg) {
			LdO(reg);
			Emit(OpCodes.Call, CorMethod("System", "Convert", "ToInt32", false, cor.Int32, cor.Object));
		}
	}
}
