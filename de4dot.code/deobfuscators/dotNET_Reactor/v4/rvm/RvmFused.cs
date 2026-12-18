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

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4.rvm {
	// Opcode 255 packs up to three integer operations into one instruction. Its behaviour is
	// described by a 64-bit descriptor, normally the immediate. When exactly one of the b/c operands
	// is negative, the descriptor is encoded in that operand (-desc-1) and the immediate is a constant.
	//
	// Descriptor layout:
	//   bits 0-1   form: 0 compare+branch, 1 ALU, 2 ALU with constant, 3 unary/compare combinations
	//   bit  2     64-bit operation
	//   bit  3     swap the operands of the 2nd operation
	//   bits 4-7   op1, bits 8-11 op2, bits 16-19 op3
	//   bits 12-13 operand permutation
	//   bit  14    form 3: binary/compare (instead of unary/binary)
	//   bit  15    branch target is encrypted
	//   bit  20    form 1: three operations / form 3: unary+binary+compare
	//   bit  21    swap the operands of the 3rd operation
	//   bits 22-23 4th operand selector (3 = extra register in bits 24-54)
	//   bit  55    form 1: (x op1 y) op3 (z op2 w)
	static class RvmFused {
		public static int Form(long d) => (int)d & 3;
		public static bool Wide(long d) => ((int)d & 4) != 0;
		public static bool Swap(long d) => ((int)d & 8) != 0;
		public static int Op1(long d) => ((int)d >> 4) & 0xF;
		public static int Op2(long d) => ((int)d >> 8) & 0xF;
		public static int Op3(long d) => (int)(d >> 16) & 0xF;
		public static int Perm(long d) => ((int)d >> 12) & 3;
		public static bool BinaryCompare(long d) => ((int)d & 0x4000) != 0;
		public static bool EncryptedTarget(long d) => ((int)d & 0x8000) != 0;
		public static bool Swap3(long d) => (d & 0x200000L) != 0;
		public static int FourthSelector(long d) => (int)((d & 0xC00000L) >> 22);
		public static int ExtraReg(long d) => (int)((d & 0x7FFFFFFF000000L) >> 24);
		public static long WithExtraReg(long d, int reg) => (d & ~0x7FFFFFFF000000L) | ((long)reg << 24);

		public static bool IsTwoOperandAlu(long d) => Form(d) == 1 && Op2(d) == 15;
		public static bool IsThreeOperationAlu(long d) => Form(d) == 1 && (d & 0x100000L) != 0;
		public static bool IsPairAlu(long d) => IsThreeOperationAlu(d) && (d & 0x80000000000000L) != 0;
		public static bool IsUnary(long d) => Form(d) == 3 && !BinaryCompare(d) && Op2(d) == 15;
		public static bool IsCompare(long d) => Form(d) == 3 && BinaryCompare(d) && Op1(d) == 15;
		public static bool IsUnaryBinaryCompare(long d) => Form(d) == 3 && (d & 0x100000L) != 0;
		public static bool HasExtraReg(long d) => IsValid(d) && IsThreeOperationAlu(d) && FourthSelector(d) == 3;

		public static bool IsValid(long d) {
			int perm = Perm(d);
			switch (Form(d)) {
			case 0: {
				long low = d & 0xFFFF;
				if ((d & 0x80000000L) == 0 || (d & -2147549184L) != 0 || (low & -45312L) != 0 || BinaryCompare(d) || Op1(d) >= 10 || Op2(d) != 0)
					return false;
				return perm <= 3;
			}
			case 1:
				if (!IsThreeOperationAlu(d)) {
					if ((ulong)d >> 16 != 0 || BinaryCompare(d) || EncryptedTarget(d) || Op1(d) >= 9 || (Op2(d) >= 9 && Op2(d) != 15))
						return false;
					return perm <= 3;
				}
				if ((d & -72057594037878784L) != 0 || BinaryCompare(d) || EncryptedTarget(d) || Op1(d) >= 9 || Op2(d) >= 9 || Op3(d) >= 9 ||
					FourthSelector(d) > 3 || (IsPairAlu(d) && (FourthSelector(d) != 3 || Swap3(d))) ||
					(FourthSelector(d) != 3 && (d & 0x7FFFFFFF000000L) != 0))
					return false;
				return perm <= 3;
			case 2:
				if ((d & 0xFFFF & -12540L) != 0 || Wide(d) || BinaryCompare(d) || EncryptedTarget(d) || Op1(d) >= 9)
					return false;
				return perm <= 2;
			default:
				if (!IsUnaryBinaryCompare(d)) {
					if ((ulong)d >> 16 != 0 || perm > 3 || EncryptedTarget(d))
						return false;
					if (BinaryCompare(d))
						return (Op1(d) < 9 || Op1(d) == 15) && Op2(d) < 10;
					if (Op1(d) >= 2)
						return false;
					return Op2(d) < 9 || Op2(d) == 15;
				}
				if ((d & -4145152L) != 0 || BinaryCompare(d) || EncryptedTarget(d) || Op1(d) >= 2 || Op2(d) >= 9 || Op3(d) >= 10)
					return false;
				return perm <= 3;
			}
		}

		// Constant form: exactly one of the c/d operands is negative and encodes a form-2 descriptor.
		// x, y, z are the b, c, d fields of the instruction.
		public static bool TryGetConstantForm(int x, int y, int z, out long desc) {
			desc = 0;
			if ((y < 0) == (z < 0))
				return false;
			desc = -(long)(y < 0 ? y : z) - 1;
			if (!IsValid(desc) || Form(desc) != 2)
				return false;
			return Perm(desc) switch {
				0 => z < 0 && y == 0,
				1 => z < 0 && x == 0,
				2 => y < 0 && x == 0,
				_ => false,
			};
		}

		public static bool IsCompareBranch(RvmInstr i) =>
			i.Op == 255 && !TryGetConstantForm(i.B, i.C, i.D, out _) && IsValid(i.Imm) && Form(i.Imm) == 0;

		// Operand selection helpers (operands are the b, c, d fields, or a, b, c for compare+branch).
		public static int Select1(int perm, int x, int y, int z) => perm switch { 0 => x, 1 => y, 2 => z, 3 => x, _ => -1 };
		public static int ConstantOperand(int perm, int x, int y, int z) => perm switch { 0 => x, 1 => y, 2 => z, _ => -1 };

		public static (int, int) Select2(int perm, int x, int y, int z) => perm switch {
			0 => (x, y), 1 => (y, z), 2 => (z, x), _ => (y, x),
		};

		public static (int, int) Select2UnaryBinary(int perm, int x, int y, int z) => perm switch {
			0 => (x, y), 1 => (y, x), 2 => (y, z), _ => (z, x),
		};

		public static (int, int, int) Select3(int perm, int x, int y, int z) => perm switch {
			0 => (x, y, z), 1 => (y, z, x), 2 => (z, x, y), _ => (y, x, z),
		};
	}
}
