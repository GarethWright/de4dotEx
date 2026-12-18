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

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4.rvm {
	// Data model of the register-based .NET Reactor VM: every virtualized method is a list of
	// three-address instructions over a long register file, an object register file and by-ref slots.

	sealed class RvmInstr {
		public int Op;          // canonical opcode (0..255)
		public int A, B, C, D;  // destination / sources / extra operand (register index or plain int)
		public long Imm;

		public RvmInstr(int op, int a, int b, int c, int d, long imm) {
			Op = op; A = a; B = b; C = c; D = d; Imm = imm;
		}

		public override string ToString() => $"op={Op} a={A} b={B} c={C} d={D} imm={Imm:X}";
	}

	enum RvmClauseKind { Catch = 0, Filter = 1, Finally = 2, Fault = 3 }

	sealed class RvmClause {
		public int HandlerEnc;      // encrypted handler pc
		public int Kind;            // RvmClauseKind
		public int CatchKind;       // 0 DivideByZero, 1 Arithmetic, 2 System, 3 type from constants, 4 Overflow, 5 ArgumentOutOfRange, 6 any
		public int Salt1, Salt2;    // feed the handler pc decryption
		public int FilterEnc;
		public int ExceptionReg;    // object register receiving the exception, -1 if none
		public int TypeIndex;       // constants index of the catch type (CatchKind 3)
	}

	sealed class RvmProtectedRange {
		public int Start, Length, ClauseList;
		public int End => Start + Length;
	}

	sealed class RvmLeave {
		public int TargetEnc;
		public int[] Finallys;
	}

	sealed class RvmCallSite {
		public int StubIndex, Dest, ThisReg, Extra;
		public int[] Args;
	}

	sealed class RvmMethod {
		public int Id;
		public RvmInstr[] Code;
		public int LongRegs, LongArgs, ObjRegs, ByRefs;
		public int[] LongArgRegs, ObjArgRegs, ByRefSlots;
		public int[] ArgKinds;
		public int ReturnKind;
		public int[] LocalKinds;
		public int[][] SwitchTables;
		public RvmClause[][] ClauseLists = Array.Empty<RvmClause[]>();
		public RvmProtectedRange[] Ranges = Array.Empty<RvmProtectedRange>();
		public RvmLeave[] Leaves;
		public string[] Strings;
		public int[][] Table9, Table10, Table13, Table14, Table15;
		public RvmCallSite[] CallSites;
		public ulong TargetKey;
		public int TargetMask;
		public bool TargetsEncrypted;

		// Decrypts a branch target / handler pc. `salt` is normally the pc of the branching instruction.
		public int DecryptTarget(int value, int salt, int slot) {
			if (!TargetsEncrypted)
				return value;
			uint h = Rotl((uint)((int)((uint)TargetKey ^ Rotl((uint)(TargetKey >> 32), 11)) + salt * -1640531527) ^ (uint)((slot + 1) * -2048144789), (salt ^ slot) & 0x1F);
			return value ^ (int)((h ^ (h >> 16)) & (uint)TargetMask);
		}

		static uint Rotl(uint v, int n) {
			n &= 31;
			return (v << n) | (v >> ((32 - n) & 31));
		}
	}
}
