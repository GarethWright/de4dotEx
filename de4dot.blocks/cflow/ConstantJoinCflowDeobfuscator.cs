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

using System.Collections.Generic;
using System.Diagnostics;
using dnlib.DotNet.Emit;

namespace de4dot.blocks.cflow {
	/// <summary>
	/// Folds opaque predicates whose constant is pushed in a different block than the one
	/// that branches on it, e.g.
	/// <code>
	///     ldloc x
	///     brtrue A
	///     ldc.i4.1        // pred 1
	/// J:  brtrue T        // join: the condition comes from the predecessors
	///     ...
	/// A:  ldc.i4.0        // pred 2
	///     br J
	/// </code>
	/// Each predecessor that pushes constants and then reaches a join block consisting only of
	/// side-effect free stack operations and a conditional branch gets a copy of the join
	/// block appended, but only if the branch can then be decided. The normal block cflow
	/// deobfuscator then folds the copy into an unconditional branch, so the predecessor
	/// jumps straight to the real target.
	/// </summary>
	public class ConstantJoinCflowDeobfuscator : BlockDeobfuscator, IBranchHandler {
		const int MaxJoinInstructions = 4;
		readonly InstructionEmulator instructionEmulator = new InstructionEmulator();
		readonly BranchEmulator branchEmulator;
		Block? join;
		bool canFold;

		public ConstantJoinCflowDeobfuscator() => branchEmulator = new BranchEmulator(instructionEmulator, this);

		protected override bool Deobfuscate(Block block) {
			if (block.Sources.Count == 0 || !IsJoinBlock(block))
				return false;

			bool modified = false;
			foreach (var source in new List<Block>(block.Sources)) {
				if (source == block || source.Parent != block.Parent)
					continue;
				if (!source.CanAppend(block))
					continue;
				if (!CanFold(source, block))
					continue;

				source.Append(block);
				modified = true;
			}
			return modified;
		}

		static bool IsJoinBlock(Block block) {
			var instrs = block.Instructions;
			if (instrs.Count > MaxJoinInstructions)
				return false;
			if (!block.LastInstr.IsConditionalBranch() && block.LastInstr.OpCode.Code != Code.Switch)
				return false;
			for (int i = 0; i < instrs.Count - 1; i++) {
				if (!IsPureStackInstruction(instrs[i]))
					return false;
			}
			return true;
		}

		static bool IsPureStackInstruction(Instr instr) {
			if (instr.IsLdcI4())
				return true;
			switch (instr.OpCode.Code) {
			case Code.Nop:
			case Code.Dup:
			case Code.Pop:
			case Code.Ceq:
			case Code.Cgt:
			case Code.Cgt_Un:
			case Code.Clt:
			case Code.Clt_Un:
			case Code.And:
			case Code.Or:
			case Code.Xor:
			case Code.Not:
			case Code.Neg:
			case Code.Add:
			case Code.Sub:
			case Code.Mul:
				return true;
			default:
				return false;
			}
		}

		// Emulate the constants the source pushes last, then the join block. Anything the join
		// block needs from further down the stack is unknown, so the branch can only be decided
		// if it depends on the source's constants alone.
		bool CanFold(Block source, Block join) {
			Debug.Assert(blocks != null);
			var instrs = source.Instructions;
			int end = instrs.Count;
			if (end > 0 && instrs[end - 1].IsBr())
				end--;
			int start = end;
			while (start > 0 && instrs[start - 1].IsLdcI4())
				start--;
			if (start == end)
				return false;

			instructionEmulator.Initialize(blocks, false);
			for (int i = start; i < end; i++)
				instructionEmulator.Emulate(instrs[i].Instruction);
			var joinInstrs = join.Instructions;
			for (int i = 0; i < joinInstrs.Count - 1; i++)
				instructionEmulator.Emulate(joinInstrs[i].Instruction);

			this.join = join;
			canFold = false;
			try {
				branchEmulator.Emulate(join.LastInstr.Instruction);
			}
			catch {
				return false;
			}
			return canFold;
		}

		void IBranchHandler.HandleNormal(int stackArgs, bool isTaken) => canFold = true;

		bool IBranchHandler.HandleSwitch(Int32Value switchIndex) {
			Debug.Assert(join != null);
			canFold = CflowUtils.GetSwitchTarget(join.Targets, join.FallThrough, switchIndex) != null;
			return canFold;
		}
	}
}
