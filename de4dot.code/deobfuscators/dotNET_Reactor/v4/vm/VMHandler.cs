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
using System.Linq;
using dnlib.DotNet.Emit;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4.vm;

/**
 * Represents a sequence of instructions that implement a virtual opcode.
 */
internal readonly struct VMHandler {
	public IList<Instruction> Instructions { get; }

	// The same instructions as basic blocks with their successors, entry block first, for analyses that
	// need to follow paths (HandlerAnalysis). Empty when the handler was built without them.
	public IReadOnlyList<HandlerBlock> Blocks { get; }

	public VMHandler(IList<Instruction> instructions) : this(instructions, new List<HandlerBlock>()) { }

	public VMHandler(IList<Instruction> instructions, IReadOnlyList<HandlerBlock> blocks) {
		Instructions = instructions;
		Blocks = blocks;
	}

	public override string ToString() =>
		Instructions.Count > 0
			? "public override IList<OpCode> Pattern => new List<OpCode>\n{\n" + string.Join(",\n", Instructions.Select(x => $"OpCodes.{x.OpCode.Code}")) + "\n};"
			: "None";
}

internal sealed class HandlerBlock {
	public List<Instruction> Instructions { get; } = new();
	// Index of the block reached by falling through (for a conditional branch: when it is not taken),
	// and of the blocks reached by branching (for a conditional branch: the one taken), -1 if outside.
	public int FallThrough { get; set; } = -1;
	public List<int> Targets { get; } = new();
	public IEnumerable<int> Successors => (FallThrough >= 0 ? new[] { FallThrough } : new int[0]).Concat(Targets.Where(t => t >= 0));
}
