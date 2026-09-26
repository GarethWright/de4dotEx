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

// Some code in this file is loosely based on https://github.com/void-stack/VMAttack / https://github.com/puff/EazyDevirt.

using System;
using System.Collections.Generic;
using dnlib.DotNet;
using System.Linq;
using dnlib.DotNet.Emit;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4.vm;

#nullable enable

internal class PatternMatcher
{
	private readonly List<IOpcodePattern> _opcodePatterns;

	private readonly Dictionary<int, IOpcodePattern> _opcodes;

	public PatternMatcher()
	{
		_opcodes = new Dictionary<int, IOpcodePattern>();
		_opcodePatterns = new List<IOpcodePattern>();
		foreach (var type in typeof(PatternMatcher).Assembly.GetTypes())
			if (!type.IsAbstract && typeof(IOpcodePattern).IsAssignableFrom(type))
				if (Activator.CreateInstance(type) is IOpcodePattern instance)
					_opcodePatterns.Add(instance);
	}

	public IOpcodePattern? GetOpcode(int vmOpcode) => _opcodes.TryGetValue(vmOpcode, out var res) ? res : null; // net48 compat

	public void MatchAll(HandlerMapper mapper) {
		int numMatched = 0;
		foreach (var entry in mapper.Handlers) {
			IOpcodePattern? chosen = null;
			bool conflicting = false;
			foreach (var pat in _opcodePatterns) {
				if (!Match(pat, entry.Value.Instructions))
					continue;
				// Several patterns may describe the same opcode (old and new handler shapes); patterns for
				// different opcodes matching one handler mean the handler is not understood, and taking
				// either would devirtualize to wrong code.
				if (chosen != null && chosen.Opcode != pat.Opcode)
					conflicting = true;
				chosen ??= pat;
			}
			if (chosen == null)
				continue;
			if (conflicting) {
				Logger.w($"DRVM: handler {entry.Key} matches patterns for more than one opcode; leaving it unmapped");
				continue;
			}
			Logger.v($"Opcode match: {entry.Key} -> {chosen.Opcode}");
			_opcodes[entry.Key] = chosen;
			numMatched++;
		}
		numMatched += MatchAddressOfLocalOrArgument(mapper);
		Logger.v($"Matched opcodes: {numMatched}");
		if (!Logger.Instance.IgnoresEvent(LoggerEvent.VeryVerbose)) {
			foreach (var entry in mapper.Handlers)
				Logger.vv("DRVM handler {0} = {1}", entry.Key, _opcodes.TryGetValue(entry.Key, out var p) ? p.Opcode.Name : "???");
		}
	}

	// `ldloca` and `ldarga` are the same handler shape - push a holder object built from the operand
	// and the interpreter - and differ only in which of the interpreter's arrays the holder refers to:
	// the one the `ldloc` handler reads, or the one the `ldarg` handler reads. That needs both of those
	// already mapped, so it is decided after the per-handler matching.
	int MatchAddressOfLocalOrArgument(HandlerMapper mapper) {
		var localsArray = ArrayReadBy(mapper, Code.Ldloc);
		var argsArray = ArrayReadBy(mapper, Code.Ldarg);
		if (localsArray == null || argsArray == null || localsArray == argsArray)
			return 0;
		int matched = 0;
		foreach (var entry in mapper.Handlers) {
			if (_opcodes.ContainsKey(entry.Key))
				continue;
			var instrs = entry.Value.Instructions;
			if (!HandlerFacts.ReadsOperand(instrs) || HandlerFacts.Pops(instrs) != 0 || HandlerFacts.Pushes(instrs) != 1 ||
			    HandlerFacts.CallsFramework(instrs))
				continue;
			// newobj Holder::.ctor(int32 slot, <interpreter>)
			var holder = instrs.Where(i => i.OpCode.Code == Code.Newobj && i.Operand is IMethod m &&
			                                 m.MethodSig is { Params.Count: 2 } sig && sig.Params[0].ElementType == ElementType.I4)
			                  .Select(i => ((IMethod)i.Operand).DeclaringType.ResolveTypeDef()).FirstOrDefault();
			if (holder == null)
				continue;
			var arrays = new HashSet<FieldDef>(holder.Methods.Where(m => m.HasBody)
			    .SelectMany(m => m.Body.Instructions)
			    .Where(i => i.OpCode.Code == Code.Ldfld && i.Operand is IField f && f.FieldSig?.Type.IsSZArray == true)
			    .Select(i => ((IField)i.Operand).ResolveFieldDef()).Where(f => f != null)!);
			bool refersToLocals = arrays.Contains(localsArray);
			bool refersToArgs = arrays.Contains(argsArray);
			if (refersToLocals == refersToArgs)
				continue;	// neither, or both: not understood
			var pattern = refersToLocals ? (IOpcodePattern)new LdlocaSemantic() : new LdargaSemantic();
			Logger.v($"Opcode match: {entry.Key} -> {pattern.Opcode}");
			_opcodes[entry.Key] = pattern;
			matched++;
		}
		return matched;
	}

	// The interpreter array that the handler mapped to `opcode` indexes with its operand.
	FieldDef? ArrayReadBy(HandlerMapper mapper, Code opcode) {
		foreach (var entry in mapper.Handlers) {
			if (!_opcodes.TryGetValue(entry.Key, out var pattern) || pattern.Opcode.Code != opcode)
				continue;
			var field = entry.Value.Instructions
			    .Where(i => i.OpCode.Code == Code.Ldfld && i.Operand is IField f && f.FieldSig?.Type.IsSZArray == true)
			    .Select(i => ((IField)i.Operand).ResolveFieldDef()).FirstOrDefault();
			if (field != null)
				return field;
		}
		return null;
	}

	public static bool Match(IPattern pattern, IList<Instruction> instructions) {
		var match = pattern.MatchAnywhere ? MatchAnywhere(pattern, instructions) : MatchesFromStart(pattern, instructions);
		return match && pattern.Verify(instructions);
	}

	private static bool MatchAnywhere(IPattern pattern, IList<Instruction> instructions)
	{
		var pat = pattern.Pattern;
		if (pat.Count > instructions.Count) return false;

		for (int i = 0; i < instructions.Count; i++) {
			var currentCount = 0;

			for (int j = i, k = 0; j < instructions.Count && k < pat.Count; j++, k++) {
				var instruction = instructions[j];
				if (instruction.OpCode != pat[k] && pat[k] != OpCodes.Nop && !CanInterchange(instruction, pat[k]))
					break;
				currentCount++;
			}

			if (currentCount == pat.Count)
				return true;
		}

		return false;
	}

	private static bool MatchesFromStart(IPattern pattern, IList<Instruction> instructions)
	{
		var pat = pattern.Pattern;
		if (pat.Count > instructions.Count) return false;

		for (int i = 0; i < pat.Count; i++) {
			if (pat[i] == OpCodes.Nop)
				continue;

			var instruction = instructions[i];
			if (instructions[i].OpCode != pat[i] && !CanInterchange(instruction, pat[i]))
				return false;
		}

		return true;
	}

	private static bool CanInterchange(Instruction ins, OpCode patOpCode)
	{
		var patIns = new Instruction(patOpCode);

		return (ins.IsLdloc() && patIns.IsLdloc())
			|| (ins.IsStloc() && patIns.IsStloc())
			|| (ins.IsConditionalBranch() && patOpCode.Name.Replace(".s", "") == ins.OpCode.Name.Replace(".s", ""))
			|| (ins.OpCode.Code is Code.Leave or Code.Leave_S && patOpCode.Code is Code.Leave or Code.Leave_S);
	}
}
