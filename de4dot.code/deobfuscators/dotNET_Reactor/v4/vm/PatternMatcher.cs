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
		numMatched += MatchTypedElementLoads(mapper);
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
			    .SelectMany(m => ArrayFieldsLoaded(m.Body.Instructions))!);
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

	// Typed element loads (`ldelem.u1` and friends) whose element type is a constant in the handler: pop
	// the index and the array, Array.GetValue, and wrap the result as `typeof(T)`, with T loaded from a
	// metadata token through a token helper and Type.GetTypeFromHandle. The token is resolved in the
	// module the helper belongs to; only primitive and reference element types are mapped, since ldelem
	// of a value type would need an operand the handler does not read.
	int MatchTypedElementLoads(HandlerMapper mapper) {
		int matched = 0;
		foreach (var entry in mapper.Handlers) {
			if (_opcodes.ContainsKey(entry.Key))
				continue;
			var instrs = entry.Value.Instructions;
			if (HandlerFacts.ReadsOperand(instrs) || HandlerFacts.Pops(instrs) != 2 || HandlerFacts.Pushes(instrs) != 1 ||
			    !HandlerFacts.Calls(instrs, "System.Array", "GetValue") ||
			    HandlerFacts.Calls(instrs, "System.Array", "SetValue") ||
			    HandlerFacts.Calls(instrs, "System.Type", "GetElementType"))
				continue;
			TypeSig? element = null;
			int types = 0;
			for (int i = 0; i + 2 < instrs.Count; i++) {
				if (!instrs[i].IsLdcI4() || instrs[i + 1].OpCode.Code != Code.Call || instrs[i + 1].Operand is not MethodDef helper ||
				    helper.MethodSig?.RetType.FullName != "System.RuntimeTypeHandle" ||
				    !(instrs[i + 2].Operand is IMethod g && g.FullName == "System.Type System.Type::GetTypeFromHandle(System.RuntimeTypeHandle)"))
					continue;
				types++;
				element = (helper.Module.ResolveToken(instrs[i].GetLdcI4Value()) as ITypeDefOrRef)?.ToTypeSig();
			}
			if (types != 1 || element == null)
				continue;
			OpCode? opcode = element.RemovePinnedAndModifiers().ElementType switch {
				ElementType.Boolean or ElementType.U1 => OpCodes.Ldelem_U1,
				ElementType.I1 => OpCodes.Ldelem_I1,
				ElementType.Char or ElementType.U2 => OpCodes.Ldelem_U2,
				ElementType.I2 => OpCodes.Ldelem_I2,
				ElementType.I4 => OpCodes.Ldelem_I4,
				ElementType.U4 => OpCodes.Ldelem_U4,
				ElementType.I8 or ElementType.U8 => OpCodes.Ldelem_I8,
				ElementType.R4 => OpCodes.Ldelem_R4,
				ElementType.R8 => OpCodes.Ldelem_R8,
				ElementType.I or ElementType.U => OpCodes.Ldelem_I,
				ElementType.Object or ElementType.String or ElementType.Class => OpCodes.Ldelem_Ref,
				_ => null,
			};
			if (opcode == null)
				continue;
			Logger.v($"Opcode match: {entry.Key} -> {opcode}");
			_opcodes[entry.Key] = new TypedElementLoad(opcode);
			matched++;
		}
		return matched;
	}

	// The interpreter array that the handler mapped to `opcode` indexes with its operand.
	FieldDef? ArrayReadBy(HandlerMapper mapper, Code opcode) {
		foreach (var entry in mapper.Handlers) {
			if (!_opcodes.TryGetValue(entry.Key, out var pattern) || pattern.Opcode.Code != opcode)
				continue;
			var field = ArrayFieldsLoaded(entry.Value.Instructions).FirstOrDefault();
			if (field != null)
				return field;
		}
		return null;
	}

	// The array fields the instructions index: the field loaded as the array operand of an ldelem or
	// stelem. Judged by the field's definition, which is an array - or `object`, as the interpreter's
	// arrays are declared until de4dot restores field types.
	static IEnumerable<FieldDef> ArrayFieldsLoaded(IList<Instruction> instrs) {
		for (int i = 0; i < instrs.Count; i++) {
			if (!instrs[i].OpCode.Name.StartsWith("ldelem") && !instrs[i].OpCode.Name.StartsWith("stelem"))
				continue;
			if (HandlerFacts.FirstOperandProducer(instrs, i) is not { OpCode.Code: Code.Ldfld, Operand: IField f } ||
			    f.ResolveFieldDef() is not { } def)
				continue;
			var type = def.FieldSig?.Type;
			if (type?.IsSZArray == true || type?.ElementType == ElementType.Object)
				yield return def;
		}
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
