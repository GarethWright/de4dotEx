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

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4.vm;

#nullable enable

// The VM diagnostics report: everything needed to extend handler inference for a build it does not
// fully understand, without re-running the sample. Written next to the output when a handler that the
// virtualized code uses is left unresolved, or always with --dr4-vm-report.
internal sealed class VmReport {
	readonly StringBuilder sb = new();

	public bool HasProblems { get; private set; }

	public void Model(VmModel model, int handlers, int methods) {
		sb.AppendLine("de4dotEx .NET Reactor VM report");
		sb.AppendLine($"handlers: {handlers}, virtualized methods: {methods}");
		sb.AppendLine($"model: {model}");
		sb.AppendLine();
	}

	public void Handler(int vmOpcode, VMHandler handler, HandlerEffect effect, HandlerDecision decision, Usage usage, bool detailed, Func<MethodDef, MethodDef>? clean = null) {
		if (decision.Problem != null && usage.Count > 0)
			HasProblems = true;
		sb.AppendLine($"#### handler {vmOpcode}: {decision}");
		sb.AppendLine($"  uses: {usage.Count} in {usage.Methods.Count} method(s); operands seen: {usage.OperandKinds}");
		sb.AppendLine($"  effect: {effect}");
		if (decision.Candidates.Count > 0)
			sb.AppendLine($"  candidates: {string.Join(", ", decision.Candidates.Select(c => c.Name))}");
		foreach (var note in decision.Notes.Concat(effect.Notes))
			sb.AppendLine($"  note: {note}");
		if (!detailed)
			return;
		foreach (var context in usage.Contexts.Take(5))
			sb.AppendLine($"  context: {context}");
		foreach (var method in usage.Methods.Take(5))
			sb.AppendLine($"  used in: {method}");
		sb.AppendLine("  handler IL:");
		foreach (var ins in handler.Instructions)
			sb.AppendLine("    " + ins);
		if (effect.ResultHelper != null)
			foreach (var impl in HandlerAnalysis.Implementations(effect.ResultHelper).Take(6)) {
				sb.AppendLine($"  helper {impl.FullName}:");
				foreach (var ins in (clean?.Invoke(impl) ?? impl).Body.Instructions.Where(i => i.OpCode.Code != Code.Nop))
					sb.AppendLine("    " + ins);
			}
	}

	public void Line(string text) => sb.AppendLine(text);

	public string? Write(string? outputFile) {
		if (string.IsNullOrEmpty(outputFile))
			return null;
		var path = outputFile + ".drvm.txt";
		try {
			File.WriteAllText(path, sb.ToString());
			return path;
		}
		catch (Exception ex) {
			Logger.w("DRVM: could not write the VM report to {0}: {1}", path, ex.Message);
			return null;
		}
	}
}

// How the virtualized code uses one VM opcode.
internal sealed class Usage {
	public int Count;
	public readonly List<string> Methods = new();
	public readonly List<string> Contexts = new();
	readonly HashSet<string> kinds = new();
	public string OperandKinds => kinds.Count == 0 ? "none" : string.Join(", ", kinds.OrderBy(k => k));

	public void Add(VMMethod method, int index, string methodName, Func<int, string> describe) {
		Count++;
		if (!Methods.Contains(methodName))
			Methods.Add(methodName);
		var operand = method.Instructions[index].Operand;
		kinds.Add(operand switch {
			null => "none",
			int token when (uint)token >> 24 is > 0 and < 0x80 => $"token(0x{(uint)token >> 24:X2})",
			_ => operand.GetType().Name,
		});
		if (Contexts.Count < 8) {
			var parts = new List<string>();
			for (int i = Math.Max(0, index - 2); i <= Math.Min(method.Instructions.Count - 1, index + 2); i++)
				parts.Add((i == index ? ">" : "") + describe(i));
			Contexts.Add(string.Join(" ; ", parts));
		}
	}
}
