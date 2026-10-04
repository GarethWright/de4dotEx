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
using System.Linq;
using de4dot.blocks;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4.vm;

public class Devirtualizer {
	readonly ISimpleDeobfuscator _deobfuscator;
	readonly ModuleDefMD _module;
	TypeDef _vmType;
	EmbeddedResource _resource;

	public bool Detected => _vmType != null && _resource != null;
	public bool StreamHasPrependedByte { get; private set; }

	public bool CanRemoveType { get; private set; }
	public EmbeddedResource Resource => _resource;
	public TypeDef VMType => _vmType;

	public List<MethodDef> DevirtualizedMethods { get; } = new();

	public Devirtualizer(ISimpleDeobfuscator deobfuscator, ModuleDefMD module) {
		_deobfuscator = deobfuscator;
		_module = module;
	}

	public void Find() {
		_vmType = _module.Types.FirstOrDefault(type =>
			type.Methods.Any(method =>
				method.IsStatic
				&& method.HasGenericParameters
				&& method.Parameters.Count == 4
				&& method.Parameters[0].Type.FullName == "System.Int32"
				&& method.Parameters[3].Type.IsByRef
				&& method.ReturnType.FullName == "System.Object[]"));

		if (_vmType == null)
			return;

		MethodDef resourceMethod = null, parseMethod = null;
		foreach (var method in _vmType.Methods.Where(method =>
			         DotNetUtils.CallsMethod(method, "System.Void System.IO.BinaryReader::.ctor(System.IO.Stream)"))) {
			if (DotNetUtils.CallsMethod(method, "System.Void System.IO.MemoryStream::.ctor(System.Byte[])"))
				parseMethod = method;
			else
				resourceMethod = method;
		}

		if (resourceMethod == null || parseMethod == null)
			return;

		var strings = DotNetUtils.GetCodeStrings(resourceMethod);
		if (strings.Count == 0) {
			Logger.w("DRVM: No strings in resource method {0}", resourceMethod);
			return;
		}

		_resource = DotNetUtils.GetResource(_module, strings) as EmbeddedResource;

		var insns = parseMethod.Body.Instructions;
		for (int i = 0; i < insns.Count - 2; i++) {
			if (insns[i].IsLdcI4() && insns[i].GetLdcI4Value() == 0) {
				if (insns[i + 1].OpCode == OpCodes.Cgt_Un && insns[i + 2].OpCode == OpCodes.Stsfld) {
					StreamHasPrependedByte = true;
					break;
				}
			}
		}
	}

	/// <summary>
	/// Parses the VM resource and attempts to devirtualize all virtualized methods.
	/// </summary>
	/// <param name="outputFile">Output file; the VM report is written next to it.</param>
	/// <param name="alwaysReport">Write the VM report even when every handler in use was resolved.</param>
	public void Devirtualize(string outputFile = null, bool alwaysReport = false) {
		var parser = new ResourceParser(_resource.CreateReader(), StreamHasPrependedByte);
		var mapper = new HandlerMapper(_vmType, _deobfuscator);
		var vmMethods = Enumerable.Range(0, parser.MethodCount).Select(parser.GetMethod).ToList();
		var targets = vmMethods.Select(m => _module.ResolveMethod(new MDToken(m.Token).Rid)).ToList();

		// Each handler's opcode is inferred from what it does (HandlerAnalysis, HandlerInference). The
		// instruction-sequence patterns are kept as a second opinion: where both answer they must agree,
		// and a pattern alone is used but reported as unverified.
		var model = HandlerAnalysis.BuildModel(mapper.Handlers);
		model.Clean = method => {
			_deobfuscator.Deobfuscate(method);
			var copy = DotNetUtils.Clone(method);
			StateMachineUnflattener.Unflatten(copy);
			return copy;
		};
		var effects = mapper.Handlers.ToDictionary(e => e.Key, e => HandlerAnalysis.Describe(model, e.Key, e.Value));
		var context = HandlerInference.CreateContext(model, effects.Values);
		var matcher = new PatternMatcher();
		matcher.MatchAll(mapper);
		var decisions = new Dictionary<int, HandlerDecision>();
		foreach (var entry in mapper.Handlers)
			decisions[entry.Key] = Decide(HandlerInference.Candidates(effects[entry.Key], context), matcher.GetOpcode(entry.Key)?.Opcode);
		var usage = CollectUsage(mapper, vmMethods, targets, decisions);

		// A handler that several opcodes fit is settled by the code that uses it: the candidate with which
		// every method using it builds a valid body, if exactly one does. A handler that no rule fits gets
		// the opcodes of its stack shape and operand type as candidates, settled the same way.
		foreach (var entry in decisions.Where(d => d.Value.Opcode == null && d.Value.Candidates.Count == 0 && usage[d.Key].Count > 0)) {
			entry.Value.Candidates.AddRange(HandlerInference.ShapeCandidates(effects[entry.Key]));
			entry.Value.Notes.Add($"no rule fits; {entry.Value.Candidates.Count} opcode(s) fit its stack shape and operand type");
			entry.Value.ByShape = true;
		}
		foreach (var entry in decisions.Where(d => d.Value.Opcode == null && (d.Value.Candidates.Count > 1 || d.Value.ByShape && d.Value.Candidates.Count == 1) && usage[d.Key].Count > 0).ToList())
			Disambiguate(entry.Key, entry.Value, parser, vmMethods, targets, decisions);
		foreach (var entry in decisions.Where(d => d.Value.ByShape)) {
			if (entry.Value.Opcode != null) {
				entry.Value.Source = "stack shape, settled by usage (semantics not verified)";
				Logger.w("DRVM: VM opcode {0} has no matching rule; mapped to {1} by stack shape and usage alone (see the VM report)",
				         entry.Key, entry.Value.Opcode.Name);
			}
			else if (entry.Value.Candidates.Count == 1 && usage[entry.Key].Count > 0)
				entry.Value.Notes.Add("the only opcode of its shape, but not taken without a rule or a usage test that confirms it");
		}

		var emptyHandlers = VMMethodLowering.ClassifyEmptyHandlers(vmMethods, op => decisions[op].Opcode, _module);
		WriteReport(model, context, mapper, effects, decisions, usage, vmMethods.Count, outputFile, alwaysReport);

		for (int i = 0; i < parser.MethodCount; i++) {
			var vmMethod = parser.GetMethod(i);
			var target = targets[i];
			Logger.n("Devirtualizing method: {0} ({1:X8})", target, vmMethod.Token);
			var problem = Build(vmMethod, target, parser, op => decisions[op].Opcode, emptyHandlers, out var body);
			if (problem != null) {
				Logger.w("DRVM: not devirtualizing {0}: {1}", target, problem);
				continue;
			}
			target.Body = body;
			DevirtualizedMethods.Add(target);
		}

		CanRemoveType = DevirtualizedMethods.Count == parser.MethodCount;
	}

	static HandlerDecision Decide(List<OpCode> candidates, OpCode pattern) {
		var decision = new HandlerDecision();
		decision.Candidates.AddRange(candidates);
		var inferred = candidates.Count == 1 ? candidates[0] : null;
		if (inferred != null && pattern != null) {
			if (inferred == pattern) {
				decision.Opcode = inferred;
				decision.Source = "inferred, pattern agrees";
			}
			else
				decision.Problem = $"inferred {inferred.Name} but the instruction pattern says {pattern.Name}";
		}
		else if (inferred != null) {
			decision.Opcode = inferred;
			decision.Source = "inferred";
		}
		else if (pattern != null) {
			decision.Opcode = pattern;
			decision.Source = "pattern only (not verified by inference)";
			decision.Notes.Add(candidates.Count > 1 ? "inference is ambiguous: " + string.Join(", ", candidates.Select(c => c.Name)) : "inference found no opcode");
		}
		else
			decision.Problem = candidates.Count > 1 ? "ambiguous" : "not inferred";
		return decision;
	}

	void Disambiguate(int handler, HandlerDecision decision, ResourceParser parser, List<VMMethod> vmMethods, List<MethodDef> targets,
	                  Dictionary<int, HandlerDecision> decisions) {
		var users = Enumerable.Range(0, vmMethods.Count)
		                      .Where(i => vmMethods[i].Instructions.Any(ins => ins.VirtualOpcode == handler))
		                      .Where(i => vmMethods[i].Instructions.All(ins => ins.VirtualOpcode == handler || decisions[ins.VirtualOpcode].Opcode != null))
		                      .ToList();
		if (users.Count == 0) {
			decision.Notes.Add("ambiguous, and no method using it is otherwise resolved to test the candidates against");
			return;
		}
		var valid = new List<OpCode>();
		foreach (var candidate in decision.Candidates) {
			OpCode Map(int op) => op == handler ? candidate : decisions[op].Opcode;
			var empty = VMMethodLowering.ClassifyEmptyHandlers(vmMethods, Map, _module);
			// A candidate must build every using method, and the result must also type-check: candidates
			// of the same stack shape differ in the types they take and produce.
			var failures = users.Select(i => Build(parser.GetMethod(i), targets[i], parser, Map, empty, out var b) ?? TypeFlowCheck.Check(b, targets[i]))
			                    .Where(p => p != null).ToList();
			decision.Notes.Add($"candidate {candidate.Name}: " + (failures.Count == 0 ? $"valid in all {users.Count} method(s)" : $"invalid ({failures[0]})"));
			if (failures.Count == 0)
				valid.Add(candidate);
		}
		if (valid.Count == 1) {
			decision.Opcode = valid[0];
			decision.Source = "settled by usage";
			decision.Problem = null;
		}
	}

	// Lowers one virtualized method with the given opcode mapping and checks the result. Returns why it
	// cannot be used, or null with the body.
	string Build(VMMethod vmMethod, MethodDef target, ResourceParser parser, Func<int, OpCode> map, Dictionary<int, OpCode> emptyHandlers,
	             out CilBody body) {
		body = null;
		try {
			var unknown = vmMethod.Instructions.Select(ins => ins.VirtualOpcode).Where(op => map(op) == null).Distinct().ToList();
			if (unknown.Count > 0)
				return "unresolved VM opcode(s) " + string.Join(", ", unknown) + " (see the VM report)";
			foreach (var ins in vmMethod.Instructions)
				ins.Opcode = map(ins.VirtualOpcode);

			if (!Logger.Instance.IgnoresEvent(LoggerEvent.VeryVerbose)) {
				for (int index = 0; index < vmMethod.Instructions.Count; index++)
					Logger.vv("[{0}] {1}", index, vmMethod.Instructions[index]);
				foreach (var eh in vmMethod.ExceptionHandlers)
					Logger.vv("EH type {0}: try {1} - {2}, handler {3} - {4}", eh.HandlerType, eh.TryStart, eh.TryEnd, eh.HandlerStart, eh.HandlerEnd);
			}

			VMMethodLowering.ConcretizePrefixes(vmMethod, _module, emptyHandlers);
			vmMethod.ResolveTokens(_module);
			vmMethod.ResolveStrings(parser.Strings, _module);
			vmMethod.ConcretizeStelem(target);
			VMMethodLowering.InferStructLocals(vmMethod, target);
			VMMethodLowering.ConcretizeIndirect(vmMethod, target, _module);

			// Build the body and check it before it replaces anything: a wrong opcode mapping or operand
			// shows up as an operand of the wrong kind or an inconsistent stack, and the method is then left
			// virtualized instead of turned into invalid code.
			var built = GenCilBody(vmMethod, target.Parameters);
			var problem = CheckBody(built, target);
			if (problem == null)
				body = built;
			return problem;
		}
		catch (Exception ex) {
			return ex.Message;
		}
	}

	Dictionary<int, Usage> CollectUsage(HandlerMapper mapper, List<VMMethod> vmMethods, List<MethodDef> targets, Dictionary<int, HandlerDecision> decisions) {
		var usage = mapper.Handlers.Keys.ToDictionary(k => k, _ => new Usage());
		for (int m = 0; m < vmMethods.Count; m++) {
			var vmMethod = vmMethods[m];
			var name = targets[m]?.FullName ?? $"token {vmMethod.Token:X8}";
			string Describe(int i) {
				var ins = vmMethod.Instructions[i];
				var op = decisions.TryGetValue(ins.VirtualOpcode, out var d) && d.Opcode != null ? d.Opcode.Name : $"vm{ins.VirtualOpcode}";
				return ins.Operand == null ? op : $"{op} {DescribeOperand(ins.Operand)}";
			}
			for (int i = 0; i < vmMethod.Instructions.Count; i++)
				if (usage.TryGetValue(vmMethod.Instructions[i].VirtualOpcode, out var u))
					u.Add(vmMethod, i, name, Describe);
		}
		return usage;
	}

	// A VM operand for the report: a metadata token as the member it names.
	string DescribeOperand(object operand) {
		if (operand is int token && (uint)token >> 24 is >= 0x01 and <= 0x2B) {
			try {
				if (_module.ResolveToken(token) is IFullName member)
					return member.FullName;
			}
			catch {
			}
		}
		return operand is int n ? $"0x{n:X}" : operand.ToString();
	}

	void WriteReport(VmModel model, HandlerInference.Context context, HandlerMapper mapper, Dictionary<int, HandlerEffect> effects,
	                 Dictionary<int, HandlerDecision> decisions, Dictionary<int, Usage> usage, int methods, string outputFile, bool always) {
		var report = new VmReport();
		report.Model(model, mapper.Handlers.Count, methods);
		report.Line($"locals array: {context.LocalsArray?.Name}, arguments array: {context.ArgsArray?.Name}");
		report.Line("");
		int unresolvedInUse = 0;
		foreach (var entry in mapper.Handlers) {
			var decision = decisions[entry.Key];
			bool inUse = usage[entry.Key].Count > 0;
			bool problem = decision.Opcode == null || decision.Source.StartsWith("pattern only");
			if (decision.Opcode == null && inUse)
				unresolvedInUse++;
			report.Handler(entry.Key, entry.Value, effects[entry.Key], decision, usage[entry.Key], always || problem && inUse, model.Cleaned);
		}
		var counts = decisions.Values.GroupBy(d => d.Opcode == null ? "unresolved" : d.Source).OrderBy(g => g.Key)
		                     .Select(g => $"{g.Key}: {g.Count()}");
		report.Line("summary: " + string.Join(", ", counts));
		Logger.v("DRVM handlers: {0}", string.Join(", ", counts));
		if (unresolvedInUse > 0)
			Logger.w("DRVM: {0} VM opcode(s) used by virtualized methods could not be resolved", unresolvedInUse);
		if (!always && !report.HasProblems)
			return;
		var path = report.Write(outputFile);
		if (path != null)
			Logger.n("DRVM: handler report written to {0}", path);
	}

	// Returns why the body cannot be used, or null if it can. Every operand must be of the kind its
	// opcode requires, and the evaluation stack must be consistent on every path.
	static string CheckBody(CilBody body, MethodDef target) {
		foreach (var ins in body.Instructions) {
			bool ok = ins.OpCode.OperandType switch {
				OperandType.InlineNone => ins.Operand == null,
				OperandType.InlineBrTarget or OperandType.ShortInlineBrTarget => ins.Operand is Instruction,
				OperandType.InlineSwitch => ins.Operand is IList<Instruction>,
				OperandType.InlineVar or OperandType.ShortInlineVar => ins.Operand is Local or Parameter,
				OperandType.InlineField => ins.Operand is IField,
				OperandType.InlineMethod => ins.Operand is IMethod,
				OperandType.InlineType => ins.Operand is ITypeDefOrRef,
				OperandType.InlineTok => ins.Operand is ITypeDefOrRef or IField or IMethod,
				OperandType.InlineString => ins.Operand is string,
				OperandType.InlineI or OperandType.ShortInlineI => ins.Operand is int or sbyte or byte,
				OperandType.InlineI8 => ins.Operand is long,
				OperandType.InlineR => ins.Operand is double,
				OperandType.ShortInlineR => ins.Operand is float,
				_ => true,
			};
			if (!ok)
				return $"operand of {ins.OpCode} is {ins.Operand?.GetType().Name ?? "null"}";
		}
		if (!dnlib.DotNet.Writer.MaxStackCalculator.GetMaxStack(body.Instructions, body.ExceptionHandlers, out _))
			return "inconsistent evaluation stack";
		return null;
	}

	private CilBody GenCilBody(VMMethod method, ParameterList parameters) {
		// Map VM instructions to dnlib instructions 1:1 at first.
		var dnList = method.Instructions.Select(ins => new Instruction(ins.Opcode!, ins.Operand)).ToList();
		var dnLocals = method.Locals.Select((elemType, index) => new Local(method.LocalTypeOverrides.TryGetValue(index, out var exact)
			? exact : elemType.ToTypeSig(_module.CorLibTypes))).ToList();

		// Resolve operands that reference other instructions or locals.
		foreach (var ins in dnList) {
			if (ins.IsBr() || ins.IsConditionalBranch() || ins.IsLeave()) {
				ins.Operand = dnList[(int)ins.Operand];
			} else if (ins.OpCode == OpCodes.Switch) {
				ins.Operand = ((int[])ins.Operand).Select(index => dnList[index]).ToArray();
			} else if (ins.IsLdloc() || ins.IsStloc() || ins.OpCode.Code is Code.Ldloca or Code.Ldloca_S) {
				ins.Operand = dnLocals[(int)ins.Operand];
			} else if (ins.IsLdarg() || ins.IsStarg() || ins.OpCode.Code is Code.Ldarga or Code.Ldarga_S) {
				ins.Operand = parameters[(int)ins.Operand];
			}
		}

		// Resolve instructions and types in exception handlers.
		var dnEh = method.ExceptionHandlers.Select(eh => {
			var handler = new ExceptionHandler(eh.HandlerType) {
				TryStart = dnList[eh.TryStart],
				TryEnd = dnList[eh.TryEnd + 1],
				HandlerStart = dnList[eh.HandlerStart],
				HandlerEnd = dnList[eh.HandlerEnd + 1]
			};
			if (handler.HandlerType == ExceptionHandlerType.Filter)
				handler.FilterStart = dnList[eh.FilterStart];
			if (handler.HandlerType == ExceptionHandlerType.Catch)
				handler.CatchType = (ITypeDefOrRef)_module.ResolveToken(new MDToken(eh.CatchType));

			return handler;
		}).ToList();

		return new CilBody(true, dnList, dnEh, dnLocals);
	}
}
