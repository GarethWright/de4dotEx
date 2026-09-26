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

using System.Collections.Generic;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4 {
	// Undoes .NET Reactor's accumulator-driven control-flow flattening.
	//
	// The flattened method keeps an accumulator local A and a state local S. Every block ends by
	// updating both from A - `ldloc A; ldc.i4 c; add; stloc S` and `ldloc A; ldc.i4 c; add; stloc A` -
	// and then reaching a dispatcher, `ldloc S; switch [...]`, which picks the next block. Blocks may
	// also reset A outright with `ldc.i4 c; stloc A`. de4dot's switch cflow resolves a state local that
	// its predecessors set to a constant, but not one computed from a second local, so this form
	// survives it intact.
	//
	// A and S are only ever written by these idioms, so their values can be computed exactly by
	// following real control flow from the method entry. Every edge into a dispatcher then carries a
	// known state and so has a known destination, and it is pointed straight there.
	//
	// Everything is done in place: only branch operands change, and the bookkeeping instructions become
	// nops (one of them becomes the branch where a block used to fall into a dispatcher). Nothing is
	// added, removed or moved, so exception handler ranges and every other reference into the body stay
	// valid - the VM interpreter this is needed for has six handlers.
	//
	// All or nothing: unless every reachable edge into a dispatcher resolves to exactly one destination
	// within the same exception-handling region, the method is left exactly as it was.
	static class StateMachineUnflattener {
		const int MAX_VISITS = 2000000;

		// A recognised bookkeeping sequence: `ldc; stloc X` (length 2) or `ldloc A; ldc; op; stloc X`
		// (length 4).
		sealed class Idiom {
			public int Length;
			public Local Source;	// null for a plain constant store
			public int Constant;
			public Code Op;
			public Local Target;
		}

		// The known value of each bookkeeping local along one path. Absent means unknown.
		sealed class State {
			public readonly Dictionary<Local, int> Values;
			public State(Dictionary<Local, int> values) => Values = values;
			public State Clone() => new State(new Dictionary<Local, int>(Values));

			public bool SameAs(State other) {
				if (Values.Count != other.Values.Count)
					return false;
				foreach (var kv in Values) {
					if (!other.Values.TryGetValue(kv.Key, out int v) || v != kv.Value)
						return false;
				}
				return true;
			}

			// Keep only what both paths agree on. A dispatcher reached with a value that is not agreed
			// then fails to resolve, rather than being resolved from one path's guess.
			public State Meet(State other) {
				var met = new Dictionary<Local, int>();
				foreach (var kv in Values) {
					if (other.Values.TryGetValue(kv.Key, out int v) && v == kv.Value)
						met[kv.Key] = kv.Value;
				}
				return new State(met);
			}
		}

		// Unflattens `method` in place. Returns the instructions that were turned into nops, or null if
		// the method is not in this form or could not be resolved completely - in which case it is
		// unchanged.
		public static HashSet<Instruction> Unflatten(MethodDef method) {
			if (method == null || !method.HasBody || method.Body.Instructions.Count == 0)
				return null;
			var body = method.Body;
			var instrs = body.Instructions;
			var indexOf = new Dictionary<Instruction, int>(instrs.Count);
			for (int i = 0; i < instrs.Count; i++)
				indexOf[instrs[i]] = i;

			// Everything control can arrive at other than by falling through.
			var leaders = new HashSet<int>();
			foreach (var instr in instrs) {
				if (instr.Operand is Instruction t && indexOf.TryGetValue(t, out int ti))
					leaders.Add(ti);
				else if (instr.Operand is IList<Instruction> ts) {
					foreach (var target in ts) {
						if (target != null && indexOf.TryGetValue(target, out int si))
							leaders.Add(si);
					}
				}
			}
			foreach (var eh in body.ExceptionHandlers) {
				foreach (var boundary in new[] { eh.TryStart, eh.TryEnd, eh.HandlerStart, eh.HandlerEnd, eh.FilterStart }) {
					if (boundary != null && indexOf.TryGetValue(boundary, out int bi))
						leaders.Add(bi);
				}
			}

			var stateLocals = FindDispatcherLocals(body);
			if (stateLocals.Count == 0)
				return null;
			if (!FindIdioms(body, leaders, stateLocals, out var idiomAt, out var controlLocals))
				return null;

			// The dispatchers: `ldloc S; switch`, keyed by the ldloc, which is what edges point at.
			var dispatchers = new Dictionary<int, int>();
			for (int i = 1; i < instrs.Count; i++) {
				if (instrs[i].OpCode.Code != Code.Switch || !instrs[i - 1].IsLdloc())
					continue;
				var loaded = instrs[i - 1].GetLocal(body.Variables);
				if (loaded != null && controlLocals.Contains(loaded) && !leaders.Contains(i))
					dispatchers[i - 1] = i;
			}
			if (dispatchers.Count == 0)
				return null;

			// Where execution starts with nothing known: the method entry and each handler.
			var roots = new List<int> { 0 };
			foreach (var eh in body.ExceptionHandlers) {
				if (eh.HandlerStart != null && indexOf.TryGetValue(eh.HandlerStart, out int h))
					roots.Add(h);
				if (eh.FilterStart != null && indexOf.TryGetValue(eh.FilterStart, out int f))
					roots.Add(f);
			}

			var stateAt = new Dictionary<int, State>();
			var work = new Queue<int>();
			// Edges into a dispatcher, resolved: the instruction the edge leaves from -> destination.
			// A fallthrough edge leaves from the instruction just before the dispatcher.
			var takenEdges = new Dictionary<int, int>();
			var fallthroughEdges = new Dictionary<int, int>();
			bool failed = false;

			foreach (int root in roots) {
				if (dispatchers.ContainsKey(root))
					return null;
				stateAt[root] = new State(new Dictionary<Local, int>());
				work.Enqueue(root);
			}

			void Flow(int to, State state) {
				if (to < 0 || to >= instrs.Count)
					return;
				if (dispatchers.ContainsKey(to)) {
					// Only branches and fallthroughs are expected to reach a dispatcher, and those go
					// through Dispatch. Anything else means the shape is not what this understands.
					failed = true;
					return;
				}
				if (stateAt.TryGetValue(to, out var existing)) {
					var met = existing.Meet(state);
					if (met.SameAs(existing))
						return;
					stateAt[to] = met;
				}
				else
					stateAt[to] = state;
				work.Enqueue(to);
			}

			void Dispatch(Dictionary<int, int> edges, int from, int header, State state) {
				var stateLocal = instrs[header].GetLocal(body.Variables);
				if (!state.Values.TryGetValue(stateLocal, out int value)) {
					failed = true;
					return;
				}
				int switchIndex = dispatchers[header];
				var targets = (IList<Instruction>)instrs[switchIndex].Operand;
				int destination = value >= 0 && value < targets.Count ? indexOf[targets[value]] : switchIndex + 1;
				if (edges.TryGetValue(from, out int previous) && previous != destination) {
					failed = true;
					return;
				}
				edges[from] = destination;
				Flow(destination, state);
			}

			int visits = 0;
			while (work.Count > 0 && !failed) {
				if (++visits > MAX_VISITS)
					return null;
				int pc = work.Dequeue();
				var state = stateAt[pc].Clone();
				bool first = true;

				while (!failed) {
					if (!first && leaders.Contains(pc) && !dispatchers.ContainsKey(pc)) {
						Flow(pc, state);
						break;
					}
					first = false;

					if (dispatchers.ContainsKey(pc)) {
						Dispatch(fallthroughEdges, pc - 1, pc, state);
						break;
					}

					if (idiomAt.TryGetValue(pc, out var idiom)) {
						Apply(idiom, state);
						pc += idiom.Length;
						if (pc >= instrs.Count)
							break;
						continue;
					}

					var instr = instrs[pc];
					var flow = instr.OpCode.FlowControl;
					if (flow == FlowControl.Return || flow == FlowControl.Throw)
						break;

					if (instr.OpCode.Code == Code.Switch) {
						foreach (var t in (IList<Instruction>)instr.Operand)
							Flow(indexOf[t], state.Clone());
						Flow(pc + 1, state);
						break;
					}

					if (flow == FlowControl.Branch || flow == FlowControl.Cond_Branch) {
						if (!(instr.Operand is Instruction target) || !indexOf.TryGetValue(target, out int t)) {
							failed = true;
							break;
						}
						if (dispatchers.ContainsKey(t))
							Dispatch(takenEdges, pc, t, state.Clone());
						else
							Flow(t, state.Clone());
						if (flow == FlowControl.Cond_Branch) {
							// A conditional branch falling straight into a dispatcher would need a new
							// instruction for its second edge; the form never produces it, so give up.
							if (pc + 1 < instrs.Count && dispatchers.ContainsKey(pc + 1))
								failed = true;
							else
								Flow(pc + 1, state);
						}
						break;
					}

					pc++;
					if (pc >= instrs.Count)
						break;
				}
			}

			if (failed || takenEdges.Count + fallthroughEdges.Count == 0)
				return null;

			var neutralised = new HashSet<Instruction>();
			foreach (var kv in idiomAt) {
				for (int k = 0; k < kv.Value.Length; k++)
					neutralised.Add(instrs[kv.Key + k]);
			}

			// A fallthrough edge has no branch to retarget. The instruction it leaves from is the tail of
			// a bookkeeping idiom, which is dead after this, so it becomes the branch. Anything else and
			// there is nowhere to put one without inserting an instruction.
			foreach (var from in fallthroughEdges.Keys) {
				if (from < 0 || !neutralised.Contains(instrs[from]))
					return null;
			}

			// A `br` cannot enter or leave a protected region, so each rewritten edge must stay in one.
			foreach (var edge in takenEdges) {
				if (RegionOf(body, indexOf, edge.Key) != RegionOf(body, indexOf, edge.Value))
					return null;
			}
			foreach (var edge in fallthroughEdges) {
				if (RegionOf(body, indexOf, edge.Key) != RegionOf(body, indexOf, edge.Value))
					return null;
			}

			// Commit.
			foreach (var edge in takenEdges)
				instrs[edge.Key].Operand = instrs[edge.Value];
			foreach (var instr in neutralised) {
				instr.OpCode = OpCodes.Nop;
				instr.Operand = null;
			}
			foreach (var edge in fallthroughEdges) {
				var from = instrs[edge.Key];
				from.OpCode = OpCodes.Br;
				from.Operand = instrs[edge.Value];
				neutralised.Remove(from);
			}
			return neutralised;
		}

		static void Apply(Idiom idiom, State state) {
			if (idiom.Source == null) {
				state.Values[idiom.Target] = idiom.Constant;
				return;
			}
			if (!state.Values.TryGetValue(idiom.Source, out int source)) {
				state.Values.Remove(idiom.Target);
				return;
			}
			switch (idiom.Op) {
			case Code.Add: state.Values[idiom.Target] = unchecked(source + idiom.Constant); break;
			case Code.Sub: state.Values[idiom.Target] = unchecked(source - idiom.Constant); break;
			case Code.Xor: state.Values[idiom.Target] = source ^ idiom.Constant; break;
			default: state.Values.Remove(idiom.Target); break;
			}
		}

		// Int32 locals that are switched on.
		static HashSet<Local> FindDispatcherLocals(CilBody body) {
			var result = new HashSet<Local>();
			var instrs = body.Instructions;
			for (int i = 1; i < instrs.Count; i++) {
				if (instrs[i].OpCode.Code != Code.Switch || !instrs[i - 1].IsLdloc())
					continue;
				var local = instrs[i - 1].GetLocal(body.Variables);
				if (local != null && local.Type.ElementType == ElementType.I4)
					result.Add(local);
			}
			return result;
		}

		// Finds the bookkeeping idioms and the locals that exist only for bookkeeping. A local qualifies
		// only if every use of it is part of an idiom or a dispatcher load: one real use and it is
		// program data, and treating it as control state would change what the program does.
		static bool FindIdioms(CilBody body, HashSet<int> leaders, HashSet<Local> stateLocals,
			out Dictionary<int, Idiom> idiomAt, out HashSet<Local> controlLocals) {
			var instrs = body.Instructions;
			var locals = body.Variables;
			idiomAt = new Dictionary<int, Idiom>();

			// Candidate accumulators: whatever feeds a state local through `ldloc A; ldc; op; stloc S`.
			var candidates = new HashSet<Local>(stateLocals);
			bool grew = true;
			while (grew) {
				grew = false;
				for (int i = 0; i + 3 < instrs.Count; i++) {
					if (IsArithmeticIdiom(instrs, i, locals, out var source, out _, out _, out var target) &&
					    candidates.Contains(target) && source.Type.ElementType == ElementType.I4 && candidates.Add(source))
						grew = true;
				}
			}

			while (true) {
				idiomAt = new Dictionary<int, Idiom>();
				var covered = new HashSet<int>();
				for (int i = 0; i < instrs.Count; i++) {
					if (i + 3 < instrs.Count &&
					    IsArithmeticIdiom(instrs, i, locals, out var source, out int constant, out var op, out var target) &&
					    candidates.Contains(source) && candidates.Contains(target) && NoInnerLeader(leaders, i, 4)) {
						idiomAt[i] = new Idiom { Length = 4, Source = source, Constant = constant, Op = op, Target = target };
						for (int k = 0; k < 4; k++)
							covered.Add(i + k);
						i += 3;
						continue;
					}
					if (i + 1 < instrs.Count && instrs[i].IsLdcI4() && instrs[i + 1].IsStloc()) {
						var stored = instrs[i + 1].GetLocal(locals);
						if (stored != null && candidates.Contains(stored) && NoInnerLeader(leaders, i, 2)) {
							idiomAt[i] = new Idiom { Length = 2, Constant = instrs[i].GetLdcI4Value(), Target = stored };
							covered.Add(i);
							covered.Add(i + 1);
							i += 1;
						}
					}
				}

				var bad = new HashSet<Local>();
				for (int i = 0; i < instrs.Count; i++) {
					if (covered.Contains(i))
						continue;
					var instr = instrs[i];
					var code = instr.OpCode.Code;
					if (!(instr.IsLdloc() || instr.IsStloc() || code == Code.Ldloca || code == Code.Ldloca_S))
						continue;
					var local = instr.GetLocal(locals);
					if (local == null || !candidates.Contains(local))
						continue;
					bool dispatcherLoad = instr.IsLdloc() && i + 1 < instrs.Count && instrs[i + 1].OpCode.Code == Code.Switch;
					if (!dispatcherLoad)
						bad.Add(local);
				}
				if (bad.Count == 0)
					break;
				foreach (var local in bad)
					candidates.Remove(local);
				if (candidates.Count == 0)
					break;
			}

			controlLocals = candidates;
			return candidates.Count > 0 && idiomAt.Count > 0;
		}

		static bool IsArithmeticIdiom(IList<Instruction> instrs, int i, IList<Local> locals,
			out Local source, out int constant, out Code op, out Local target) {
			source = target = null;
			constant = 0;
			op = instrs[i + 2].OpCode.Code;
			if (!instrs[i].IsLdloc() || !instrs[i + 1].IsLdcI4() || !instrs[i + 3].IsStloc())
				return false;
			if (op != Code.Add && op != Code.Sub && op != Code.Xor)
				return false;
			source = instrs[i].GetLocal(locals);
			target = instrs[i + 3].GetLocal(locals);
			constant = instrs[i + 1].GetLdcI4Value();
			return source != null && target != null;
		}

		// A sequence is only one unit if nothing can jump into the middle of it.
		static bool NoInnerLeader(HashSet<int> leaders, int start, int length) {
			for (int k = 1; k < length; k++) {
				if (leaders.Contains(start + k))
					return false;
			}
			return true;
		}

		// The innermost protected or handler region containing `index`, as a comparable key; -1 for none.
		static int RegionOf(CilBody body, Dictionary<Instruction, int> indexOf, int index) {
			int best = -1;
			int bestSize = int.MaxValue;
			for (int e = 0; e < body.ExceptionHandlers.Count; e++) {
				var eh = body.ExceptionHandlers[e];
				Consider(eh.TryStart, eh.TryEnd, e * 3);
				Consider(eh.HandlerStart, eh.HandlerEnd, e * 3 + 1);
				if (eh.FilterStart != null)
					Consider(eh.FilterStart, eh.HandlerStart, e * 3 + 2);
			}
			return best;

			void Consider(Instruction startInstr, Instruction endInstr, int key) {
				if (startInstr == null || !indexOf.TryGetValue(startInstr, out int start))
					return;
				int end = endInstr != null && indexOf.TryGetValue(endInstr, out int e2) ? e2 : body.Instructions.Count;
				if (index >= start && index < end && end - start < bestSize) {
					best = key;
					bestSize = end - start;
				}
			}
		}
	}
}
