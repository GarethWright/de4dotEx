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
using System.Linq;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4.rvm {
	// Control flow and exception region reconstruction for one VM method.
	//
	// The VM's protected ranges are plain pc intervals and its code layout is shuffled: register-move
	// blocks on branch edges are placed outside the try they belong to, handlers exit with ordinary
	// branches, and empty handlers are a single jump. This class rebuilds proper nested regions:
	//  - jumps through branch-only instructions are threaded (except at handler entries),
	//  - a handler is everything reachable from its entry that normal flow does not reach,
	//  - non-throwing blocks whose predecessors all sit in a try are pulled into it,
	//  - each try/handler is laid out contiguously; branches that exit a region become leave.
	sealed class RvmFlow {
		public enum UnitKind { Try, Handler }
		public enum TransferKind { Branch, Leave }

		public sealed class Clause {
			public int Kind, CatchKind, ExcReg, TypeIdx, HandlerPc;
			public HashSet<int> TryPcs = new();
		}
		public sealed class Unit {
			public UnitKind Kind;
			public HashSet<int> Pcs = new();
			public Clause Clause;                       // handler units
			public List<Unit> Handlers = new();         // try units
			public Unit Try;                            // handler units: owning try
			public int Entry = -1;
			public override string ToString() => $"{Kind} [{(Pcs.Count == 0 ? "" : Pcs.Min() + ".." + Pcs.Max())}] n={Pcs.Count} entry={Entry}";
		}
		public sealed class Item {
			public int Pc = -1;
			public List<Unit> Enter = new(), Exit = new();
		}

		readonly RvmMethod vm;
		readonly RvmLifter lifter;
		readonly int n;
		readonly List<int>[] succ;
		readonly bool[] falls;
		readonly int[] threaded;
		readonly HashSet<int> handlerEntries = new();
		readonly HashSet<int> reachable = new();
		public readonly List<Unit> Units = new();
		readonly List<Unit>[] chain;   // units containing each pc

		public RvmFlow(RvmMethod vm, RvmLifter lifter) {
			this.vm = vm; this.lifter = lifter;
			n = vm.Code.Length;
			succ = new List<int>[n];
			falls = new bool[n];
			for (int pc = 0; pc < n; pc++) {
				succ[pc] = new List<int>();
				Successors(pc, succ[pc], out falls[pc]);
				if (falls[pc] && pc + 1 >= n) throw new RvmLiftException("falls off the end at " + pc);
			}
			var clauses = ReadClauses();
			foreach (var c in clauses) handlerEntries.Add(c.HandlerPc);
			threaded = new int[n];
			for (int pc = 0; pc < n; pc++) threaded[pc] = ResolveThread(pc);
			var roots = new List<int> { 0 };
			roots.AddRange(clauses.Select(c => c.HandlerPc));
			Reach(roots, null, reachable);
			var normal = new HashSet<int>();
			Reach(new[] { 0 }, null, normal);
			foreach (var c in clauses) c.TryPcs.IntersectWith(reachable);
			BuildUnits(clauses, normal);
			chain = new List<Unit>[n];
			for (int pc = 0; pc < n; pc++) chain[pc] = Units.Where(u => u.Pcs.Contains(pc)).ToList();
			CheckNesting();
			ComputeEntries();
		}

		// ---- per-instruction flow ----
		void Successors(int pc, List<int> targets, out bool ft) {
			var ins = vm.Code[pc];
			int op = ins.Op, b = ins.B, c = ins.C, d = ins.D;
			long imm = ins.Imm;
			ft = true;
			switch (op) {
			case 254:
				switch ((int)(imm & 7)) {
				case 0: targets.Add(lifter.TargetPc(b, pc, 0)); ft = false; break;
				case 1: case 2: case 3: case 4: targets.Add(lifter.TargetPc(c, pc, 0)); break;
				case 5: case 6: {
					var table = lifter.SwitchTable(imm);
					for (int i = 0; i < table.Length; i++) targets.Add(lifter.TargetPc(table[i], pc, i));
					targets.Add(lifter.TargetPc(c, pc, table.Length));
					ft = false;
					break;
				}
				case 7: ft = false; break;
				}
				break;
			case 255:
				if (RvmFused.IsCompareBranch(ins))
					targets.Add(lifter.FusedBranchTarget(pc, d, imm));
				break;
			case 179: targets.Add(LeaveTarget(pc, checked((int)imm))); ft = false; break;
			// Branches with plain (pc-relative, already resolved by the reader) targets
			case 221: targets.Add(lifter.CheckPc(b)); ft = false; break;
			case 170: case 181: case 189: case 216: targets.Add(lifter.CheckPc(c)); break;
			case 206: case 235: {
				var table = lifter.PlainSwitchTable(imm);
				foreach (var x in table) targets.Add(lifter.CheckPc(x));
				targets.Add(lifter.CheckPc(c));
				ft = false;
				break;
			}
			default:
				if (lifter.EndsFlow(op)) ft = false;
				break;
			}
		}

		public int LeaveTarget(int pc, int index) {
			if ((uint)index >= (uint)vm.Leaves.Length) throw new RvmLiftException("bad leave index " + index);
			return lifter.TargetPc(vm.Leaves[index].TargetEnc, 0x60000000 ^ index, 0);
		}

		bool IsPlainBranch(int pc, out int target) {
			var ins = vm.Code[pc];
			target = -1;
			if (ins.Op != 221 && (ins.Op != 254 || (ins.Imm & 7) != 0)) return false;
			target = succ[pc][0];
			return true;
		}

		int ResolveThread(int pc) {
			var seen = new HashSet<int>();
			while (!handlerEntries.Contains(pc) && IsPlainBranch(pc, out int t) && seen.Add(pc)) pc = t;
			return pc;
		}

		public int Thread(int pc) => threaded[pc];
		public bool FallsThrough(int pc) => falls[pc];

		IEnumerable<int> Edges(int pc) {
			foreach (var t in succ[pc]) yield return threaded[t];
			if (falls[pc]) yield return threaded[pc + 1];
		}

		void Reach(IEnumerable<int> roots, Func<int, bool> stop, HashSet<int> set) {
			var work = new Stack<int>();
			foreach (var r in roots) { int t = threaded[r]; if ((stop == null || !stop(t)) && set.Add(t)) work.Push(t); }
			while (work.Count > 0) {
				int pc = work.Pop();
				foreach (var t in Edges(pc))
					if ((stop == null || !stop(t)) && set.Add(t)) work.Push(t);
			}
		}

		// ---- exception clauses ----
		List<Clause> ReadClauses() {
			var result = new List<Clause>();
			var byClause = new Dictionary<RvmClause, Clause>();
			foreach (var range in vm.Ranges) {
				foreach (var x in vm.ClauseLists[range.ClauseList]) {
					var key = vm.ClauseLists.SelectMany(l => l).First(y => SameClause(x, y));
					if (!byClause.TryGetValue(key, out var c)) {
						if (x.Kind == (int)RvmClauseKind.Filter) throw new RvmLiftException("exception filters are not supported");
						if (x.Kind > (int)RvmClauseKind.Fault) throw new RvmLiftException("exception clause kind " + x.Kind);
						int salt = -1610612736 ^ (x.Salt2 * 522133279) ^ (x.Salt1 * 16843009) ^ (x.Kind * 286331153);
						c = new Clause {
							Kind = x.Kind, CatchKind = x.CatchKind, ExcReg = x.ExceptionReg, TypeIdx = x.TypeIndex,
							HandlerPc = lifter.TargetPc(x.HandlerEnc, salt, 0),
						};
						byClause.Add(key, c);
						result.Add(c);
					}
					for (int pc = range.Start; pc < range.End; pc++) c.TryPcs.Add(pc);
				}
			}
			return result;
		}

		static bool SameClause(RvmClause x, RvmClause y) =>
			x.Kind == y.Kind && x.CatchKind == y.CatchKind && x.Salt1 == y.Salt1 && x.Salt2 == y.Salt2 &&
			x.HandlerEnc == y.HandlerEnc && x.ExceptionReg == y.ExceptionReg && x.TypeIndex == y.TypeIndex;

		void BuildUnits(List<Clause> clauses, HashSet<int> normal) {
			var handlerStarts = new HashSet<int>(clauses.Select(c => threaded[c.HandlerPc]));
			var tries = new Dictionary<string, Unit>();
			foreach (var c in clauses) {
				var key = string.Join(",", c.TryPcs.OrderBy(x => x));
				if (c.TryPcs.Count == 0) throw new RvmLiftException("empty protected region");
				if (!tries.TryGetValue(key, out var tu)) {
					tu = new Unit { Kind = UnitKind.Try, Pcs = new HashSet<int>(c.TryPcs) };
					tries.Add(key, tu);
					Units.Add(tu);
				}
				int start = threaded[c.HandlerPc];
				var hu = new Unit { Kind = UnitKind.Handler, Clause = c, Try = tu, Entry = start };
				Reach(new[] { start }, pc => pc != start && (normal.Contains(pc) || c.TryPcs.Contains(pc) || handlerStarts.Contains(pc)), hu.Pcs);
				tu.Handlers.Add(hu);
				Units.Add(hu);
			}
			// Code shared by two handlers: if one handler's try lies inside the other handler, the shared code
			// belongs to the enclosing handler; otherwise it belongs to neither (both reach it via leave).
			var handlers = Units.Where(u => u.Kind == UnitKind.Handler).ToList();
			var removals = new List<(Unit, int)>();
			foreach (var h in handlers)
				foreach (var other in handlers)
					if (other != h) {
						var shared = h.Pcs.Intersect(other.Pcs).Where(pc => pc != h.Entry && pc != other.Entry).ToList();
						if (shared.Count == 0) continue;
						bool otherInsideH = other.Try.Pcs.IsSubsetOf(h.Pcs);
						bool hInsideOther = h.Try.Pcs.IsSubsetOf(other.Pcs);
						foreach (var pc in shared) {
							if (!hInsideOther) removals.Add((other, pc));
							if (!otherInsideH) removals.Add((h, pc));
						}
					}
			foreach (var (u, pc) in removals) u.Pcs.Remove(pc);
			// Predecessors (normal edges) for absorbing out-of-line edge blocks.
			var preds = new Dictionary<int, List<int>>();
			foreach (var pc in reachable)
				foreach (var t in Edges(pc)) {
					if (!preds.TryGetValue(t, out var l)) preds[t] = l = new List<int>();
					l.Add(pc);
				}
			var inAnyTry = new HashSet<int>(Units.Where(u => u.Kind == UnitKind.Try).SelectMany(u => u.Pcs));
			// An outer try contains the handlers of the tries nested in it.
			bool changed = true;
			while (changed) {
				changed = false;
				// Absorb non-throwing blocks whose predecessors are all inside a try (out-of-line register moves).
				foreach (var tu in Units.Where(u => u.Kind == UnitKind.Try).OrderBy(u => u.Pcs.Count))
					foreach (var pc in reachable)
						if (!tu.Pcs.Contains(pc) && !inAnyTry.Contains(pc) && !handlerStarts.Contains(pc) && CannotThrow(pc)
							&& preds.TryGetValue(pc, out var pl) && pl.All(tu.Pcs.Contains)
							&& !Units.Any(h => h.Kind == UnitKind.Handler && h.Pcs.Contains(pc))) {
							tu.Pcs.Add(pc); changed = true;
							foreach (var outer in Units.Where(u => u.Kind == UnitKind.Try && u != tu && u.Pcs.IsSupersetOf(pl))) outer.Pcs.Add(pc);
						}
				// An outer try or handler contains the handlers of the tries nested in it.
				foreach (var outer in Units)
					foreach (var inner in Units.Where(u => u.Kind == UnitKind.Try && u != outer && u != outer.Try))
						if (inner.Pcs.IsSubsetOf(outer.Pcs) && inner.Pcs.Count < outer.Pcs.Count)
							foreach (var h in inner.Handlers)
								if (!h.Pcs.IsSubsetOf(outer.Pcs)) { outer.Pcs.UnionWith(h.Pcs); changed = true; }
			}
		}

		bool CannotThrow(int pc) => lifter.CannotThrow(vm.Code[pc]);

		void CheckNesting() {
			for (int i = 0; i < Units.Count; i++)
				for (int j = i + 1; j < Units.Count; j++) {
					var x = Units[i]; var y = Units[j];
					if (!x.Pcs.Overlaps(y.Pcs)) continue;
					if (!x.Pcs.IsSubsetOf(y.Pcs) && !y.Pcs.IsSubsetOf(x.Pcs))
						throw new RvmLiftException($"overlapping protected regions {x} / {y}");
				}
		}

		void ComputeEntries() {
			foreach (var u in Units) {
				var entries = new HashSet<int>();
				if (u.Pcs.Contains(threaded[0])) entries.Add(threaded[0]);
				foreach (var pc in reachable)
					if (!u.Pcs.Contains(pc))
						foreach (var t in Edges(pc))
							if (u.Pcs.Contains(t)) entries.Add(t);
				if (u.Kind == UnitKind.Handler) {
					entries.Remove(u.Entry);
					if (entries.Count != 0) throw new RvmLiftException($"handler {u} entered by a branch at {string.Join(",", entries)}");
				}
				else {
					// Exception edges into handlers nested in this try are internal.
					if (entries.Count > 1) throw new RvmLiftException($"protected region {u} has entries {string.Join(",", entries)}");
					u.Entry = entries.Count == 1 ? entries.First() : u.Pcs.Min();
				}
			}
		}

		// ---- branches ----
		public bool InProtected(int pc) => chain[pc].Count != 0;

		public TransferKind Transfer(int from, int to) {
			var src = chain[from]; var dst = chain[to];
			foreach (var u in dst)
				if (!src.Contains(u)) {
					if (u.Kind != UnitKind.Try || u.Entry != to)
						throw new RvmLiftException($"branch {from} -> {to} enters {u} in the middle");
				}
			return src.Any(u => !dst.Contains(u)) ? TransferKind.Leave : TransferKind.Branch;
		}

		// ---- layout ----
		List<Item> items;
		readonly List<Unit> pendingEnter = new();

		public List<Item> Layout() {
			items = new List<Item>();
			EmitScope(new HashSet<int>(reachable), threaded[0], null);
			return items;
		}

		// Smallest unit strictly containing the whole group (try + handlers) of try unit `t`.
		Unit Parent(Unit t) {
			var span = Span(t);
			return Units.Where(u => u != t && !t.Handlers.Contains(u) && span.IsSubsetOf(u.Pcs) && u.Pcs.Count > 0)
				.OrderBy(u => u.Pcs.Count).FirstOrDefault();
		}

		static HashSet<int> Span(Unit t) {
			var s = new HashSet<int>(t.Pcs);
			foreach (var h in t.Handlers) s.UnionWith(h.Pcs);
			return s;
		}

		void EmitScope(HashSet<int> pcs, int entry, Unit scope) {
			var groups = Units.Where(u => u.Kind == UnitKind.Try && Parent(u) == scope).ToList();
			var groupOf = new Dictionary<int, Unit>();
			foreach (var g in groups)
				foreach (var pc in Span(g)) {
					if (!pcs.Contains(pc)) throw new RvmLiftException($"protected region {g} escapes its parent");
					groupOf[pc] = g;
				}
			var elements = new List<(int key, int pc, Unit group)>();
			foreach (var pc in pcs.Where(p => !groupOf.ContainsKey(p))) elements.Add((pc, pc, null));
			foreach (var g in groups) elements.Add((Span(g).Min(), -1, g));
			elements.Sort((x, y) => {
				bool ex = x.group == null ? x.pc == entry : groupOf.ContainsKey(entry) && groupOf[entry] == x.group;
				bool ey = y.group == null ? y.pc == entry : groupOf.ContainsKey(entry) && groupOf[entry] == y.group;
				if (ex != ey) return ex ? -1 : 1;
				return x.key.CompareTo(y.key);
			});
			foreach (var e in elements) {
				if (e.group == null) AddItem(e.pc);
				else EmitGroup(e.group);
			}
		}

		void EmitGroup(Unit t) {
			EnterUnit(t); EmitScope(t.Pcs, t.Entry, t); ExitUnit(t);
			foreach (var h in t.Handlers) { EnterUnit(h); EmitScope(h.Pcs, h.Entry, h); ExitUnit(h); }
		}

		void EnterUnit(Unit u) => pendingEnter.Add(u);
		void ExitUnit(Unit u) {
			if (pendingEnter.Contains(u)) throw new RvmLiftException($"empty region {u}");
			items[items.Count - 1].Exit.Add(u);
		}
		void AddItem(int pc) {
			var item = new Item { Pc = pc };
			item.Enter.AddRange(pendingEnter);
			pendingEnter.Clear();
			items.Add(item);
		}
	}
}
