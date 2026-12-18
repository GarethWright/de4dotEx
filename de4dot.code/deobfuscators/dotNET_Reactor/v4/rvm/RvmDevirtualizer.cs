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
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using de4dot.blocks;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4.rvm {
	// Devirtualizes .NET Reactor's register-based VM: methods whose bodies were replaced by a call
	// into the VM with a method id. The VM program is read from an encrypted resource named by a
	// registration call in a static constructor.
	sealed class RvmDevirtualizer {
		readonly ModuleDef module;
		RvmRegistration registration;
		EmbeddedResource resource;
		readonly Dictionary<int, MethodDef> wrappers = new();

		public bool Detected => registration != null && resource != null;
		public EmbeddedResource Resource => resource;
		public RvmRegistration Registration => registration;
		public int Lifted { get; private set; }
		public int Total => registration?.Ids.Length ?? 0;
		public bool AllLifted => Detected && Lifted == Total && Total > 0;

		public RvmDevirtualizer(ModuleDef module) => this.module = module;

		public void Find() {
			try {
				registration = RvmRegistration.Find(module);
			}
			catch (Exception ex) when (ex is RvmLiftException or InvalidOperationException) {
				Logger.v("Register VM: could not evaluate the registration code: {0}", ex.Message);
				registration = null;
			}
			if (registration == null)
				return;
			resource = DotNetUtils.GetResource(module, registration.ResourceName) as EmbeddedResource;
			if (resource == null) {
				Logger.w("Register VM: registration found but resource '{0}' is missing", Utils.ToCsharpString(registration.ResourceName));
				registration = null;
			}
		}

		public void Devirtualize() {
			if (!Detected)
				return;
			Dictionary<int, RvmMethod> methods;
			try {
				methods = RvmReader.Read(resource.CreateReader().ToArray(), registration.Ids);
			}
			catch (RvmFormatException ex) {
				Logger.w("Register VM: could not read the VM program: {0}", ex.Message);
				return;
			}
			FindWrappers();
			int stubCalls = 0, inlinedStubCalls = 0;
			Logger.v("Register VM: {0} virtualized methods", registration.Ids.Length);
			Logger.Instance.Indent();
			for (int i = 0; i < registration.Ids.Length; i++) {
				int id = registration.Ids[i];
				if (!wrappers.TryGetValue(id, out var target)) {
					Logger.w("Register VM: no method found for VM method {0}", id);
					continue;
				}
				if (!methods.TryGetValue(id, out var vm)) {
					Logger.w("Register VM: VM method {0} ({1:X8}) is missing from the program", id, target.MDToken.Raw);
					continue;
				}
				try {
					var lifter = new RvmLifter(module, vm, target, registration, i);
					var body = lifter.Lift();
					target.Body = body;
					stubCalls += lifter.StubCalls;
					inlinedStubCalls += lifter.InlinedStubCalls;
					Lifted++;
					Logger.v("Devirtualized {0} ({1:X8})", Utils.RemoveNewlines(target), target.MDToken.Raw);
				}
				catch (Exception ex) when (ex is RvmLiftException or RvmFormatException or IndexOutOfRangeException or InvalidCastException or OverflowException) {
					Logger.w("Register VM: could not devirtualize {0} ({1:X8}): {2}", Utils.RemoveNewlines(target), target.MDToken.Raw, ex.Message);
				}
			}
			Logger.Instance.DeIndent();
			Logger.n("Register VM: devirtualized {0} of {1} methods", Lifted, registration.Ids.Length);
			if (stubCalls != 0)
				Logger.v("Register VM: inlined {0} of {1} stub calls", inlinedStubCalls, stubCalls);
		}

		// Each virtualized method's body calls into the VM with its id as the first argument.
		void FindWrappers() {
			var ids = new HashSet<int>(registration.Ids);
			foreach (var type in module.GetTypes()) {
				foreach (var method in type.Methods) {
					if (!method.HasBody || method == registration.Constructor)
						continue;
					var instrs = method.Body.Instructions;
					for (int i = 0; i < instrs.Count; i++) {
						if (instrs[i].OpCode.Code != Code.Call || instrs[i].Operand is not IMethod callee)
							continue;
						var sig = callee.MethodSig;
						if (sig == null || sig.HasThis || sig.Params.Count < 1 || sig.Params[0].ElementType != ElementType.I4)
							continue;
						int first = FirstArgument(instrs, i, sig.Params.Count);
						if (first < 0 || !instrs[first].IsLdcI4())
							continue;
						int id = instrs[first].GetLdcI4Value();
						if (ids.Contains(id) && !wrappers.ContainsKey(id))
							wrappers[id] = method;
					}
				}
			}
		}

		// Index of the instruction that pushes the first of `count` call arguments, or -1.
		static int FirstArgument(IList<Instruction> instrs, int call, int count) {
			int need = count;
			for (int j = call - 1; j >= 0; j--) {
				var instr = instrs[j];
				if (instr.OpCode.FlowControl != FlowControl.Next && instr.OpCode.FlowControl != FlowControl.Call)
					return -1;
				instr.CalculateStackUsage(out int pushes, out int pops);
				need -= pushes;
				if (need == 0 && pops == 0)
					return j;
				if (need < 0)
					return -1;
				need += pops;
			}
			return -1;
		}

		// Once every method is lifted the registration call is dead: remove it, then the stubs that
		// only it referenced and the VM runtime types, if nothing else uses them.
		public sealed class CleanupResult {
			public List<TypeDef> Types = new();
			public List<MethodDef> Methods = new();
			public bool RemoveResource;
		}

		public CleanupResult Cleanup(ICollection<TypeDef> removedElsewhere) {
			var result = new CleanupResult();
			if (!Detected)
				return result;
			if (!AllLifted) {
				Logger.v("Register VM: {0} of {1} methods are still virtualized, keeping the VM runtime", Total - Lifted, Total);
				return result;
			}
			if (!RemoveRegistrationCall()) {
				Logger.v("Register VM: could not remove the registration call, keeping the VM runtime");
				return result;
			}
			result.RemoveResource = true;

			var runtime = RuntimeClosure(removedElsewhere);
			var stubs = new HashSet<MethodDef>(StubMethods().Where(m => runtime == null || !runtime.Contains(m.DeclaringType)));

			// Stubs still used by code we keep (calls that were not inlined) stay.
			bool changed = true;
			while (changed) {
				changed = false;
				foreach (var method in AllMethods()) {
					if (stubs.Contains(method) || (runtime != null && runtime.Contains(method.DeclaringType)))
						continue;
					foreach (var used in ReferencedMethods(method)) {
						if (stubs.Remove(used))
							changed = true;
					}
				}
			}
			result.Methods.AddRange(stubs);

			if (runtime == null)
				return result;
			// Runtime types still used from outside (shared helpers) stay, with everything they use.
			var kept = new HashSet<TypeDef>();
			var work = new Stack<TypeDef>();
			foreach (var (user, used) in ExternalReferences(runtime, stubs, removedElsewhere)) {
				if (kept.Add(used)) {
					Logger.v("Register VM: {0} is still used by {1}", Utils.RemoveNewlines(used), user);
					work.Push(used);
				}
			}
			while (work.Count > 0) {
				foreach (var td in TypeReferences(work.Pop())) {
					if (runtime.Contains(td) && kept.Add(td))
						work.Push(td);
				}
			}
			if (kept.Contains(registration.RegisterMethod.DeclaringType)) {
				Logger.v("Register VM: the VM entry type is still referenced, keeping the VM runtime");
				return result;
			}
			result.Types.AddRange(runtime.Where(t => !kept.Contains(t)));
			if (kept.Count != 0)
				Logger.v("Register VM: keeping {0} shared runtime types", kept.Count);
			return result;
		}

		bool RemoveRegistrationCall() {
			var instrs = registration.Constructor.Body.Instructions;
			for (int i = 0; i < instrs.Count; i++) {
				if (instrs[i].OpCode.Code != Code.Call || instrs[i].Operand is not IMethod m || m.ResolveMethodDef() != registration.RegisterMethod)
					continue;
				int first = FirstArgument(instrs, i, registration.RegisterMethod.MethodSig.Params.Count);
				if (first < 0)
					return false;
				for (int j = first; j <= i; j++) {
					instrs[j].OpCode = OpCodes.Nop;
					instrs[j].Operand = null;
				}
				return true;
			}
			return false;
		}

		IEnumerable<MethodDef> AllMethods() => module.GetTypes().SelectMany(t => t.Methods);

		IEnumerable<MethodDef> StubMethods() {
			var result = new HashSet<MethodDef>();
			void Walk(object value) {
				switch (value) {
				case RvmDelegateValue d when d.Target != null: result.Add(d.Target); break;
				case RvmArrayValue a: foreach (var x in a.Items) Walk(x); break;
				case RvmNewValue n: foreach (var x in n.Args) Walk(x); break;
				}
			}
			Walk(registration.CallStubs);
			Walk(registration.Stubs);
			Walk(registration.ObjectStubs);
			Walk(registration.MoreStubs);
			return result;
		}

		static IEnumerable<MethodDef> ReferencedMethods(MethodDef method) {
			if (method.Body == null)
				yield break;
			foreach (var instr in method.Body.Instructions) {
				if (instr.Operand is IMethod m && (m is MethodSpec ms ? ms.Method : m).ResolveMethodDef() is MethodDef md && md.Module == method.Module)
					yield return md;
			}
		}

		// Types reachable from the registration method's type, not counting types other parts of de4dot
		// already remove. Null if the closure reaches the global type or a type with virtualized methods.
		HashSet<TypeDef> RuntimeClosure(ICollection<TypeDef> removedElsewhere) {
			var start = registration.RegisterMethod.DeclaringType;
			var forbidden = new HashSet<TypeDef>(wrappers.Values.Select(m => m.DeclaringType)) { module.GlobalType };
			var set = new HashSet<TypeDef>();
			var work = new Stack<TypeDef>();
			void Add(TypeDef td) {
				if (td == null || td.Module != module || removedElsewhere.Contains(td) || !set.Add(td))
					return;
				work.Push(td);
			}
			Add(start);
			while (work.Count > 0) {
				var type = work.Pop();
				if (forbidden.Contains(type)) {
					Logger.v("Register VM: VM runtime reaches {0}, keeping it", Utils.RemoveNewlines(type));
					return null;
				}
				foreach (var td in TypeReferences(type))
					Add(td);
			}
			return set;
		}

		// Every type in this module that `type` refers to (including nesting).
		IEnumerable<TypeDef> TypeReferences(TypeDef type) {
			var refs = new HashSet<TypeDef>();
			if (type.DeclaringType != null)
				refs.Add(type.DeclaringType);
			refs.UnionWith(type.NestedTypes);
			Collect(type.BaseType, refs);
			foreach (var i in type.Interfaces)
				Collect(i.Interface, refs);
			foreach (var f in type.Fields)
				Collect(f.FieldSig?.Type, refs);
			foreach (var p in type.Properties)
				Collect(p.PropertySig?.RetType, refs);
			foreach (var m in type.Methods)
				CollectMethod(m, refs);
			return refs;
		}

		void CollectMethod(MethodDef m, HashSet<TypeDef> refs) {
			Collect(m.MethodSig, refs);
			if (m.Body == null)
				return;
			foreach (var l in m.Body.Variables)
				Collect(l.Type, refs);
			foreach (var eh in m.Body.ExceptionHandlers)
				Collect(eh.CatchType, refs);
			foreach (var instr in m.Body.Instructions)
				Collect(instr.Operand, refs);
		}

		void Collect(object o, HashSet<TypeDef> refs, int depth = 0) {
			if (o == null || depth > 32)
				return;
			switch (o) {
			case TypeDef td: if (td.Module == module) refs.Add(td); break;
			case TypeRef: break;
			case TypeSpec ts: Collect(ts.TypeSig, refs, depth + 1); break;
			case GenericInstSig gi:
				Collect(gi.GenericType, refs, depth + 1);
				foreach (var a in gi.GenericArguments)
					Collect(a, refs, depth + 1);
				break;
			case TypeDefOrRefSig tdr: Collect(tdr.TypeDefOrRef, refs, depth + 1); break;
			case FnPtrSig fp: Collect(fp.MethodSig, refs, depth + 1); break;
			case TypeSig ts when ts.Next != null: Collect(ts.Next, refs, depth + 1); break;
			case MethodSig ms:
				Collect(ms.RetType, refs, depth + 1);
				foreach (var p in ms.Params)
					Collect(p, refs, depth + 1);
				break;
			case MethodDef md: Collect(md.DeclaringType, refs, depth + 1); break;
			case FieldDef fd: Collect(fd.DeclaringType, refs, depth + 1); break;
			case MemberRef mr:
				Collect(mr.Class, refs, depth + 1);
				Collect(mr.Signature, refs, depth + 1);
				break;
			case MethodSpec mspec:
				Collect(mspec.Method, refs, depth + 1);
				if (mspec.GenericInstMethodSig != null)
					foreach (var a in mspec.GenericInstMethodSig.GenericArguments)
						Collect(a, refs, depth + 1);
				break;
			case FieldSig fs: Collect(fs.Type, refs, depth + 1); break;
			}
		}

		// (referencing member, runtime type) pairs for references from outside the runtime and the removed stubs.
		IEnumerable<(string user, TypeDef used)> ExternalReferences(HashSet<TypeDef> runtime, HashSet<MethodDef> removedStubs, ICollection<TypeDef> removedElsewhere) {
			foreach (var type in module.GetTypes()) {
				if (runtime.Contains(type) || removedElsewhere.Contains(type))
					continue;
				var refs = new HashSet<TypeDef>();
				Collect(type.BaseType, refs);
				foreach (var i in type.Interfaces)
					Collect(i.Interface, refs);
				foreach (var f in type.Fields)
					Collect(f.FieldSig?.Type, refs);
				foreach (var td in refs.Where(runtime.Contains))
					yield return (Utils.RemoveNewlines(type), td);
				foreach (var m in type.Methods) {
					if (removedStubs.Contains(m))
						continue;
					var mrefs = new HashSet<TypeDef>();
					CollectMethod(m, mrefs);
					foreach (var td in mrefs.Where(runtime.Contains))
						yield return (Utils.RemoveNewlines(m), td);
				}
			}
		}
	}
}
