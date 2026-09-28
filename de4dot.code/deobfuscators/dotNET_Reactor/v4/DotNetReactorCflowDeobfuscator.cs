using System.Collections.Generic;
using System.Linq;
using de4dot.blocks;
using de4dot.blocks.cflow;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4;

/*
	IL_1AD1: ldc.i4    21
	IL_1AD6: call      bool BoolFunc() // returns true
	IL_1ADB: brfalse   IL_0012
	IL_1AE0: pop
	IL_1AE1: ldc.i4    21
	IL_1AE6: br        IL_0012
*/
class DotNetReactorCflowDeobfuscator : IBlocksDeobfuscator {
	bool _hasSwitch;

	public bool ExecuteIfNotModified { get; }

	public void DeobfuscateBegin(Blocks blocks) => _hasSwitch = blocks.Method.Body.Instructions.Any(instr => instr.OpCode == OpCodes.Switch);

	public bool Deobfuscate(List<Block> allBlocks) {
		if (!_hasSwitch)
			return false;

		var modified = false;
		foreach (var block in allBlocks) {
			var instrs = block.Instructions;
			if (instrs.Count < 2)
				continue;

			var lastInstr = block.LastInstr;
			if (!lastInstr.IsBrtrue() && !lastInstr.IsBrfalse())
				continue;

			var callIndex = instrs.IndexOf(block.LastInstr) - 1;
			var call = instrs[callIndex];
			if (call.OpCode.Code != Code.Call)
				continue;

			if (block.FallThrough == null)
				continue;
			var pop = block.FallThrough.FirstInstr;
			if (pop.OpCode.Code != Code.Pop)
				continue;

			if (call.Operand is not MethodDef { HasBody: true } method || !OpaquePredicate.IsCandidate(method))
				continue;
			var methodInstrs = method.Body.Instructions;

			var flag = methodInstrs[methodInstrs.Count - 2].OpCode.Code != Code.Ldc_I4_0;
			block.Replace(callIndex, 1, flag ? OpCodes.Ldc_I4_1.ToInstruction() : OpCodes.Ldc_I4_0.ToInstruction());

			modified = true;

			if (callIndex > 0 && instrs[callIndex - 1].OpCode == OpCodes.Call) {
				// Special case in some samples that ordinarily use CflowDeobfuscator2, but have a chain
				// call method2  (dead)
				// call method   (already replaced by block.Replace() at this point)
				// brtrue (--> pop)
				// pop
				if (call.Operand is not MethodDef method2 || method2.DeclaringType != method.DeclaringType || !OpaquePredicate.IsCandidate(method2))
					continue;
				var methodInstrs2 = method2.Body.Instructions;

				var flag2 = methodInstrs2[methodInstrs2.Count - 2].OpCode.Code != Code.Ldc_I4_0;
				block.Replace(callIndex - 1, 1, flag2 ? OpCodes.Ldc_I4_1.ToInstruction() : OpCodes.Ldc_I4_0.ToInstruction());
			}
		}

		return modified;
	}
}

/*
  Actual method IL:
	IL_140B: ldc.i4    326
	IL_1410: stloc     V_53
	IL_1414: br        IL_3928
	IL_1419: brtrue    IL_270A

	IL_3928: call      bool BoolFunc()  // returns true
	IL_392D: br        IL_1419

  Cflow analysis auto-merges it to this, which will be the BlocksDeobfuscator input:
	IL_140B: ldc.i4    326
	IL_1410: stloc     V_53
	IL_3928: call      bool BoolFunc()  // returns true
	IL_1419: brtrue    IL_270A
*/
class DotNetReactorCflowDeobfuscator2 : IBlocksDeobfuscator {
	bool _hasSwitch;

	public bool ExecuteIfNotModified { get; }

	public void DeobfuscateBegin(Blocks blocks) => _hasSwitch = blocks.Method.Body.Instructions.Any(instr => instr.OpCode == OpCodes.Switch);

	public bool Deobfuscate(List<Block> allBlocks) {
		if (!_hasSwitch)
			return false;

		var modified = false;
		foreach (var block in allBlocks) {
			var instrs = block.Instructions;
			if (instrs.Count < 4 || !block.IsConditionalBranch())
				continue;

			var callIndex = instrs.IndexOf(block.LastInstr) - 1;
			var call = instrs[callIndex];
			if (call.OpCode != OpCodes.Call
				    || !instrs[callIndex - 1].IsStloc()
				    || !instrs[callIndex - 2].IsLdcI4())
				continue;

			if (call.Operand is not MethodDef { HasBody: true } method || !OpaquePredicate.IsCandidate(method))
				continue;

			var methodInstrs = method.Body.Instructions;
			var flag = methodInstrs[methodInstrs.Count - 2].OpCode.Code != Code.Ldc_I4_0;
			block.Replace(callIndex, 1, flag ? OpCodes.Ldc_I4_1.ToInstruction() : OpCodes.Ldc_I4_0.ToInstruction());

			modified = true;
		}

		return modified;
	}
}

// Both passes above fold `call M` to the constant M is assumed to return. The shapes they match also
// occur in ordinary code once MergeBlocks joins a state-machine store with a real `call bool M(); brX`
// (e.g. `ldc 1; stloc V_0; call bool IsLoggedIn(); brfalse`), and folding that deletes a live check.
// Only fold methods that cannot be anything but a constant: static, parameterless, returning bool,
// straight-line, with no calls and no stores, ending in the one `ret`.
static class OpaquePredicate {
	public static bool IsCandidate(MethodDef method) {
		if (!method.HasBody || !method.IsStatic || method.Parameters.Count != 0)
			return false;
		if (method.ReturnType.ElementType != ElementType.Boolean)
			return false;
		var instrs = method.Body.Instructions;
		if (instrs.Count < 2 || method.Body.HasExceptionHandlers)
			return false;
		for (int i = 0; i < instrs.Count; i++) {
			var instr = instrs[i];
			var fc = instr.OpCode.FlowControl;
			if (fc == FlowControl.Return) {
				if (i != instrs.Count - 1)
					return false;
				continue;
			}
			if (fc != FlowControl.Next && fc != FlowControl.Meta)
				return false;
			switch (instr.OpCode.Code) {
			case Code.Stsfld: case Code.Stfld: case Code.Stobj: case Code.Initobj: case Code.Cpobj:
			case Code.Cpblk: case Code.Initblk: case Code.Newobj: case Code.Newarr: case Code.Localloc:
			case Code.Stind_I: case Code.Stind_I1: case Code.Stind_I2: case Code.Stind_I4: case Code.Stind_I8:
			case Code.Stind_R4: case Code.Stind_R8: case Code.Stind_Ref:
			case Code.Stelem: case Code.Stelem_I: case Code.Stelem_I1: case Code.Stelem_I2: case Code.Stelem_I4:
			case Code.Stelem_I8: case Code.Stelem_R4: case Code.Stelem_R8: case Code.Stelem_Ref:
				return false;
			}
		}
		return true;
	}
}
