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
using System.Text.RegularExpressions;
using dnlib.PE;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using dnlib.DotNet.Writer;
using de4dot.blocks;
using de4dot.blocks.cflow;
using de4dot.code.deobfuscators.dotNET_Reactor.v4.vm;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4 {
	public class DeobfuscatorInfo : DeobfuscatorInfoBase {
		public const string THE_NAME = ".NET Reactor";
		public const string THE_TYPE = "dr4";
		public const string SHORT_NAME_REGEX = @"!^[A-Za-z0-9]{2,3}$";
		const string DEFAULT_REGEX = DeobfuscatorBase.DEFAULT_ASIAN_VALID_NAME_REGEX;
		BoolOption decryptMethods;
		BoolOption decryptBools;
		BoolOption restoreTypes;
		BoolOption inlineMethods;
		BoolOption removeInlinedMethods;
		BoolOption dumpEmbeddedAssemblies;
		BoolOption decryptResources;
		BoolOption removeNamespaces;
		BoolOption removeAntiStrongName;
		BoolOption renameShort;
		BoolOption devirtualize;
		BoolOption foldOpaquePredicates;
		BoolOption unflattenStateMachines;
		BoolOption vmReport;
		BoolOption readableNames;

		public DeobfuscatorInfo()
			: base(DEFAULT_REGEX) {
			decryptMethods = new BoolOption(null, MakeArgName("methods"), "Decrypt methods", true);
			decryptBools = new BoolOption(null, MakeArgName("bools"), "Decrypt booleans", true);
			restoreTypes = new BoolOption(null, MakeArgName("types"), "Restore types (object -> real type)", true);
			inlineMethods = new BoolOption(null, MakeArgName("inline"), "Inline short methods", true);
			removeInlinedMethods = new BoolOption(null, MakeArgName("remove-inlined"), "Remove inlined methods", true);
			dumpEmbeddedAssemblies = new BoolOption(null, MakeArgName("embedded"), "Dump embedded assemblies", true);
			decryptResources = new BoolOption(null, MakeArgName("rsrc"), "Decrypt resources", true);
			removeNamespaces = new BoolOption(null, MakeArgName("ns1"), "Clear namespace if there's only one class in it", true);
			removeAntiStrongName = new BoolOption(null, MakeArgName("sn"), "Remove anti strong name code", true);
			renameShort = new BoolOption(null, MakeArgName("sname"), "Rename short names", false);
			devirtualize = new BoolOption(null, MakeArgName("devirtualize"), "Devirtualize methods", true);
			foldOpaquePredicates = new BoolOption(null, MakeArgName("fold-predicates"), "Fold constant opaque predicates (DNR anti-tamper field null-checks)", true);
			unflattenStateMachines = new BoolOption(null, MakeArgName("unflatten"), "Unflatten accumulator-driven state-machine control flow", true);
			readableNames = new BoolOption(null, MakeArgName("readable-names"), "Rename the readable dictionary-word names some builds generate (learnt from the protector's own types)", true);
			vmReport = new BoolOption(null, MakeArgName("vm-report"), "Always write the VM handler report (<output>.drvm.txt), not only when a handler is unresolved", false);
		}

		public override string Name => THE_NAME;
		public override string Type => THE_TYPE;

		public override IDeobfuscator CreateDeobfuscator() =>
			new Deobfuscator(new Deobfuscator.Options {
				ValidNameRegex = validNameRegex.Get(),
				DecryptMethods = decryptMethods.Get(),
				DecryptBools = decryptBools.Get(),
				RestoreTypes = restoreTypes.Get(),
				InlineMethods = inlineMethods.Get(),
				RemoveInlinedMethods = removeInlinedMethods.Get(),
				DumpEmbeddedAssemblies = dumpEmbeddedAssemblies.Get(),
				DecryptResources = decryptResources.Get(),
				RemoveNamespaces = removeNamespaces.Get(),
				RemoveAntiStrongName = removeAntiStrongName.Get(),
				RenameShort = renameShort.Get(),
				Devirtualize = devirtualize.Get(),
				FoldOpaquePredicates = foldOpaquePredicates.Get(),
				UnflattenStateMachines = unflattenStateMachines.Get(),
				VmReport = vmReport.Get(),
				ReadableNames = readableNames.Get(),
			});

		protected override IEnumerable<Option> GetOptionsInternal() =>
			new List<Option>() {
				decryptMethods,
				decryptBools,
				restoreTypes,
				inlineMethods,
				removeInlinedMethods,
				dumpEmbeddedAssemblies,
				decryptResources,
				removeNamespaces,
				removeAntiStrongName,
				renameShort,
				devirtualize,
				foldOpaquePredicates,
				unflattenStateMachines,
				vmReport,
				readableNames,
			};
	}

	class Deobfuscator : DeobfuscatorBase {
		Options options;
		string obfuscatorName = DeobfuscatorInfo.THE_NAME;

		MyPEImage peImage;
		byte[] fileData;
		MethodsDecrypter methodsDecrypter;
		StringDecrypter stringDecrypter;
		BooleanDecrypter booleanDecrypter;
		BooleanValueInliner booleanValueInliner;
		MetadataTokenObfuscator metadataTokenObfuscator;
		AssemblyResolver assemblyResolver;
		ResourceResolver resourceResolver;
		AntiStrongName antiStrongname;
		EmptyClass emptyClass;
		ProxyCallFixer proxyCallFixer;
		Devirtualizer devirtualizer;
		rvm.RvmDevirtualizer rvmDevirtualizer;
		ReadableNames readableNames;

		bool unpackedNativeFile = false;
		bool canRemoveDecrypterType = true;
		bool startedDeobfuscating = false;

		// Static fields in the module that are never targeted by any stsfld (after de4dot has removed the
		// anti-tamper init that used to write them). Such fields are permanently at their default value, so
		// `field == null` / `field != null` opaque predicates over them fold to a constant.
		HashSet<FieldDef> neverWrittenStaticFields;
		// Predicate methods whose calls we folded to a constant somewhere in the assembly (candidates for
		// removal in DeobfuscateEnd once we confirm no live reference remains).
		HashSet<MethodDef> foldedPredicateMethods = new HashSet<MethodDef>();

		internal class Options : OptionsBase {
			public bool DecryptMethods { get; set; }
			public bool DecryptBools { get; set; }
			public bool RestoreTypes { get; set; }
			public bool InlineMethods { get; set; }
			public bool RemoveInlinedMethods { get; set; }
			public bool DumpEmbeddedAssemblies { get; set; }
			public bool DecryptResources { get; set; }
			public bool RemoveNamespaces { get; set; }
			public bool RemoveAntiStrongName { get; set; }
			public bool RenameShort { get; set; }
			public bool Devirtualize { get; set; }
			public bool FoldOpaquePredicates { get; set; }
			public bool UnflattenStateMachines { get; set; }
			public bool VmReport { get; set; }
			public bool ReadableNames { get; set; }
		}

		public override string Type => DeobfuscatorInfo.THE_TYPE;
		public override string TypeLong => DeobfuscatorInfo.THE_NAME + " 4.x";
		public override string Name => obfuscatorName;
		protected override bool CanInlineMethods => startedDeobfuscating ? options.InlineMethods : true;

		public override IEnumerable<IBlocksDeobfuscator> BlocksDeobfuscators {
			get {
				var list = new List<IBlocksDeobfuscator>();
				if (CanInlineMethods) {
					list.Add(new DotNetReactorCflowDeobfuscator());
					list.Add(new DotNetReactorCflowDeobfuscator2());
					list.Add(new MethodCallInliner(false));
				}
				return list;
			}
		}

		public Deobfuscator(Options options)
			: base(options) {
			this.options = options;

			if (options.RemoveNamespaces)
				RenamingOptions |= RenamingOptions.RemoveNamespaceIfOneType;
			else
				RenamingOptions &= ~RenamingOptions.RemoveNamespaceIfOneType;
			if (options.RenameShort)
				options.ValidNameRegex.Regexes.Insert(0, new NameRegex(DeobfuscatorInfo.SHORT_NAME_REGEX));
		}

		public override byte[] UnpackNativeFile(IPEImage peImage) {
			var data = new NativeImageUnpacker(peImage).Unpack();
			if (data == null)
				return null;

			unpackedNativeFile = true;
			ModuleBytes = data;
			return data;
		}

		public override void Initialize(ModuleDefMD module) => base.Initialize(module);

		static Regex isRandomName = new Regex(@"^[A-Z]{30,40}$");
		static Regex isRandomNameMembers = new Regex(@"^(?:[a-zA-Z0-9]{9,11}|[a-zA-Z0-9]{18,20})$");	// methods, fields, props, events
		static Regex isRandomNameTypes = new Regex(@"^[a-zA-Z0-9]{18,20}(?:`\d+)?$");	// types, namespaces

		bool CheckValidName(string name, Regex regex) {
			if (isRandomName.IsMatch(name))
				return false;
			if (regex.IsMatch(name)) {
				if (RandomNameChecker.IsRandom(name))
					return false;
				if (!RandomNameChecker.IsNonRandom(name))
					return false;
			}
			return CheckValidName(name);
		}

		public override bool IsValidNamespaceName(string ns) {
			if (ns == null)
				return false;
			if (ns.Contains("."))
				return base.IsValidNamespaceName(ns);
			return CheckValidName(ns, isRandomNameTypes);
		}

		bool Generated(string name) => readableNames?.IsGenerated(name) == true;

		public override bool IsValidTypeName(string name) => name != null && CheckValidName(name, isRandomNameTypes) && !Generated(name);
		public override bool IsValidMethodName(string name) => name != null && CheckValidName(name, isRandomNameMembers) && !Generated(name);
		public override bool IsValidPropertyName(string name) => name != null && CheckValidName(name, isRandomNameMembers) && !Generated(name);
		public override bool IsValidEventName(string name) => name != null && CheckValidName(name, isRandomNameMembers) && !Generated(name);
		public override bool IsValidFieldName(string name) => name != null && CheckValidName(name, isRandomNameMembers) && !Generated(name);
		public override bool IsValidGenericParamName(string name) => name != null && CheckValidName(name, isRandomNameMembers);
		public override bool IsValidMethodArgName(string name) => name != null && CheckValidName(name, isRandomNameMembers) && readableNames?.IsGeneratedArgName(name) != true;
		public override bool IsValidMethodReturnArgName(string name) => string.IsNullOrEmpty(name) || CheckValidName(name, isRandomNameMembers);
		public override bool IsValidResourceKeyName(string name) => name != null && CheckValidName(name, isRandomNameMembers);

		protected override int DetectInternal() {
			int val = 0;

			int sum = ToInt32(methodsDecrypter.Detected) +
					ToInt32(stringDecrypter.Detected) +
					ToInt32(booleanDecrypter.Detected) +
					ToInt32(assemblyResolver.Detected) +
					ToInt32(resourceResolver.Detected) +
					ToInt32(devirtualizer.Detected) +
					ToInt32(rvmDevirtualizer.Detected);
			if (sum > 0)
				val += 100 + 10 * (sum - 1);

			if (sum == 0) {
				if (HasMetadataStream("#GUlD") && HasMetadataStream("#Blop"))
					val += 10;
			}

			return val;
		}

		protected override void ScanForObfuscator() {
			methodsDecrypter = new MethodsDecrypter(module);
			methodsDecrypter.Find();
			proxyCallFixer = new ProxyCallFixer(module, DeobfuscatedFile);
			proxyCallFixer.FindDelegateCreator(module);
			devirtualizer = new Devirtualizer(DeobfuscatedFile, module);
			devirtualizer.Find();
			rvmDevirtualizer = new rvm.RvmDevirtualizer(module);
			rvmDevirtualizer.Find();
			stringDecrypter = new StringDecrypter(module);
			stringDecrypter.Find(DeobfuscatedFile);
			booleanDecrypter = new BooleanDecrypter(module);
			booleanDecrypter.Find();
			assemblyResolver = new AssemblyResolver(module);
			assemblyResolver.Find(DeobfuscatedFile);
			obfuscatorName = DetectVersion();
			if (unpackedNativeFile)
				obfuscatorName += " (native)";
			resourceResolver = new ResourceResolver(module);
			resourceResolver.Find(DeobfuscatedFile);
		}

		string DetectVersion() {
			/*
			Methods decrypter locals (not showing its own types):
			3.7.0.3:
					"System.Byte[]"
					"System.Int32"
					"System.Int32[]"
					"System.IntPtr"
					"System.IO.BinaryReader"
					"System.IO.MemoryStream"
					"System.Object"
					"System.Reflection.Assembly"
					"System.Security.Cryptography.CryptoStream"
					"System.Security.Cryptography.ICryptoTransform"
					"System.Security.Cryptography.RijndaelManaged"
					"System.String"

			3.9.8.0:
			-		"System.Int32[]"
			+		"System.Diagnostics.StackFrame"

			4.0.0.0: (jitter)
			-		"System.Diagnostics.StackFrame"
			-		"System.Object"
			+		"System.Boolean"
			+		"System.Collections.IEnumerator"
			+		"System.Delegate"
			+		"System.Diagnostics.Process"
			+		"System.Diagnostics.ProcessModule"
			+		"System.Diagnostics.ProcessModuleCollection"
			+		"System.IDisposable"
			+		"System.Int64"
			+		"System.UInt32"
			+		"System.UInt64"

			4.1.0.0: (jitter)
			+		"System.Reflection.Assembly"

			4.3.1.0: (jitter)
			+		"System.Byte&"
			*/

			if (devirtualizer.Detected) {
				if (devirtualizer.StreamHasPrependedByte)
					return DeobfuscatorInfo.THE_NAME + " >= 7.0"; // not sure when exactly this was introduced, might also be 7.3
				return DeobfuscatorInfo.THE_NAME + " >= 6.2";
			}

			LocalTypes localTypes;
			int minVer = -1;
			foreach (var info in stringDecrypter.DecrypterInfos) {
				if (info.key == null)
					continue;
				localTypes = new LocalTypes(info.method);
				if (!localTypes.Exists("System.IntPtr"))
					return DeobfuscatorInfo.THE_NAME + " <= 3.7";
				minVer = 3800;
				break;
			}

			if (methodsDecrypter.DecrypterTypeVersion != DnrDecrypterType.V1)
				return DeobfuscatorInfo.THE_NAME;

			if (methodsDecrypter.Method == null) {
				if (minVer >= 3800)
					return DeobfuscatorInfo.THE_NAME + " >= 3.8";
				return DeobfuscatorInfo.THE_NAME;
			}
			localTypes = new LocalTypes(methodsDecrypter.Method);

			if (localTypes.Exists("System.Int32[]")) {
				if (minVer >= 3800)
					return DeobfuscatorInfo.THE_NAME + " 3.8.4.1 - 3.9.0.1";
				return DeobfuscatorInfo.THE_NAME + " <= 3.9.0.1";
			}
			if (!localTypes.Exists("System.Diagnostics.Process")) {	// If < 4.0
				if (localTypes.Exists("System.Diagnostics.StackFrame"))
					return DeobfuscatorInfo.THE_NAME + " 3.9.8.0";
			}

			var compileMethod = MethodsDecrypter.FindDnrCompileMethod(methodsDecrypter.Method.DeclaringType);
			if (compileMethod == null) {
				DeobfuscatedFile.Deobfuscate(methodsDecrypter.Method);
				if (!MethodsDecrypter.IsNewer45Decryption(methodsDecrypter.Method))
					return DeobfuscatorInfo.THE_NAME + " < 4.0";
				return DeobfuscatorInfo.THE_NAME + " 4.5+";
			}
			DeobfuscatedFile.Deobfuscate(compileMethod);
			bool compileMethodHasConstant_0x70000000 = DeobUtils.HasInteger(compileMethod, 0x70000000);	// 4.0-4.1
			DeobfuscatedFile.Deobfuscate(methodsDecrypter.Method);
			bool hasCorEnableProfilingString = FindString(methodsDecrypter.Method, "Cor_Enable_Profiling");	// 4.1-4.4
			bool hasCatchString = FindString(methodsDecrypter.Method, "catch: ");	// <= 4.7

			if (compileMethodHasConstant_0x70000000) {
				if (hasCorEnableProfilingString)
					return DeobfuscatorInfo.THE_NAME + " 4.1";
				return DeobfuscatorInfo.THE_NAME + " 4.0";
			}
			if (!hasCorEnableProfilingString) {
				bool callsReverse = DotNetUtils.CallsMethod(methodsDecrypter.Method, "System.Void System.Array::Reverse(System.Array)");
				if (!callsReverse)
					return DeobfuscatorInfo.THE_NAME + " 4.0 - 4.4";

				int numIntPtrSizeCompares = CountCompareSystemIntPtrSize(methodsDecrypter.Method);
				bool hasSymmetricAlgorithm = new LocalTypes(methodsDecrypter.Method).Exists("System.Security.Cryptography.SymmetricAlgorithm");
				if (module.IsClr40) {
					switch (numIntPtrSizeCompares) {
					case 7:
					case 9: return DeobfuscatorInfo.THE_NAME + " 4.5";
					case 10:
						if (!hasSymmetricAlgorithm)
							return DeobfuscatorInfo.THE_NAME + " 4.6";
						if (hasCatchString)
							return DeobfuscatorInfo.THE_NAME + " 4.7";
						return DeobfuscatorInfo.THE_NAME + " 4.8";
					}
				}
				else {
					switch (numIntPtrSizeCompares) {
					case 6:
					case 8: return DeobfuscatorInfo.THE_NAME + " 4.5";
					case 9:
						if (!hasSymmetricAlgorithm)
							return DeobfuscatorInfo.THE_NAME + " 4.6";
						if (hasCatchString)
							return DeobfuscatorInfo.THE_NAME + " 4.7";
						return DeobfuscatorInfo.THE_NAME + " 4.8";
					}
				}

				// Should never be reached unless it's a new version
				return DeobfuscatorInfo.THE_NAME + " 4.5+";
			}

			// 4.2-4.4

			if (!localTypes.Exists("System.Byte&"))
				return DeobfuscatorInfo.THE_NAME + " 4.2";

			localTypes = new LocalTypes(compileMethod);
			if (localTypes.Exists("System.Object"))
				return DeobfuscatorInfo.THE_NAME + " 4.4";
			return DeobfuscatorInfo.THE_NAME + " 4.3";
		}

		static int CountCompareSystemIntPtrSize(MethodDef method) {
			if (method == null || method.Body == null)
				return 0;
			int count = 0;
			var instrs = method.Body.Instructions;
			for (int i = 1; i < instrs.Count - 1; i++) {
				var ldci4 = instrs[i];
				if (!ldci4.IsLdcI4() || ldci4.GetLdcI4Value() != 4)
					continue;
				if (!instrs[i + 1].IsConditionalBranch())
					continue;
				var call = instrs[i - 1];
				if (call.OpCode.Code != Code.Call)
					continue;
				var calledMethod = call.Operand as MemberRef;
				if (calledMethod == null || calledMethod.FullName != "System.Int32 System.IntPtr::get_Size()")
					continue;

				count++;
			}
			return count;
		}

		static bool FindString(MethodDef method, string s) {
			foreach (var cs in DotNetUtils.GetCodeStrings(method)) {
				if (cs == s)
					return true;
			}
			return false;
		}

		public override bool GetDecryptedModule(int count, ref byte[] newFileData, ref DumpedMethods dumpedMethods) {
			if (count != 0)
				return false;
			fileData = ModuleBytes ?? DeobUtils.ReadModule(module);
			peImage = new MyPEImage(fileData);

			if (!options.DecryptMethods)
				return false;

			var tokenToNativeCode = new Dictionary<uint,byte[]>();
			methodsDecrypter.DeepDeobfuscator = DeepDeobfuscateMethod;
			if (!methodsDecrypter.Decrypt(peImage, DeobfuscatedFile, ref dumpedMethods, tokenToNativeCode, unpackedNativeFile))
				return false;

			newFileData = fileData;
			return true;
		}

		public override IDeobfuscator ModuleReloaded(ModuleDefMD module) {
			FreePEImage();
			var newOne = new Deobfuscator(options);
			newOne.SetModule(module);
			newOne.fileData = fileData;
			newOne.peImage = new MyPEImage(fileData);
			newOne.methodsDecrypter = new MethodsDecrypter(module, methodsDecrypter);
			newOne.proxyCallFixer = new ProxyCallFixer(module, proxyCallFixer);
			newOne.devirtualizer = new Devirtualizer(DeobfuscatedFile, module);
			newOne.devirtualizer.Find();
			newOne.rvmDevirtualizer = new rvm.RvmDevirtualizer(module);
			newOne.rvmDevirtualizer.Find();
			newOne.stringDecrypter = new StringDecrypter(module, stringDecrypter);
			newOne.booleanDecrypter = new BooleanDecrypter(module, booleanDecrypter);
			newOne.assemblyResolver = new AssemblyResolver(module, assemblyResolver);
			newOne.resourceResolver = new ResourceResolver(module, resourceResolver);
			newOne.methodsDecrypter.Reloaded();
			return newOne;
		}

		void FreePEImage() {
			if (peImage != null)
				peImage.Dispose();
			peImage = null;
		}

		void RemoveMethods() {
			if (methodsDecrypter.Method != null && options.DecryptMethods) {
				AddEntryPointCallToBeRemoved(methodsDecrypter.Method);
			}

			MethodDef antiTamper = null;
			MethodDef antiDebug = null;

			foreach (var type in module.GetTypes()) {
				foreach (var method in type.Methods) {
					if (!method.HasBody) continue;

					foreach (var str in DotNetUtils.GetCodeStrings(method)) {
						if (str == " is tampered.") {
							antiTamper = method;
							AddMethodToBeRemoved(antiTamper, "Anti tamper method");
							break;
						}

						if (str == "Debugger Detected") {
							antiDebug = method;
							AddMethodToBeRemoved(antiDebug, "Anti debug method");
							break;
						}
					}
				}
			}

			foreach (var type in module.GetTypes()) {
				foreach (var method in type.Methods) {
					if (!method.HasBody) continue;
					if (emptyClass?.Method != null)
						AddCallToBeRemoved(method, emptyClass.Method);

					if (antiTamper != null)
						AddCallToBeRemoved(method, antiTamper);

					if (antiDebug != null)
						AddCallToBeRemoved(method, antiDebug);

					if (methodsDecrypter.Method != null && options.DecryptMethods)
						AddCallToBeRemoved(method, methodsDecrypter.Method);

					// AntiILDASM
					var instr = method.Body.Instructions;

					for (int i = 0; i < instr.Count; i++) {
						if (instr[i].OpCode == OpCodes.Call && instr[i].Operand is null && instr[i + 1].IsStloc() && instr[i + 2].IsLdloc()) {
							instr[i].OpCode = OpCodes.Nop; // v6.0.0.0
							instr[i + 2].OpCode = OpCodes.Nop;
						}
						if (instr[i].OpCode == OpCodes.Call && instr[i].Operand is null) {
							instr[i].OpCode = OpCodes.Nop;
						}
					}
				}
			}
		}

		public override void DeobfuscateBegin() {
			base.DeobfuscateBegin();

			proxyCallFixer.Initialize();
			proxyCallFixer.Find();
			proxyCallFixer.DeobfuscateAll();

			if (devirtualizer.Detected && options.Devirtualize)
				devirtualizer.Devirtualize((DeobfuscatedFile as IObfuscatedFile)?.NewFilename, options.VmReport);
			if (rvmDevirtualizer.Detected && options.Devirtualize)
				rvmDevirtualizer.Devirtualize();

			// Inlines '<Module>{7212c6df-0f39-43d5-b7b8-3f24c0ebccff}'::m_1b8cd98d5e234215af7340e19a570660 references.
			var cflowInliner = new CflowConstantsInliner(module, DeobfuscatedFile);
			cflowInliner.InlineAllConstants();
			AddTypeToBeRemoved(cflowInliner.Type, "Cflow constants type");

			// After devirtualization, so recovered bodies are covered, and after constant inlining, which
			// can turn a field load into the constant the bookkeeping needs.
			UnflattenStateMachines();

			// Initialize the boolean decrypter/inliner BEFORE string decryption. Some builds guard the
			// split-keystream string-decrypter key behind boolean opaque predicates; the key extraction
			// (via DeepDeobfuscateMethod) can only fold those away once booleanValueInliner is ready.
			booleanDecrypter.Initialize(fileData, DeobfuscatedFile);
			booleanValueInliner = new BooleanValueInliner();
			emptyClass = new EmptyClass(module);

			if (options.DecryptBools) {
				booleanValueInliner.Add(booleanDecrypter.Method, (method, gim, args) => {
					return booleanDecrypter.Decrypt((int)args[0]);
				});
			}

			bool decryptStrings = Operations.DecryptStrings == OpDecryptString.Static;
			if (decryptStrings) {
				stringDecrypter.DeepDeobfuscator = DeepDeobfuscateMethod;
				stringDecrypter.Initialize(peImage, fileData, DeobfuscatedFile, ref decryptStrings);
			}
			if (!stringDecrypter.Detected || !decryptStrings)
				FreePEImage();

			if (decryptStrings) {
				foreach (var info in stringDecrypter.DecrypterInfos) {
					staticStringInliner.Add(info.method, (method2, gim, args) => {
						return stringDecrypter.Decrypt(method2, (int)args[0]);
					});
				}
				if (stringDecrypter.OtherStringDecrypter != null) {
					staticStringInliner.Add(stringDecrypter.OtherStringDecrypter, (method2, gim, args) => {
						return stringDecrypter.Decrypt((string)args[0]);
					});
				}
			}
			DeobfuscatedFile.StringDecryptersAdded();

			metadataTokenObfuscator = new MetadataTokenObfuscator(module);
			antiStrongname = new AntiStrongName(GetDecrypterType());

			bool removeResourceResolver = false;
			if (options.DecryptResources) {
				resourceResolver.Initialize(DeobfuscatedFile, this);
				DecryptResources();
				if (options.InlineMethods && !resourceResolver.HasExternalMethodReferences) {
					AddTypeToBeRemoved(resourceResolver.Type, "Resource decrypter type");
					removeResourceResolver = true;
				}
				AddEntryPointCallToBeRemoved(resourceResolver.InitMethod);
				AddCctorInitCallToBeRemovedDeep(resourceResolver.InitMethod);
			}
			if (resourceResolver.Detected && !removeResourceResolver && !resourceResolver.FoundResource)
				canRemoveDecrypterType = false;	// There may be calls to its .ctor

			//if (Operations.DecryptStrings != OpDecryptString.None)
			//	AddResourceToBeRemoved(stringDecrypter.Resource, "Encrypted strings");
			//else
			//	canRemoveDecrypterType = false;

			if (options.DecryptMethods && !methodsDecrypter.HasNativeMethods) {
				AddResourceToBeRemoved(methodsDecrypter.Resource, "Encrypted methods");
				AddCctorInitCallToBeRemovedDeep(methodsDecrypter.Method);
			}
			else
				canRemoveDecrypterType = false;

			if (options.DecryptBools)
				AddResourceToBeRemoved(booleanDecrypter.Resource, "Encrypted booleans");
			else
				canRemoveDecrypterType = false;

			if (!options.RemoveAntiStrongName)
				canRemoveDecrypterType = false;

			// The inlined methods may contain calls to the decrypter class
			if (!options.InlineMethods)
				canRemoveDecrypterType = false;

			if (options.DumpEmbeddedAssemblies) {
				if (options.InlineMethods)
					AddTypeToBeRemoved(assemblyResolver.Type, "Assembly resolver");
				AddEntryPointCallToBeRemoved(assemblyResolver.InitMethod);
				AddCctorInitCallToBeRemovedDeep(assemblyResolver.InitMethod);
				DumpEmbeddedAssemblies();
			}

			// Removal is decided in DeobfuscateEnd once the per-method passes have rewritten the token calls:
			// a <Module> wrapper that forwards its argument cannot be rewritten (the token is not constant), and
			// removing the type while such a call survives writes a dangling `call null`, i.e. invalid IL.

			AddCctorInitCallToBeRemovedDeep(emptyClass.Method);
			AddCtorInitCallToBeRemoved(emptyClass.Method);
			AddEntryPointCallToBeRemoved(emptyClass.Method);
			if (options.InlineMethods)
				AddTypeToBeRemoved(emptyClass.Type, "Empty class");

			RemoveMethods();

			ComputeNeverWrittenStaticFields();

			startedDeobfuscating = true;
		}

		// Scan every method body for stsfld targets; any static FieldDef in the module NOT written by any
		// stsfld is "never written" and therefore permanently at its default value.
		void ComputeNeverWrittenStaticFields() {
			neverWrittenStaticFields = new HashSet<FieldDef>();
			if (!options.FoldOpaquePredicates)
				return;
			var written = new HashSet<FieldDef>();
			foreach (var type in module.GetTypes()) {
				foreach (var method in type.Methods) {
					if (method.Body == null)
						continue;
					foreach (var instr in method.Body.Instructions) {
						if (instr.OpCode.Code != Code.Stsfld)
							continue;
						var fd = ResolveToFieldDef(instr.Operand);
						if (fd != null)
							written.Add(fd);
					}
				}
			}
			foreach (var type in module.GetTypes()) {
				foreach (var field in type.Fields) {
					if (field.IsStatic && !written.Contains(field))
						neverWrittenStaticFields.Add(field);
				}
			}
		}

		void AddEntryPointCallToBeRemoved(MethodDef methodToBeRemoved) {
			var entryPoint = module.EntryPoint;
			AddCallToBeRemoved(entryPoint, methodToBeRemoved);
			foreach (var calledMethod in DotNetUtils.GetCalledMethods(module, entryPoint))
				AddCallToBeRemoved(calledMethod, methodToBeRemoved);
		}

		// AddCctorInitCallToBeRemoved only matches methods literally named .cctor, but .NET Reactor does not
		// always call its init methods straight from a cctor: it can route the call through a small <Module>
		// trampoline. The call then survives while the init method’s type is removed, and the dangling call is
		// written as `call null`, i.e. invalid IL. Mirror what AddEntryPointCallToBeRemoved already does for the
		// entry point and also strip the call from the methods the cctors call.
		void AddCctorInitCallToBeRemovedDeep(MethodDef methodToBeRemoved) {
			if (methodToBeRemoved == null)
				return;
			AddCctorInitCallToBeRemoved(methodToBeRemoved);
			foreach (var type in module.GetTypes()) {
				var cctor = type.FindStaticConstructor();
				if (cctor == null)
					continue;
				foreach (var calledMethod in DotNetUtils.GetCalledMethods(module, cctor))
					AddCallToBeRemoved(calledMethod, methodToBeRemoved);
			}
		}

		// Undo accumulator-driven control-flow flattening (see StateMachineUnflattener) in every method.
		// The rewrite only redirects branches and turns bookkeeping into nops, which the regular cflow
		// pass then removes along with the dead dispatchers. Each result must still have a consistent
		// evaluation stack; one that does not is put back exactly as it was.
		void UnflattenStateMachines() {
			if (!options.UnflattenStateMachines)
				return;
			int unflattened = 0, restored = 0;
			foreach (var type in module.GetTypes()) {
				foreach (var method in type.Methods) {
					if (!method.HasBody || method.Body.Instructions.Count == 0)
						continue;
					// Unflatten changes only opcodes and operands, never the instruction list itself.
					var instrs = method.Body.Instructions;
					var saved = new (OpCode opCode, object operand)[instrs.Count];
					for (int i = 0; i < instrs.Count; i++)
						saved[i] = (instrs[i].OpCode, instrs[i].Operand);
					HashSet<Instruction> neutralised;
					try {
						neutralised = StateMachineUnflattener.Unflatten(method);
					}
					catch (Exception) {
						neutralised = null;
					}
					bool changed = false;
					for (int i = 0; i < instrs.Count && !changed; i++)
						changed = instrs[i].OpCode != saved[i].opCode || instrs[i].Operand != saved[i].operand;
					if (!changed)
						continue;
					if (neutralised == null || !dnlib.DotNet.Writer.MaxStackCalculator.GetMaxStack(instrs, method.Body.ExceptionHandlers, out _)) {
						for (int i = 0; i < instrs.Count; i++) {
							instrs[i].OpCode = saved[i].opCode;
							instrs[i].Operand = saved[i].operand;
						}
						restored++;
						Logger.v("Not unflattening {0}: the result is not consistent", Utils.RemoveNewlines(method));
						continue;
					}
					unflattened++;
				}
			}
			if (unflattened + restored > 0)
				Logger.v("Unflattened {0} state-machine methods ({1} left as they were)", unflattened, restored);
		}

		void DecryptResources() {
			var rsrc = resourceResolver.MergeResources();
			if (rsrc == null)
				return;
			AddResourceToBeRemoved(rsrc, "Encrypted resources");
		}

		void DumpEmbeddedAssemblies() {
			if (!options.DumpEmbeddedAssemblies)
				return;
			foreach (var info in assemblyResolver.GetEmbeddedAssemblies(DeobfuscatedFile, this)) {
				var simpleName = Utils.GetAssemblySimpleName(info.name);
				DeobfuscatedFile.CreateAssemblyFile(info.resource.CreateReader().ToArray(), simpleName, null);
				AddResourceToBeRemoved(info.resource, $"Embedded assembly: {info.name}");
			}
		}

		public override bool DeobfuscateOther(Blocks blocks) => booleanValueInliner.Decrypt(blocks) > 0;

		// Memoizes the result of evaluating a parameterless static method to a constant load: a non-null
		// entry is the (opcode, operand) to inline in place of a `call M`; a present-but-null entry marks
		// a method already determined NOT to be a constant predicate (so we don't re-evaluate it).
		Dictionary<MethodDef, Instruction> predicateFoldCache = new Dictionary<MethodDef, Instruction>();

		// Stronger single-method deobfuscation than ISimpleDeobfuscator.Deobfuscate: it additionally folds
		// constant opaque-predicate calls, runs boolean-value inlining (DeobfuscateOther) and re-runs
		// control-flow deobfuscation, so opaque predicates guarding the split-keystream string-decrypter
		// key are folded away before the key is read. Handed to the string decrypter via
		// StringDecrypter.DeepDeobfuscator. Best-effort: any failure leaves the method untouched and the
		// caller falls back to plain extraction.
		void DeepDeobfuscateMethod(MethodDef method) => DeepDeobfuscateMethod(method, new HashSet<MethodDef>());

		void DeepDeobfuscateMethod(MethodDef method, HashSet<MethodDef> visited) {
			if (method == null || !method.HasBody || method.Body.Instructions.Count == 0)
				return;
			try {
				// Fold constant opaque-predicate calls IN PLACE first, so the now-constant conditions
				// collapse when the cflow pass below runs.
				FoldConstantPredicateCalls(method, visited);

				var blocks = new Blocks(method);
				var cflow = new BlocksCflowDeobfuscator(BlocksDeobfuscators);
				cflow.Initialize(blocks);
				cflow.Deobfuscate();
				// The methods decrypter runs before DeobfuscateBegin, so the boolean inliner may not exist yet.
				if (booleanValueInliner != null && DeobfuscateOther(blocks))
					cflow.Deobfuscate();
				blocks.RepartitionBlocks();
				blocks.GetCode(out var instructions, out var exceptionHandlers);
				DotNetUtils.RestoreBody(method, instructions, exceptionHandlers);
			}
			catch {
				// Leave the method as-is on any failure.
			}
		}

		// Some DNR builds guard the key-building stelem writes with calls to parameterless, static,
		// constant-returning opaque-predicate methods (e.g. `... ldnull; ldnull; ceq; ret` => always true,
		// or `... ldnull; ret` => always null) which de4dot's Reactor cflow does not fold. Replace each
		// such `call M` with the constant it always yields so the guarding branches become statically
		// foldable.
		void FoldConstantPredicateCalls(MethodDef method, HashSet<MethodDef> visited) {
			var instrs = method.Body.Instructions;
			for (int i = 0; i < instrs.Count; i++) {
				var instr = instrs[i];
				if (instr.OpCode.Code != Code.Call)
					continue;
				if (!(instr.Operand is MethodDef target) || target == method)
					continue;
				var constLoad = TryEvalConstantPredicate(target, visited);
				if (constLoad == null)
					continue;
				// Mutate in place (opcode + operand). Creating a new Instruction object would corrupt
				// branch/EH references that may point at this instruction.
				instr.OpCode = constLoad.OpCode;
				instr.Operand = constLoad.Operand;
			}
		}

		// Returns an ldc.i4/ldnull Instruction if M is a parameterless static method whose body reduces to
		// a single constant (int/bool or null) return; otherwise null. Recursively cleans M first so its
		// own predicate calls and branches collapse, then emulates the resulting branch-free body.
		Instruction TryEvalConstantPredicate(MethodDef m, HashSet<MethodDef> visited) {
			if (m == null || !m.HasBody || !m.IsStatic)
				return null;
			var sig = m.MethodSig;
			if (sig == null || sig.Params.Count != 0)
				return null;
			// Must push exactly one value (int/bool/object) so replacing `call M` keeps the stack balanced.
			if (sig.RetType == null || sig.RetType.ElementType == ElementType.Void)
				return null;

			if (predicateFoldCache.TryGetValue(m, out var cached))
				return cached;			// may be null == "known non-constant"
			if (!visited.Add(m))
				return null;			// cycle guard (do not cache: still being processed)
			if (visited.Count > 60) {	// bound total work/depth
				visited.Remove(m);
				return null;
			}

			Instruction result = null;
			try {
				// Clean M in place: folds M's own predicate calls and collapses its branches.
				DeepDeobfuscateMethod(m, visited);
				result = EvalStraightLineConstant(m);
			}
			catch {
				result = null;
			}
			finally {
				visited.Remove(m);
			}

			predicateFoldCache[m] = result;	// cache success or known-failure (null)
			return result;
		}

		// Read-only: emulates M's CURRENT (already-cleaned) body without mutating it, and returns the
		// ldc.i4/ldnull constant it always yields, or null if the body isn't straight-line or doesn't reduce
		// to a single int/bool/null constant. Reads of never-written static fields are treated as the field's
		// default value. Used both by TryEvalConstantPredicate (after cleaning) and by the end-of-assembly
		// dead-predicate census (on bodies the normal pipeline has already cleaned).
		Instruction EvalStraightLineConstant(MethodDef m) {
			if (m == null || !m.HasBody)
				return null;
			var instrs = m.Body.Instructions;
			Instruction retInstr = null;
			foreach (var instr in instrs) {
				var fc = instr.OpCode.FlowControl;
				if (fc == FlowControl.Return) {
					if (retInstr != null)
						return null;	// multiple rets => indeterminate
					retInstr = instr;
					continue;
				}
				// Anything that isn't straight-line (branch/throw/leftover call) => indeterminate.
				if (fc != FlowControl.Next && fc != FlowControl.Meta)
					return null;
			}
			if (retInstr == null)
				return null;

			var emu = new InstructionEmulator();
			emu.Initialize(m, m.Parameters, m.Body.Variables, m.Body.InitLocals, true);
			foreach (var instr in instrs) {
				if (instr == retInstr)
					break;
				if (instr.OpCode.Code == Code.Nop)
					continue;
				// A read of a never-written static field always yields the field's default value.
				// Feed that to the emulator directly so `field == null` predicates fold. Resolve the operand
				// to a FieldDef so reads of a generic type's own static field (a MemberRef over a TypeSpec)
				// are recognised too.
				if (instr.OpCode.Code == Code.Ldsfld) {
					var fd = ResolveToFieldDef(instr.Operand);
					if (fd != null && neverWrittenStaticFields != null && neverWrittenStaticFields.Contains(fd)) {
						var def = GetNeverWrittenFieldDefaultValue(fd);
						if (def == null)
							return null;
						emu.Push(def);
						continue;
					}
				}
				emu.Emulate(instr);
			}
			var tos = emu.Pop();
			if (tos is Int32Value iv && iv.AllBitsValid())
				return Instruction.CreateLdcI4(iv.Value);
			if (tos is NullValue)
				return OpCodes.Ldnull.ToInstruction();
			return null;
		}

		// The value a never-written static field always holds: 0 for a boolean/small-integer element type,
		// null for a reference/pointer/generic type. Returns null (indeterminate) for anything else (e.g.
		// floats, 64-bit ints, value-type structs) so we don't fold predicates we can't reason about.
		static Value GetNeverWrittenFieldDefaultValue(FieldDef field) {
			var sig = field.FieldSig?.Type;
			if (sig == null)
				return null;
			switch (sig.ElementType) {
			case ElementType.Boolean:
			case ElementType.Char:
			case ElementType.I1:
			case ElementType.U1:
			case ElementType.I2:
			case ElementType.U2:
			case ElementType.I4:
			case ElementType.U4:
				return new Int32Value(0);
			case ElementType.Class:
			case ElementType.Object:
			case ElementType.String:
			case ElementType.Array:
			case ElementType.SZArray:
			case ElementType.Ptr:
			case ElementType.ByRef:
			case ElementType.FnPtr:
			case ElementType.Var:
			case ElementType.MVar:
			case ElementType.GenericInst:
				return NullValue.Instance;
			default:
				return null;
			}
		}

		public override void DeobfuscateMethodBegin(Blocks blocks) {
			proxyCallFixer.Deobfuscate(blocks);
			FoldConstantPredicateCallSites(blocks);
		}

		// Assembly-wide folding of `call M` where M is a parameterless static method that always returns a
		// constant (an opaque predicate over never-written state). Runs BEFORE the cflow pass so the now
		// constant branch conditions collapse. Replacing an Instr with a fresh Instr is safe in the Blocks
		// model: branch targets are Block references, not instruction identities.
		void FoldConstantPredicateCallSites(Blocks blocks) {
			if (!options.FoldOpaquePredicates)
				return;
			foreach (var block in blocks.MethodBlocks.GetAllBlocks()) {
				var instrs = block.Instructions;
				for (int i = 0; i < instrs.Count; i++) {
					try {
						var instr = instrs[i];
						if (instr.OpCode.Code != Code.Call)
							continue;
						if (!(instr.Operand is MethodDef target))
							continue;
						var constLoad = TryEvalConstantPredicate(target, new HashSet<MethodDef>());
						if (constLoad == null)
							continue;
						Instruction repl;
						if (constLoad.OpCode == OpCodes.Ldnull)
							repl = OpCodes.Ldnull.ToInstruction();
						else
							repl = Instruction.CreateLdcI4(constLoad.GetLdcI4Value());
						instrs[i] = new Instr(repl);
						foldedPredicateMethods.Add(target);
					}
					catch {
						// A failure to fold one call must not abort method processing.
					}
				}
			}
		}

		public override void DeobfuscateMethodEnd(Blocks blocks) {
			metadataTokenObfuscator.Deobfuscate(blocks);
			FixTypeofDecrypterInstructions(blocks);
			RemoveAntiStrongNameCode(blocks);
			base.DeobfuscateMethodEnd(blocks);
		}

		void RemoveAntiStrongNameCode(Blocks blocks) {
			if (!options.RemoveAntiStrongName)
				return;
			if (antiStrongname.Remove(blocks))
				Logger.v("Removed anti strong name code");
		}

		TypeDef GetDecrypterType() => methodsDecrypter.DecrypterType ?? stringDecrypter.DecrypterType ?? booleanDecrypter.DecrypterType;

		void FixTypeofDecrypterInstructions(Blocks blocks) {
			var type = GetDecrypterType();
			if (type == null)
				return;

			foreach (var block in blocks.MethodBlocks.GetAllBlocks()) {
				var instructions = block.Instructions;
				for (int i = 0; i < instructions.Count; i++) {
					var instr = instructions[i];
					if (instr.OpCode.Code != Code.Ldtoken)
						continue;
					if (!new SigComparer().Equals(type, instr.Operand as ITypeDefOrRef))
						continue;
					instructions[i] = new Instr(OpCodes.Ldtoken.ToInstruction(blocks.Method.DeclaringType));
				}
			}
		}

		public override void DeobfuscateEnd() {
			FreePEImage();
			RemoveProxyDelegates(proxyCallFixer, false);
			RemoveInlinedMethods();
			if (options.RestoreTypes)
				new TypesRestorer(module).Deobfuscate();

			RemoveFoldedOpaquePredicates();

			if (options.InlineMethods) {
				if (IsTypeCalled(metadataTokenObfuscator.Type))
					Logger.v("Could not remove metadata token obfuscator type");
				else
					AddTypeToBeRemoved(metadataTokenObfuscator.Type, "Metadata token obfuscator");
			}

			var decrypterType = GetDecrypterType();
			if (canRemoveDecrypterType && IsTypeCalled(decrypterType))
				canRemoveDecrypterType = false;

			if (canRemoveDecrypterType)
				AddTypeToBeRemoved(decrypterType, "Decrypter type");
			else
				Logger.v("Could not remove decrypter type");

			if (rvmDevirtualizer.Detected && options.Devirtualize) {
				var cleanup = rvmDevirtualizer.Cleanup(new HashSet<TypeDef>(TypesToRemove));
				AddMethodsToBeRemoved(cleanup.Methods, "Register VM stub");
				AddTypesToBeRemoved(cleanup.Types, "Register VM runtime type");
				if (cleanup.RemoveResource)
					AddResourceToBeRemoved(rvmDevirtualizer.Resource, "Register VM program");
			}

			if (devirtualizer.CanRemoveType) {
				AddTypeToBeRemoved(devirtualizer.VMType, "VM type");
				AddResourceToBeRemoved(devirtualizer.Resource, "VM resource");
			}

			FixEntryPoint();

			// The protector's own types are about to be removed: learn its naming from them first.
			if (options.ReadableNames) {
				readableNames = ReadableNames.Learn(TypesToRemove.Concat(new[] { devirtualizer.VMType, decrypterType }));
				readableNames.Refine(module);
				if (readableNames.Active)
					Logger.v("DNR readable names: learnt {0} dictionary words and {1} argument names from the protector's types", readableNames.Vocabulary, readableNames.ArgNames);
			}

			base.DeobfuscateEnd();
		}

		// Resolve a call/ldftn operand to the MethodDef it targets, following MemberRef/MethodSpec (methods
		// on generic type instantiations). Returns the def only if it lives in this module.
		MethodDef ResolveToMethodDef(object operand) {
			if (operand is MethodDef md)
				return md;
			try {
				var resolved = (operand as IMethod)?.ResolveMethodDef();
				if (resolved != null && resolved.Module == module)
					return resolved;
			}
			catch { }
			return null;
		}

		// Resolve a field operand to the FieldDef it targets, following MemberRef (fields on generic type
		// instantiations). Returns the def only if it lives in this module.
		FieldDef ResolveToFieldDef(object operand) {
			if (operand is FieldDef fd)
				return fd;
			try {
				var resolved = (operand as IField)?.ResolveFieldDef();
				if (resolved != null && resolved.Module == module)
					return resolved;
			}
			catch { }
			return null;
		}

		// True if M is a safe-to-delete opaque predicate: a non-public, non-generic, parameterless static
		// method (not the entry point) whose already-cleaned body reduces to a single constant load. The
		// non-public restriction protects legitimate public API; the constant-body restriction protects any
		// method with side effects. Callers additionally require M to be unreferenced before removing it.
		bool IsRemovableConstantPredicate(MethodDef m, MethodDef entryPoint) {
			if (m == null || m == entryPoint || m.Body == null || !m.IsStatic || m.IsPublic || m.HasGenericParameters)
				return false;
			var sig = m.MethodSig;
			if (sig == null || sig.Params.Count != 0 || sig.RetType == null || sig.RetType.ElementType == ElementType.Void)
				return false;
			return EvalStraightLineConstant(m) != null;
		}

		// After the whole assembly has been processed and predicate calls folded, remove the now-dead
		// opaque-predicate methods and their never-written state fields, but ONLY when provably unreferenced.
		//
		// Empirically (against the .NET Reactor DLLs this targets) almost none of these predicate methods
		// still have a live call site by the time we get here: de4dot's normal cflow + method inliner have
		// already inlined/collapsed the guarding branches, leaving the predicate methods (and their state
		// fields) behind as orphan clutter. So removal cannot be gated purely on `foldedPredicateMethods`
		// (that set is tiny); instead we remove every non-public, parameterless, static method that
		// (a) provably reduces to a single constant load (an opaque predicate over never-written state) and
		// (b) has zero remaining references anywhere in the module. A constant-returning method with no
		// callers is dead code, so this is behaviour-preserving.
		void RemoveFoldedOpaquePredicates() {
			if (!options.FoldOpaquePredicates)
				return;

			// Pass 1: count method references (calls + ldftn) so we know which predicates are now callerless.
			// Resolve the operand to a MethodDef even when it is a MemberRef/MethodSpec (e.g. a call to a
			// method on a generic type instantiation) so callers of predicates on generic types are counted.
			var referencedMethods = new HashSet<MethodDef>();
			foreach (var type in module.GetTypes()) {
				foreach (var method in type.Methods) {
					if (method.Body == null)
						continue;
					foreach (var instr in method.Body.Instructions) {
						switch (instr.OpCode.Code) {
						case Code.Call:
						case Code.Callvirt:
						case Code.Ldftn:
						case Code.Ldvirtftn:
							var rmd = ResolveToMethodDef(instr.Operand);
							if (rmd != null)
								referencedMethods.Add(rmd);
							break;
						}
					}
				}
			}

			var entryPoint = module.EntryPoint;
			var methodsToRemove = new HashSet<MethodDef>();
			foreach (var type in module.GetTypes()) {
				foreach (var method in type.Methods) {
					if (referencedMethods.Contains(method))
						continue;			// still called / has its address taken
					if (!IsRemovableConstantPredicate(method, entryPoint))
						continue;
					methodsToRemove.Add(method);
				}
			}

			// Pass 2: for field removal, collect the never-written fields actually READ by a predicate
			// method we are about to remove (these are the genuine DNR state fields), and separately the
			// fields referenced by any surviving method body. A state field is removable only if it was
			// read by a removed predicate AND nothing that survives still references it. Tying removal to
			// the predicate pattern avoids nuking unreferenced const/enum-member literals (which also have
			// no stsfld and no ldsfld references, but must not be deleted).
			var stateFieldsReadByRemovedPredicates = new HashSet<FieldDef>();
			var referencedFields = new HashSet<FieldDef>();
			foreach (var type in module.GetTypes()) {
				foreach (var method in type.Methods) {
					if (method.Body == null)
						continue;
					bool beingRemoved = methodsToRemove.Contains(method);
					foreach (var instr in method.Body.Instructions) {
						switch (instr.OpCode.Code) {
						case Code.Ldsfld:
						case Code.Ldsflda:
						case Code.Stsfld:
						case Code.Ldfld:
						case Code.Ldflda:
						case Code.Stfld:
							var fd = ResolveToFieldDef(instr.Operand);
							if (fd != null) {
								if (beingRemoved) {
									if (neverWrittenStaticFields != null && neverWrittenStaticFields.Contains(fd))
										stateFieldsReadByRemovedPredicates.Add(fd);
								}
								else
									referencedFields.Add(fd);
							}
							break;
						}
					}
				}
			}

			int removedMethods = 0, removedFields = 0;
			foreach (var m in methodsToRemove) {
				AddMethodToBeRemoved(m, "DNR opaque predicate");
				removedMethods++;
			}
			foreach (var f in stateFieldsReadByRemovedPredicates) {
				if (!referencedFields.Contains(f)) {
					AddFieldToBeRemoved(f, "DNR opaque predicate state field");
					removedFields++;
				}
			}
			if (removedMethods > 0 || removedFields > 0)
				Logger.v("Removed {0} DNR opaque predicate method(s) and {1} state field(s)", removedMethods, removedFields);
		}

		void FixEntryPoint() {
			if (!module.IsClr1x)
				return;

			var ep = module.EntryPoint;
			if (ep == null)
				return;
			if (ep.MethodSig.GetParamCount() <= 1)
				return;

			ep.MethodSig = MethodSig.CreateStatic(ep.MethodSig.RetType, new SZArraySig(module.CorLibTypes.String));
			ep.ParamDefs.Clear();
			ep.Parameters.UpdateParameterTypes();
		}

		void RemoveInlinedMethods() {
			if (!options.InlineMethods || !options.RemoveInlinedMethods)
				return;
			FindAndRemoveInlinedMethods();
		}

		public override IEnumerable<int> GetStringDecrypterMethods() {
			var list = new List<int>();
			foreach (var info in stringDecrypter.DecrypterInfos)
				list.Add(info.method.MDToken.ToInt32());
			if (stringDecrypter.OtherStringDecrypter != null)
				list.Add(stringDecrypter.OtherStringDecrypter.MDToken.ToInt32());
			return list;
		}

		public override void OnWriterEvent(ModuleWriterBase writer, ModuleWriterEvent evt) {
			if (!options.DecryptMethods || !methodsDecrypter.HasNativeMethods)
				return;
			switch (evt) {
			case ModuleWriterEvent.Begin:
				// The decrypter assumes RVAs are unique so don't share any method bodies
				writer.TheOptions.ShareMethodBodies = false;
				break;

			case ModuleWriterEvent.MDBeginAddResources:
				methodsDecrypter.PrepareEncryptNativeMethods(writer);
				break;

			case ModuleWriterEvent.BeginWriteChunks:
				methodsDecrypter.EncryptNativeMethods(writer);
				break;
			}
		}

		protected override void Dispose(bool disposing) {
			if (disposing)
				FreePEImage();
			base.Dispose(disposing);
		}
	}
}
