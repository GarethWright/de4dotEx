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
using System.Text.RegularExpressions;
using dnlib.DotNet;

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4 {
	// Recognises the "readable" names some .NET Reactor builds generate: compounds of dictionary words
	// (TransactionCompressor, SyncCentralGenerator, m_ChooserFunction, argument names like `res`, `asset`)
	// that pass any validity check, so de4dot would otherwise keep them and the output reads as
	// meaningful-sounding nonsense.
	//
	// The dictionary is learnt from names the protector certainly generated: its own types (the VM, the
	// decrypters and other runtime types removed during deobfuscation), their nested types and members.
	// A name is taken as generated when it splits into at least two words and every word is in that
	// dictionary; an argument name when it is one of the protector's own argument names. Genuine names
	// share some words with the dictionary but rarely consist of nothing else. Nothing is learnt, and
	// nothing reported, unless the protector's names really are word compounds.
	sealed class ReadableNames {
		static readonly Regex wordRegex = new Regex("[A-Z]?[a-z]+|[A-Z]+(?![a-z])");
		readonly HashSet<string> words = new HashSet<string>();
		readonly HashSet<string> argNames = new HashSet<string>();

		public bool Active { get; }
		public int Vocabulary => words.Count;

		ReadableNames(bool active) => Active = active;

		public static ReadableNames Learn(IEnumerable<TypeDef> protectorTypes) {
			var types = new List<TypeDef>();
			foreach (var type in protectorTypes.Where(t => t != null).Distinct())
				types.AddRange(new[] { type }.Concat(type.GetTypes()));
			var names = new List<string>();
			var args = new List<string>();
			foreach (var type in types.Distinct()) {
				names.Add(type.Name.String);
				names.AddRange(type.Fields.Select(f => f.Name.String));
				foreach (var method in type.Methods) {
					if (!method.IsSpecialName && !method.IsConstructor)
						names.Add(method.Name.String);
					args.AddRange(method.Parameters.Where(p => p.IsNormalMethodParameter && !string.IsNullOrEmpty(p.Name)).Select(p => p.Name));
				}
				names.AddRange(type.Properties.Select(p => p.Name.String));
				names.AddRange(type.Events.Select(e => e.Name.String));
			}
			names = names.Where(n => !string.IsNullOrEmpty(n) && !n.StartsWith("<") && !n.StartsWith(".")).ToList();

			// Only when the protector's own names are word compounds: most of them split into two or more
			// words of letters only. Random-character and unprintable names do not.
			int compounds = names.Count(n => Words(n) is { Count: >= 2 } w && string.Concat(w).Length >= Strip(n).Length - 1);
			if (names.Count < 20 || compounds < names.Count * 0.6)
				return new ReadableNames(false);

			var result = new ReadableNames(true);
			foreach (var name in names)
				foreach (var word in Words(name))
					result.words.Add(word);
			foreach (var arg in args)
				result.argNames.Add(arg);
			return result;
		}

		// A field like `m_ChooserFunction` or `_ConnectedField` is the words after its prefix.
		static string Strip(string name) => name.StartsWith("m_") ? name.Substring(2) : name.TrimStart('_');

		static List<string> Words(string name) {
			var stripped = Strip(name);
			int tick = stripped.IndexOf('`');
			if (tick >= 0)
				stripped = stripped.Substring(0, tick);
			return wordRegex.Matches(stripped).Cast<Match>().Select(m => m.Value.ToLowerInvariant()).ToList();
		}

		public bool IsGenerated(string name) {
			if (!Active || string.IsNullOrEmpty(name))
				return false;
			var words = Words(name);
			return words.Count >= 2 && words.All(this.words.Contains) && string.Concat(words).Length >= Strip(name).Split('`')[0].Length - 1;
		}

		// Argument names such as `value` or `item` are common in genuine code too: keep one only if the
		// methods using it are, by their own names, nearly all generated ones.
		public void Refine(ModuleDef module) {
			if (!Active)
				return;
			var uses = new Dictionary<string, (int generated, int other)>();
			foreach (var method in module.GetTypes().SelectMany(t => t.Methods)) {
				bool generated = IsGenerated(method.Name);
				foreach (var p in method.Parameters.Where(p => p.IsNormalMethodParameter && !string.IsNullOrEmpty(p.Name) && argNames.Contains(p.Name))) {
					uses.TryGetValue(p.Name, out var n);
					uses[p.Name] = generated ? (n.generated + 1, n.other) : (n.generated, n.other + 1);
				}
			}
			foreach (var entry in uses)
				if (entry.Value.other > (entry.Value.generated + entry.Value.other) / 10)
					argNames.Remove(entry.Key);
		}

		public int ArgNames => argNames.Count;

		public bool IsGeneratedArgName(string name) => Active && !string.IsNullOrEmpty(name) && (argNames.Contains(name) || IsGenerated(name));
	}
}
