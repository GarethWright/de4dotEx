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
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using dnlib.DotNet;

#pragma warning disable SYSLIB0021, SYSLIB0022, SYSLIB0023, SYSLIB0045	// obsolete crypto types are exactly what these decrypters use

namespace de4dot.code.deobfuscators.dotNET_Reactor.v4 {
	// Executes framework methods for real on values the evaluator already knows.
	//
	// Some decrypters do their actual work inside the framework: they hash their own PE sections,
	// verify the hash against an RSA signature, and only then AES-decrypt the payload through a
	// CryptoStream. None of that is IL in the module, so interpreting cannot get through it - but the
	// inputs are all known values, so the framework can simply be asked.
	//
	// Nothing from the module is ever executed here, only framework code, and only for the types on
	// an explicit allow-list chosen for having no effects outside the process: symmetric ciphers,
	// hashes, RSA verification, in-memory streams, encodings. The single file-system allowance is
	// read-only access to the module's own file, which is what the integrity checks read. A type or
	// call not covered falls back to the evaluator's usual answer: Unknown, with anything handed to it
	// marked untrustworthy.
	partial class DispatchEvaluator {
		// A live framework object.
		// Poisoned once a call on it could not be made: the real object then no longer reflects what
		// the program would have done to it, so nothing more is asked of it. Without this a skipped
		// FromXmlString, say, leaves a random key in place and every later answer is confidently wrong.
		sealed class HostValue {
			public readonly object Real;
			public bool Poisoned;
			public HostValue(object real) => Real = real;
		}

		// A boxed value type. Kept distinct from the value itself because a box is always a non-null
		// reference, whatever it holds.
		sealed class BoxedValue {
			public readonly object Inner;
			public BoxedValue(object inner) => Inner = inner;
		}

		static readonly Dictionary<string, Type> hostTypes = CreateHostTypes();

		// The first framework calls that had to be refused, and why, for -vv.
		readonly List<string> hostRefusals = new List<string>();

		void RefuseHost(IMethod called, string why) {
			if (hostRefusals.Count < 8)
				hostRefusals.Add(called.FullName + ": " + why);
		}

		static Dictionary<string, Type> CreateHostTypes() {
			var types = new List<Type> {
				typeof(SymmetricAlgorithm), typeof(Aes), typeof(AesCryptoServiceProvider), typeof(AesManaged),
				typeof(Rijndael), typeof(RijndaelManaged), typeof(DES), typeof(DESCryptoServiceProvider),
				typeof(TripleDES), typeof(TripleDESCryptoServiceProvider), typeof(RC2), typeof(RC2CryptoServiceProvider),
				typeof(ICryptoTransform), typeof(CryptoStream), typeof(CryptoStreamMode), typeof(CipherMode), typeof(PaddingMode),
				typeof(HashAlgorithm), typeof(SHA1), typeof(SHA1CryptoServiceProvider), typeof(SHA1Managed),
				typeof(SHA256), typeof(SHA256Managed), typeof(MD5), typeof(MD5CryptoServiceProvider),
				typeof(AsymmetricAlgorithm), typeof(RSA), typeof(RSACryptoServiceProvider), typeof(CryptoConfig),
				typeof(Stream), typeof(MemoryStream), typeof(BinaryReader), typeof(SeekOrigin),
				typeof(Encoding), typeof(UTF8Encoding), typeof(UnicodeEncoding), typeof(ASCIIEncoding),
				typeof(BitConverter), typeof(Convert), typeof(Math),
				typeof(File), typeof(FileStream), typeof(FileMode), typeof(FileAccess), typeof(FileShare),
			};
			var map = new Dictionary<string, Type>();
			foreach (var type in types)
				map[type.FullName] = type;
			return map;
		}

		// Calls with effects outside this process, answered without being made.
		static bool IsInertCall(string fullName) {
			switch (fullName) {
			case "System.Security.Cryptography.RSACryptoServiceProvider::set_UseMachineKeyStore":
			case "System.Security.Cryptography.DSACryptoServiceProvider::set_UseMachineKeyStore":
				return true;
			default:
				return false;
			}
		}

		// Tries to run `called` in the framework. Returns false if it is not a call the bridge covers,
		// in which case the caller falls back to Unknown. On success `result` holds the converted
		// return value (when there is one).
		bool TryHostCall(IMethod called, bool isNewobj, object[] args, out object result) {
			result = UnknownValue.Instance;
			var declaring = called.DeclaringType?.FullName;
			if (declaring == null || !hostTypes.TryGetValue(declaring, out var type))
				return false;
			var name = called.Name.String;
			if (IsInertCall(declaring + "::" + name))
				return true;

			var sig = called.MethodSig;
			var paramTypes = new Type[sig.Params.Count];
			for (int i = 0; i < paramTypes.Length; i++) {
				paramTypes[i] = ToRuntimeType(sig.Params[i]);
				if (paramTypes[i] == null)
					return false;
			}

			int first = sig.HasThis && !isNewobj ? 1 : 0;
			object receiver = null;
			if (first == 1) {
				receiver = ToHostReceiver(args[0]);
				if (receiver == null) {
					RefuseHost(called, "receiver not known");
					return false;
				}
			}

			var hostArgs = new object[paramTypes.Length];
			for (int i = 0; i < paramTypes.Length; i++) {
				if (!ToHost(args[first + i], paramTypes[i], IsOutputOnly(declaring, name, i), out hostArgs[i])) {
					RefuseHost(called, "argument " + i + " not known (" + (args[first + i]?.GetType().Name ?? "null") + ")");
					return false;
				}
			}

			if (!IsPermitted(type, name, isNewobj, hostArgs))
				return false;

			object returned;
			try {
				if (isNewobj) {
					var ctor = type.GetConstructor(BindingFlags.Public | BindingFlags.Instance, null, paramTypes, null);
					if (ctor == null)
						return false;
					returned = type == typeof(RSACryptoServiceProvider) && paramTypes.Length == 0
						? NewEphemeralRsa()
						: ctor.Invoke(hostArgs);
				}
				else {
					var flags = BindingFlags.Public | (first == 1 ? BindingFlags.Instance : BindingFlags.Static);
					var method = (receiver?.GetType() ?? type).GetMethod(name, flags, null, paramTypes, null)
						?? type.GetMethod(name, flags, null, paramTypes, null);
					if (method == null)
						return false;
					returned = method.Invoke(receiver, hostArgs);
				}
			}
			catch (Exception) {
				// The framework threw, so the program would have taken an exception path this does not
				// follow. Anything handed over may have been partly written.
				foreach (var arg in args)
					Poison(arg);
				result = UnknownValue.Instance;
				return true;
			}

			// Arrays are passed by value into the framework; bring back whatever it wrote into them.
			for (int i = 0; i < paramTypes.Length; i++) {
				if (args[first + i] is ArrayValue tracked && hostArgs[i] is byte[] written)
					CopyBack(written, tracked);
			}

			bool returnsValue = isNewobj || sig.RetType.ElementType != ElementType.Void;
			if (returnsValue)
				result = FromHost(returned);
			return true;
		}

		// Output-only buffers may be handed over while their contents are still unknown: the call fills
		// them and never reads what was there.
		static bool IsOutputOnly(string declaring, string name, int param) {
			switch (declaring + "::" + name) {
			case "System.IO.Stream::Read":
			case "System.IO.MemoryStream::Read":
			case "System.IO.BinaryReader::Read":
			case "System.Security.Cryptography.CryptoStream::Read":
				return param == 0;
			case "System.Security.Cryptography.HashAlgorithm::TransformBlock":
			case "System.Security.Cryptography.ICryptoTransform::TransformBlock":
				return param == 3;
			default:
				return false;
			}
		}

		// The single file-system allowance: opening the module's own file for reading.
		bool IsPermitted(Type type, string name, bool isNewobj, object[] hostArgs) {
			if (type == typeof(File)) {
				if (name != "OpenRead" && name != "ReadAllBytes")
					return false;
				return hostArgs.Length == 1 && IsModuleFile(hostArgs[0] as string);
			}
			if (type == typeof(FileStream)) {
				if (!isNewobj)
					return true;	// methods on a stream we opened ourselves
				if (hostArgs.Length < 3 || !IsModuleFile(hostArgs[0] as string))
					return false;
				return hostArgs[1] is FileMode mode && mode == FileMode.Open &&
				       hostArgs[2] is FileAccess access && access == FileAccess.Read;
			}
			return true;
		}

		bool IsModuleFile(string path) =>
			!string.IsNullOrEmpty(path) && !string.IsNullOrEmpty(module.Location) &&
			string.Equals(Path.GetFullPath(path), Path.GetFullPath(module.Location), StringComparison.OrdinalIgnoreCase);

		// A key container that is never persisted: the default constructor may create one in the
		// machine or user store, which is an effect outside this process.
		static object NewEphemeralRsa() {
#if !NETFRAMEWORK
			if (!OperatingSystem.IsWindows())
				throw new PlatformNotSupportedException();
#endif
			return new RSACryptoServiceProvider(new CspParameters { Flags = CspProviderFlags.CreateEphemeralKey });
		}

		static Type ToRuntimeType(TypeSig sig) {
			sig = sig?.RemovePinnedAndModifiers();
			if (sig == null)
				return null;
			switch (sig.ElementType) {
			case ElementType.Boolean: return typeof(bool);
			case ElementType.Char: return typeof(char);
			case ElementType.I1: return typeof(sbyte);
			case ElementType.U1: return typeof(byte);
			case ElementType.I2: return typeof(short);
			case ElementType.U2: return typeof(ushort);
			case ElementType.I4: return typeof(int);
			case ElementType.U4: return typeof(uint);
			case ElementType.I8: return typeof(long);
			case ElementType.U8: return typeof(ulong);
			case ElementType.R4: return typeof(float);
			case ElementType.R8: return typeof(double);
			case ElementType.String: return typeof(string);
			case ElementType.Object: return typeof(object);
			case ElementType.I: return typeof(IntPtr);
			case ElementType.SZArray:
				var elem = ToRuntimeType(sig.Next);
				return elem == typeof(byte) || elem == typeof(char) || elem == typeof(int) ? elem.MakeArrayType() : null;
			case ElementType.Class:
			case ElementType.ValueType:
				return hostTypes.TryGetValue(sig.FullName, out var type) ? type : null;
			default:
				return null;
			}
		}

		object ToHostReceiver(object value) {
			switch (value) {
			case HostValue host: return host.Poisoned ? null : host.Real;
			case StreamValue stream: return stream.Poisoned ? null : stream.Real;
			case BinaryReaderValue reader: return reader.Stream == null || reader.Stream.Poisoned ? null : reader.Host ??= new BinaryReader(reader.Stream.Real);
			case StringValue text: return text.Value;
			default: return null;
			}
		}

		bool ToHost(object value, Type type, bool outputOnly, out object host) {
			host = null;
			if (value == null)
				return !type.IsValueType;
			if (value is BoxedValue boxed)
				value = boxed.Inner;
			if (type == typeof(object) && (value is int || value is long || value is double))
				return false;	// the box's real type is not known

			if (type.IsEnum) {
				if (!(value is int enumValue))
					return false;
				host = Enum.ToObject(type, enumValue);
				return true;
			}
			if (type.IsPrimitive) {
				try {
					switch (value) {
					case int i:
						host = type == typeof(bool) ? i != 0 : type == typeof(char) ? (char)i : Convert.ChangeType(ToUnsignedIfNeeded(type, i), type);
						return true;
					case long l:
						host = type == typeof(ulong) ? unchecked((ulong)l) : Convert.ChangeType(l, type);
						return true;
					case double d:
						host = Convert.ChangeType(d, type);
						return true;
					default:
						return false;
					}
				}
				catch (OverflowException) {
					return false;
				}
			}
			if (type == typeof(byte[]) || type == typeof(object) && value is ArrayValue) {
				if (!(value is ArrayValue arr) || arr.Poisoned || ElementSize(arr.ElemType) != 1)
					return false;
				if (arr.SetCount != arr.Length && !outputOnly)
					return false;
				var bytes = new byte[arr.Length];
				for (int i = 0; i < bytes.Length; i++)
					bytes[i] = (byte)arr.Elems[i];
				host = bytes;
				return true;
			}
			if (type == typeof(string)) {
				if (!(value is StringValue text))
					return false;
				host = text.Value;
				return true;
			}
			host = ToHostReceiver(value);
			return host != null && type.IsInstanceOfType(host);
		}

		static object ToUnsignedIfNeeded(Type type, int value) {
			if (type == typeof(uint)) return (uint)value;
			if (type == typeof(ushort)) return (ushort)value;
			if (type == typeof(byte)) return (byte)value;
			return value;
		}

		void CopyBack(byte[] written, ArrayValue tracked) {
			int count = Math.Min(written.Length, tracked.Length);
			for (int i = 0; i < count; i++)
				tracked.MarkSet(i, Truncate(tracked.ElemType, written[i]));
		}

		object FromHost(object value) {
			switch (value) {
			case null: return null;
			case bool b: return b ? 1 : 0;
			case byte v: return (int)v;
			case sbyte v: return (int)v;
			case short v: return (int)v;
			case ushort v: return (int)v;
			case char v: return (int)v;
			case int v: return v;
			case uint v: return unchecked((int)v);
			case long v: return v;
			case ulong v: return unchecked((long)v);
			case float v: return (double)v;
			case double v: return v;
			case string v: return new StringValue(v);
			case Enum v: return Convert.ToInt32(v);
			case byte[] bytes: {
				var arr = new ArrayValue(ElementType.U1, bytes.Length);
				for (int i = 0; i < bytes.Length; i++)
					arr.MarkSet(i, bytes[i]);
				createdArrays.Add(arr);
				return arr;
			}
			default:
				return value.GetType().IsValueType ? UnknownValue.Instance : new HostValue(value);
			}
		}
	}
}
