using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace LogHarvest
{
    public static class RegistrySnapshot
    {
        private const uint FileNotFound = 2;
        private const uint NoMoreItems = 259;
        private const uint StringValue = 1;
        private const uint ExpandableStringValue = 2;
        private const uint DwordValue = 4;

        [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        public static extern int RegLoadAppKeyW(string file, out SafeRegistryHandle key, int access, int options, int reserved);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("offreg.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern uint OROpenHive(string file, out IntPtr key);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("offreg.dll", ExactSpelling = true)]
        private static extern uint ORCloseHive(IntPtr key);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("offreg.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern uint OROpenKey(IntPtr key, string name, out IntPtr result);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("offreg.dll", ExactSpelling = true)]
        private static extern uint ORCloseKey(IntPtr key);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("offreg.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern uint OREnumKey(IntPtr key, uint index, StringBuilder name, ref uint length,
            IntPtr keyClass, IntPtr classLength, IntPtr lastWriteTime);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("offreg.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern uint ORGetValue(IntPtr key, string subkey, string value, out uint type,
            [Out] byte[] data, ref uint length);

        public static IEnumerable<Dictionary<string, string>> ReadOfflineUninstall(string file)
        {
            return ReadOfflineKeys(file, new[] {
                @"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
            }, new[] { "DisplayName", "DisplayVersion", "Publisher", "InstallDate" });
        }

        public static IEnumerable<Dictionary<string, string>> ReadOfflineNetwork(string file)
        {
            return ReadOfflineKeys(file, new[] { "Network" }, new[] { "RemotePath", "ProviderName", "ProviderType" });
        }

        private static IEnumerable<Dictionary<string, string>> ReadOfflineKeys(string file, string[] branches, string[] values)
        {
            // The offline library does not replay transaction logs.
            using (var reader = new BinaryReader(File.OpenRead(file)))
            {
                const uint registrySignature = 0x66676572; // regf
                if (reader.BaseStream.Length < 12 || reader.ReadUInt32() != registrySignature)
                    throw new InvalidDataException("O hive possui cabeçalho inválido.");
                uint sequence = reader.ReadUInt32();
                uint savedSequence = reader.ReadUInt32();
                if (sequence != savedSequence)
                    throw new InvalidDataException("O hive precisa de recuperação por log de transações.");
            }

            IntPtr hive;
            Check(OROpenHive(file, out hive));
            try
            {
                foreach (string branch in branches)
                {
                    IntPtr parent;
                    uint status = OROpenKey(hive, branch, out parent);
                    if (status == FileNotFound)
                        continue;
                    Check(status);
                    try
                    {
                        var name = new StringBuilder(256);
                        for (uint index = 0; ; index++)
                        {
                            uint length = (uint)name.Capacity;
                            status = OREnumKey(parent, index, name, ref length, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                            if (status == NoMoreItems)
                                break;
                            Check(status);
                            string subkey = name.ToString();
                            string primaryValue = ReadValue(parent, subkey, values[0]);
                            if (String.IsNullOrWhiteSpace(primaryValue))
                                continue;
                            var entry = new Dictionary<string, string> { { "KeyName", subkey }, { values[0], primaryValue } };
                            for (int field = 1; field < values.Length; field++)
                                entry.Add(values[field], ReadValue(parent, subkey, values[field]));
                            yield return entry;
                        }
                    }
                    finally { ORCloseKey(parent); }
                }
            }
            finally { ORCloseHive(hive); }
        }

        private static string ReadValue(IntPtr key, string subkey, string value)
        {
            uint type, length = 0;
            uint status = ORGetValue(key, subkey, value, out type, null, ref length);
            if (status == FileNotFound)
                return null;
            Check(status);
            bool providerType = value == "ProviderType" && type == DwordValue && length == sizeof(uint);
            if (type != StringValue && type != ExpandableStringValue && !providerType)
                return null;
            // Leave room for a terminator when the stored string omitted it.
            var data = new byte[checked((int)length + sizeof(char))];
            length = (uint)data.Length;
            Check(ORGetValue(key, subkey, value, out type, data, ref length));
            if (providerType)
                return BitConverter.ToUInt32(data, 0).ToString(System.Globalization.CultureInfo.InvariantCulture);
            return Encoding.Unicode.GetString(data, 0, (int)length).TrimEnd('\0');
        }

        private static void Check(uint status)
        {
            if (status != 0)
                throw new Win32Exception((int)status);
        }
    }
}
