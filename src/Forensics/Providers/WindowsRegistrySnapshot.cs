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
                foreach (var prefix in new[] { @"Software", @"Software\WOW6432Node" })
                {
                    IntPtr uninstall;
                    uint status = OROpenKey(hive, prefix + @"\Microsoft\Windows\CurrentVersion\Uninstall", out uninstall);
                    if (status == FileNotFound)
                        continue;
                    Check(status);
                    try
                    {
                        var name = new StringBuilder(256);
                        for (uint index = 0; ; index++)
                        {
                            uint length = (uint)name.Capacity;
                            status = OREnumKey(uninstall, index, name, ref length, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                            if (status == NoMoreItems)
                                break;
                            Check(status);
                            string subkey = name.ToString();
                            string displayName = ReadString(uninstall, subkey, "DisplayName");
                            if (String.IsNullOrWhiteSpace(displayName))
                                continue;
                            yield return new Dictionary<string, string>
                            {
                                { "DisplayName", displayName },
                                { "DisplayVersion", ReadString(uninstall, subkey, "DisplayVersion") },
                                { "Publisher", ReadString(uninstall, subkey, "Publisher") },
                                { "InstallDate", ReadString(uninstall, subkey, "InstallDate") }
                            };
                        }
                    }
                    finally { ORCloseKey(uninstall); }
                }
            }
            finally { ORCloseHive(hive); }
        }

        private static string ReadString(IntPtr key, string subkey, string value)
        {
            uint type, length = 0;
            uint status = ORGetValue(key, subkey, value, out type, null, ref length);
            if (status == FileNotFound)
                return null;
            Check(status);
            if (type != StringValue && type != ExpandableStringValue)
                return null;
            // Leave room for a terminator when the stored string omitted it.
            var data = new byte[checked((int)length + sizeof(char))];
            length = (uint)data.Length;
            Check(ORGetValue(key, subkey, value, out type, data, ref length));
            return Encoding.Unicode.GetString(data, 0, (int)length).TrimEnd('\0');
        }

        private static void Check(uint status)
        {
            if (status != 0)
                throw new Win32Exception((int)status);
        }
    }
}
