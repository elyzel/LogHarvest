using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace LogHarvest
{
    public static class WindowsBrowserSqlite
    {
        private const string Library = "winsqlite3.dll";
        private const int OpenReadOnly = 0x01;
        private const uint PrepareNoVirtualTables = 0x04;
        private const int Ok = 0;
        private const int Row = 100;
        private const int Done = 101;
        private const int Integer = 1;
        private const int Real = 2;
        private const int Text = 3;
        private const int Null = 5;

        public static IEnumerable<Dictionary<string, object>> Read(string path, string query)
        {
            IntPtr database = IntPtr.Zero;
            IntPtr statement = IntPtr.Zero;
            try
            {
                Check(sqlite3_open_v2(Encoding.UTF8.GetBytes(Path.GetFullPath(path) + "\0"),
                    out database, OpenReadOnly, IntPtr.Zero), database);
                Check(sqlite3_busy_timeout(database, 2500), database);
                byte[] sql = Encoding.UTF8.GetBytes(query + "\0");
                Check(sqlite3_prepare_v3(database, sql, sql.Length, PrepareNoVirtualTables,
                    out statement, IntPtr.Zero), database);
                if (statement == IntPtr.Zero || sqlite3_stmt_readonly(statement) == 0)
                    throw new InvalidOperationException("A read-only SQLite query is required.");

                string[] names = new string[sqlite3_column_count(statement)];
                for (int column = 0; column < names.Length; column++)
                    names[column] = ReadNullTerminated(sqlite3_column_name(statement, column));

                int result;
                while ((result = sqlite3_step(statement)) == Row)
                {
                    var row = new Dictionary<string, object>(names.Length);
                    for (int column = 0; column < names.Length; column++)
                        row.Add(names[column], ReadColumn(statement, column));
                    yield return row;
                }
                if (result != Done)
                    Check(result, database);
            }
            finally
            {
                if (statement != IntPtr.Zero)
                    sqlite3_finalize(statement);
                if (database != IntPtr.Zero)
                    sqlite3_close(database);
            }
        }

        private static object ReadColumn(IntPtr statement, int column)
        {
            switch (sqlite3_column_type(statement, column))
            {
                case Integer:
                    return sqlite3_column_int64(statement, column);
                case Real:
                    return sqlite3_column_double(statement, column);
                case Text:
                    IntPtr value = sqlite3_column_text(statement, column);
                    return ReadUtf8(value, sqlite3_column_bytes(statement, column));
                case Null:
                    return null;
                default:
                    throw new InvalidDataException("Unexpected SQLite column type in browser history.");
            }
        }

        private static string ReadNullTerminated(IntPtr value)
        {
            if (value == IntPtr.Zero)
                return string.Empty;
            int length = 0;
            while (Marshal.ReadByte(value, length) != 0)
                length++;
            return ReadUtf8(value, length);
        }

        private static string ReadUtf8(IntPtr value, int length)
        {
            if (length == 0)
                return string.Empty;
            byte[] bytes = new byte[length];
            Marshal.Copy(value, bytes, 0, length);
            return Encoding.UTF8.GetString(bytes);
        }

        private static void Check(int result, IntPtr database)
        {
            if (result == Ok)
                return;
            string message = database == IntPtr.Zero ? string.Empty : ReadNullTerminated(sqlite3_errmsg(database));
            var error = new IOException("Windows SQLite (" + result + "): " + message);
            error.Data["SQLiteResultCode"] = result;
            throw error;
        }

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_open_v2(byte[] path, out IntPtr database, int flags, IntPtr vfs);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_busy_timeout(IntPtr database, int milliseconds);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_prepare_v3(IntPtr database, byte[] sql, int length, uint flags, out IntPtr statement, IntPtr tail);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_stmt_readonly(IntPtr statement);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_step(IntPtr statement);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_finalize(IntPtr statement);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_close(IntPtr database);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr sqlite3_errmsg(IntPtr database);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_column_count(IntPtr statement);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr sqlite3_column_name(IntPtr statement, int column);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_column_type(IntPtr statement, int column);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern long sqlite3_column_int64(IntPtr statement, int column);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern double sqlite3_column_double(IntPtr statement, int column);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr sqlite3_column_text(IntPtr statement, int column);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_column_bytes(IntPtr statement, int column);
    }
}
