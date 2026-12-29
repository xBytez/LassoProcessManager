using LassoProcessManager.Models;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace LassoProcessManager.Helpers
{
    public static class IOPriorityHelper
    {
        private const int ProcessIoPriority = 33; // ProcessInformationClass.ProcessIoPriority (0x21)
        private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        private const uint TOKEN_QUERY = 0x0008;
        private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        private const string SE_INC_BASE_PRIORITY_NAME = "SeIncreaseBasePriorityPrivilege";

        private static readonly object PrivilegeLock = new();
        private static bool increaseBasePriorityAttempted;

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID Luid;
            public uint Attributes;
        }

        [DllImport("ntdll.dll")]
        private static extern int NtSetInformationProcess(
            IntPtr processHandle,
            int processInformationClass,
            ref uint processInformation,
            int processInformationLength);

        [DllImport("ntdll.dll")]
        private static extern int NtQueryInformationProcess(
            IntPtr processHandle,
            int processInformationClass,
            out uint processInformation,
            int processInformationLength,
            out int returnLength);

        [DllImport("ntdll.dll")]
        private static extern int RtlNtStatusToDosError(int status);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(
            IntPtr processHandle,
            uint desiredAccess,
            out IntPtr tokenHandle);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool LookupPrivilegeValue(
            string? lpSystemName,
            string lpName,
            out LUID lpLuid);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(
            IntPtr tokenHandle,
            bool disableAllPrivileges,
            ref TOKEN_PRIVILEGES newState,
            uint bufferLength,
            IntPtr previousState,
            IntPtr returnLength);

        public static void SetIoPriority(Process process, IoPriority priority)
        {
            if (priority == IoPriority.High)
            {
                EnsureIncreaseBasePriorityPrivilege();
            }

            uint ioPriority = (uint)priority;
            int status = NtSetInformationProcess(process.Handle, ProcessIoPriority, ref ioPriority, sizeof(uint));
            if (status != 0)
            {
                throw new Win32Exception(RtlNtStatusToDosError(status));
            }
        }

        public static IoPriority GetIoPriority(Process process)
        {
            int status = NtQueryInformationProcess(process.Handle, ProcessIoPriority, out uint ioPriority, sizeof(uint), out _);
            if (status != 0)
            {
                throw new Win32Exception(RtlNtStatusToDosError(status));
            }

            return (IoPriority)ioPriority;
        }

        private static void EnsureIncreaseBasePriorityPrivilege()
        {
            if (increaseBasePriorityAttempted)
            {
                return;
            }

            lock (PrivilegeLock)
            {
                if (increaseBasePriorityAttempted)
                {
                    return;
                }

                increaseBasePriorityAttempted = true;

                if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out IntPtr tokenHandle))
                {
                    return;
                }

                try
                {
                    if (!LookupPrivilegeValue(null, SE_INC_BASE_PRIORITY_NAME, out LUID luid))
                    {
                        return;
                    }

                    var tp = new TOKEN_PRIVILEGES
                    {
                        PrivilegeCount = 1,
                        Luid = luid,
                        Attributes = SE_PRIVILEGE_ENABLED
                    };

                    AdjustTokenPrivileges(tokenHandle, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
                }
                finally
                {
                    CloseHandle(tokenHandle);
                }
            }
        }
    }
}
