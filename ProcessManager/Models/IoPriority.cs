namespace LassoProcessManager.Models
{
    /// <summary>
    /// Windows IO_PRIORITY_HINT values for NtSetInformationProcess(ProcessIoPriority).
    /// </summary>
    public enum IoPriority : uint
    {
        VeryLow = 0,
        Low = 1,
        Normal = 2,
        High = 3
    }
}