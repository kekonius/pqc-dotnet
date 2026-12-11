using System.Security.Cryptography;
using PqcDoctor;

CapabilityRecord record = ThisMachine.Host().Record(ToolName.Stable,
[
    (CapabilityName.MLKem, MLKem.IsSupported),
    (CapabilityName.MLDsa, MLDsa.IsSupported),
]);

return DoctorCli.Run(args, record, Console.Out, Console.Error);
