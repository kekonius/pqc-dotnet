using System.Security.Cryptography;
using PqcDoctor;

CapabilityRecord record = ThisMachine.Host().Record("pqc-doctor",
[
    (nameof(MLKem), MLKem.IsSupported),
    (nameof(MLDsa), MLDsa.IsSupported),
]);

return DoctorCli.Run(args, record, Console.Out, Console.Error);
