using PqcDoctor;
using PqcDoctor.Experimental;

return DoctorCli.Run(args, ExperimentalProbes.Record(ThisMachine.Host()), Console.Out, Console.Error);
