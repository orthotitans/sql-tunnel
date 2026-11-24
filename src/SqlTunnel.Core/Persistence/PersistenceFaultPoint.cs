namespace SqlTunnel.Core.Persistence;

public enum PersistenceFaultPoint
{
    AfterTempWrite,
    AfterJournalWrite,
    AfterActiveSwap,
    AfterLkgUpdate,
    BeforeJournalCommit
}

public interface IPersistenceFaultInjector
{
    void OnStage(PersistenceFaultPoint point);
}
