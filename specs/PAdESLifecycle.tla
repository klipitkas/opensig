--------------------------- MODULE PAdESLifecycle ---------------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS MaxSigs

VARIABLES
    revCount,       \* Number of PDF revisions (starts at 1 for original content)
    sigs,           \* Sequence of records: [level, coveredRev, hasTS, valid, revoked]
    dssPresent,     \* Boolean: whether /DSS + /VRI has been appended
    tampered,       \* Boolean: whether bytes inside a signed ByteRange were altered
    origIntact      \* Boolean: whether original PDF bytes remain unmodified

vars == <<revCount, sigs, dssPresent, tampered, origIntact>>

Levels == {"B-B", "B-T", "B-LT"}

Init ==
    /\ revCount = 1
    /\ sigs = <<>>
    /\ dssPresent = FALSE
    /\ tampered = FALSE
    /\ origIntact = TRUE

\* Sign at PAdES-B-B (appends 1 incremental revision)
SignB ==
    /\ Len(sigs) < MaxSigs
    /\ ~tampered
    /\ revCount' = revCount + 1
    /\ sigs' = Append(sigs, [level |-> "B-B", coveredRev |-> revCount + 1, hasTS |-> FALSE, revoked |-> FALSE])
    /\ UNCHANGED <<dssPresent, tampered, origIntact>>

\* Sign at PAdES-B-T (appends 1 incremental revision with RFC 3161 timestamp)
SignT ==
    /\ Len(sigs) < MaxSigs
    /\ ~tampered
    /\ revCount' = revCount + 1
    /\ sigs' = Append(sigs, [level |-> "B-T", coveredRev |-> revCount + 1, hasTS |-> TRUE, revoked |-> FALSE])
    /\ UNCHANGED <<dssPresent, tampered, origIntact>>

\* Sign at PAdES-B-LT (appends signature revision + /DSS revision)
SignLT ==
    /\ Len(sigs) < MaxSigs
    /\ ~tampered
    /\ revCount' = revCount + 2
    /\ sigs' = Append(sigs, [level |-> "B-LT", coveredRev |-> revCount + 1, hasTS |-> TRUE, revoked |-> FALSE])
    /\ dssPresent' = TRUE
    /\ UNCHANGED <<tampered, origIntact>>

\* Extend an existing signed PDF to PAdES-B-LT by appending /DSS without altering earlier revisions
ExtendLT ==
    /\ Len(sigs) > 0
    /\ ~dssPresent
    /\ ~tampered
    /\ revCount' = revCount + 1
    /\ dssPresent' = TRUE
    /\ UNCHANGED <<sigs, tampered, origIntact>>

\* Adversary tampers with bytes inside a signed ByteRange
TamperByteRange ==
    /\ Len(sigs) > 0
    /\ ~tampered
    /\ tampered' = TRUE
    /\ origIntact' = FALSE
    /\ UNCHANGED <<revCount, sigs, dssPresent>>

\* Signer certificate of signature i is revoked
RevokeCert(i) ==
    /\ i \in 1..Len(sigs)
    /\ ~sigs[i].revoked
    /\ sigs' = [sigs EXCEPT ![i].revoked = TRUE]
    /\ UNCHANGED <<revCount, dssPresent, tampered, origIntact>>

\* Stuttering step once terminal / max reached so no spurious deadlock
Done ==
    /\ UNCHANGED vars

Next ==
    \/ SignB
    \/ SignT
    \/ SignLT
    \/ ExtendLT
    \/ TamperByteRange
    \/ (\E i \in 1..Len(sigs) : RevokeCert(i))
    \/ Done

\* Validation predicate matching pkg/pades/validate.go
DetectedLevel(s) ==
    IF s.hasTS /\ dssPresent THEN "B-LT"
    ELSE IF s.hasTS THEN "B-T"
    ELSE "B-B"

SigValid(s) ==
    /\ ~tampered
    /\ ~s.revoked
    /\ s.coveredRev <= revCount

DocValid ==
    /\ Len(sigs) > 0
    /\ \A i \in 1..Len(sigs) : SigValid(sigs[i])

\* --- Safety Invariants ---

InvTypeOK ==
    /\ revCount >= 1
    /\ Len(sigs) <= MaxSigs
    /\ dssPresent \in BOOLEAN
    /\ tampered \in BOOLEAN
    /\ origIntact \in BOOLEAN

\* Without tampering, original PDF bytes are never mutated by Sign or Extend
InvImmutableHistory ==
    (~tampered) => origIntact

\* Every signature covers a strictly increasing revision number within revCount
InvByteRangeMonotonic ==
    /\ \A i \in 1..Len(sigs) : sigs[i].coveredRev <= revCount
    /\ \A i, j \in 1..Len(sigs) : (i < j) => (sigs[i].coveredRev < sigs[j].coveredRev)

\* Tampering is ALWAYS detected by validation
InvTamperAlwaysDetected ==
    tampered => ~DocValid

\* Any revoked certificate causes validation to reject the document
InvRevokedAlwaysDetected ==
    (\E i \in 1..Len(sigs) : sigs[i].revoked) => ~DocValid

\* Detected PAdES level is always consistent with timestamp & /DSS presence
InvLevelConsistency ==
    \A i \in 1..Len(sigs) :
        /\ (DetectedLevel(sigs[i]) = "B-LT") <=> (sigs[i].hasTS /\ dssPresent)
        /\ (DetectedLevel(sigs[i]) = "B-T")  <=> (sigs[i].hasTS /\ ~dssPresent)
        /\ (DetectedLevel(sigs[i]) = "B-B")  <=> (~sigs[i].hasTS)

Spec == Init /\ [][Next]_vars
=============================================================================
