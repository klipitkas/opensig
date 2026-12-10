------------------------- MODULE SigningConcurrency -------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Clients, Sessions

VARIABLES
    store,          \* Function: Sessions -> {"empty", "prepared", "expired", "consumed"}
    completedBy,    \* Function: Sessions -> SUBSET Clients (clients that succeeded)
    completedCount, \* Function: Sessions -> Nat
    lockHolder      \* "none" or c \in Clients

vars == <<store, completedBy, completedCount, lockHolder>>

Init ==
    /\ store = [s \in Sessions |-> "empty"]
    /\ completedBy = [s \in Sessions |-> {}]
    /\ completedCount = [s \in Sessions |-> 0]
    /\ lockHolder = "none"

\* Client acquires lock and creates a prepared session (/v1/prepare)
Prepare(c, s) ==
    /\ lockHolder = "none"
    /\ store[s] = "empty"
    /\ store' = [store EXCEPT ![s] = "prepared"]
    /\ UNCHANGED <<completedBy, completedCount, lockHolder>>

\* Session TTL expires before completion
Expire(s) ==
    /\ lockHolder = "none"
    /\ store[s] = "prepared"
    /\ store' = [store EXCEPT ![s] = "expired"]
    /\ UNCHANGED <<completedBy, completedCount, lockHolder>>

\* Client attempts atomic claim-and-delete under mutex (/v1/complete)
CompleteSuccess(c, s) ==
    /\ lockHolder = "none"
    /\ store[s] = "prepared"
    /\ store' = [store EXCEPT ![s] = "consumed"]
    /\ completedBy' = [completedBy EXCEPT ![s] = @ \union {c}]
    /\ completedCount' = [completedCount EXCEPT ![s] = @ + 1]
    /\ UNCHANGED lockHolder

\* Client attempts /v1/complete on missing, expired, or already-consumed session -> rejected
CompleteRejected(c, s) ==
    /\ lockHolder = "none"
    /\ store[s] \in {"empty", "expired", "consumed"}
    /\ UNCHANGED vars

Next ==
    \/ (\E c \in Clients, s \in Sessions : Prepare(c, s))
    \/ (\E s \in Sessions : Expire(s))
    \/ (\E c \in Clients, s \in Sessions : CompleteSuccess(c, s))
    \/ (\E c \in Clients, s \in Sessions : CompleteRejected(c, s))

\* --- Safety Invariants ---

InvTypeOK ==
    /\ \A s \in Sessions : store[s] \in {"empty", "prepared", "expired", "consumed"}
    /\ \A s \in Sessions : completedCount[s] \in 0..2
    /\ \A s \in Sessions : completedBy[s] \subseteq Clients

\* Every session can be completed AT MOST ONCE (prevents double-complete races)
InvSingleUse ==
    \A s \in Sessions : completedCount[s] <= 1

\* At most one client can ever succeed for a given session
InvNoDoubleOwnership ==
    \A s \in Sessions : Cardinality(completedBy[s]) <= 1

\* An expired session can NEVER have been completed
InvNoExpiredCompletion ==
    \A s \in Sessions : (store[s] = "expired") => (completedCount[s] = 0)

\* A consumed session has exactly 1 completion
InvConsumedMeansCompleted ==
    \A s \in Sessions : (store[s] = "consumed") <=> (completedCount[s] = 1)

Spec == Init /\ [][Next]_vars
=============================================================================
