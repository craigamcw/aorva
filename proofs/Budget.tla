---------------------------- MODULE Budget ----------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Jobs, CapE, CapD, CostE, CostD
VARIABLES state, spentE, spentD, heldE, heldD
vars == <<state,spentE,spentD,heldE,heldD>>
Init == /\ state = [j \in Jobs |-> "new"]
        /\ spentE = 0 /\ spentD = 0 /\ heldE = 0 /\ heldD = 0
Reserve(j) == /\ state[j] = "new"
 /\ spentE+heldE+CostE[j] <= CapE /\ spentD+heldD+CostD[j] <= CapD
 /\ state' = [state EXCEPT ![j] = "reserved"]
 /\ heldE' = heldE+CostE[j] /\ heldD' = heldD+CostD[j]
 /\ UNCHANGED <<spentE,spentD>>
Start(j) == /\ state[j] = "reserved" /\ state' = [state EXCEPT ![j] = "running"]
 /\ UNCHANGED <<spentE,spentD,heldE,heldD>>
Cancel(j) == /\ state[j] = "reserved" /\ state' = [state EXCEPT ![j] = "cancelled"]
 /\ heldE' = heldE-CostE[j] /\ heldD' = heldD-CostD[j] /\ UNCHANGED <<spentE,spentD>>
Fail(j) == /\ state[j] = "running" /\ state' = [state EXCEPT ![j] = "uncertain"]
 /\ UNCHANGED <<spentE,spentD,heldE,heldD>>
Charge(j) == /\ state[j] \in {"running","uncertain"}
 /\ state' = [state EXCEPT ![j] = IF @ = "running" THEN "committed" ELSE "charged_uncertain"]
 /\ heldE' = heldE-CostE[j] /\ heldD' = heldD-CostD[j]
 /\ spentE' = spentE+CostE[j] /\ spentD' = spentD+CostD[j]
Next == \E j \in Jobs: Reserve(j) \/ Start(j) \/ Cancel(j) \/ Fail(j) \/ Charge(j)
Spec == Init /\ [][Next]_vars
Invariant == /\ spentE+heldE <= CapE /\ spentD+heldD <= CapD
 /\ spentE \in Nat /\ spentD \in Nat /\ heldE \in Nat /\ heldD \in Nat
=============================================================================
