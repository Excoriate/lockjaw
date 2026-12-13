----------------------------- MODULE Review -----------------------------
EXTENDS Naturals
CONSTANT Slots
VARIABLES evidence, gap, skipped, rosterConflict, page, scan,
          pending, seen, uncertain, conflict, answer, code
vars == <<evidence, gap, skipped, rosterConflict, page, scan,
          pending, seen, uncertain, conflict, answer, code>>

Kinds == {"absent", "verified", "pin-only", "unresolved", "redacted", "wrong"}
Init ==
    /\ evidence \in [Slots -> Kinds]
    /\ gap \in BOOLEAN /\ skipped \in BOOLEAN /\ rosterConflict \in BOOLEAN
    /\ page \in SUBSET Slots
    /\ scan \in {0, 1, 3, 4, 130}
    /\ pending = Slots
    /\ seen = FALSE /\ uncertain = FALSE /\ conflict = FALSE
    /\ answer = "pending" /\ code = 99

Visit(i) ==
    /\ i \in pending
    /\ pending' = pending \ {i}
    /\ seen' = (seen \/ evidence[i] \notin {"absent", "redacted"})
    /\ uncertain' = (uncertain \/ evidence[i] \in {"pin-only", "unresolved", "redacted"})
    /\ conflict' = (conflict \/ evidence[i] = "wrong")
    /\ UNCHANGED <<evidence, gap, skipped, rosterConflict, page, scan, answer, code>>

Publish ==
    /\ pending = {} /\ answer = "pending"
    /\ LET stopped == scan \in {3, 130}
           missing == ~seen \/ uncertain \/ skipped \/ gap \/ stopped
           result == IF conflict \/ rosterConflict THEN "mismatch"
                     ELSE IF missing THEN "unknown" ELSE "matched"
       IN /\ answer' = result
          /\ code' = IF stopped THEN scan
                     ELSE CASE result = "mismatch" -> 1
                            [] result = "unknown" -> 4
                            [] OTHER -> scan
    /\ UNCHANGED <<evidence, gap, skipped, rosterConflict, page, scan,
                   pending, seen, uncertain, conflict>>

Next == (\E i \in Slots : Visit(i)) \/ Publish \/ (answer # "pending" /\ UNCHANGED vars)

\* Check the decision against the entire input, independent of the fold.
Raw == {evidence[i] : i \in Slots}
Mismatch == rosterConflict \/ "wrong" \in Raw
Enough == /\ Raw \subseteq {"verified", "absent"} /\ "verified" \in Raw
          /\ ~gap /\ ~skipped /\ ~rosterConflict /\ scan \notin {3, 130}
AllRows == answer # "pending" => pending = {}
ConflictWins == answer # "pending" => ((answer = "mismatch") = Mismatch)
MatchNeedsProof == answer # "pending" => ((answer = "matched") = Enough)
UnknownOtherwise == answer # "pending" /\ ~Mismatch /\ ~Enough => answer = "unknown"
KeepStatus == answer # "pending" =>
              /\ (scan \in {3, 130} => code = scan)
              /\ (scan \notin {3, 130} /\ Mismatch => code = 1)
              /\ (Enough => code = scan)
              /\ (scan \notin {3, 130} /\ ~Mismatch /\ ~Enough => code = 4)
NoOffPageMatch == ~(answer = "matched" /\ code = 0 /\ page = {})
=============================================================================
