----------------------------- MODULE Outcome -----------------------------
EXTENDS Naturals

\* One listing has already returned Repos. Its terminal page is still pending.
\* Each selected repository has two paths. "files" counts reconciled paths.
CONSTANT Repos
VARIABLES phase, discovery, rows, partialOK, cancelled, late, report, status
vars == <<phase, discovery, rows, partialOK, cancelled, late, report, status>>

Init ==
    /\ phase = "collect"
    /\ discovery = "pending"
    /\ rows = [r \in Repos |-> [stage |-> "queued", files |-> 0,
                                  gap |-> FALSE, finding |-> "none"]]
    /\ partialOK \in BOOLEAN
    /\ cancelled = FALSE
    /\ late = FALSE
    /\ report = "absent"
    /\ status = 99  \* Internal sentinel, never returned as an exit code.

EndListing ==
    /\ phase = "collect" /\ discovery = "pending"
    /\ discovery' \in {"complete", "incomplete"}
    /\ UNCHANGED <<phase, rows, partialOK, cancelled, late, report, status>>

Read(r) ==
    /\ phase = "collect" /\ rows[r].stage = "queued"
    /\ \/ rows' = [rows EXCEPT ![r].stage = "skipped"]
       \/ rows' = [rows EXCEPT ![r].stage = "failed"]
       \/ \E n \in 1..2 :
            rows' = [rows EXCEPT ![r].stage = "read", ![r].files = n]
    /\ UNCHANGED <<phase, discovery, partialOK, cancelled, late, report, status>>

\* Each tag represents a class of policy inputs. A trusted deadline can
\* coincide with both active policy and an unchanged baseline.
Findings == {"none", "preview", "deadline", "active", "baseline",
             "untrusted", "raised", "plain"}

Judge(r) ==
    /\ phase = "collect" /\ rows[r].stage = "read"
    /\ \E g \in BOOLEAN, f \in Findings :
        rows' = [rows EXCEPT ![r].stage = "judged", ![r].gap = g, ![r].finding = f]
    /\ UNCHANGED <<phase, discovery, partialOK, cancelled, late, report, status>>

\* Policy over one finding before aggregating all repositories.
Disposition(f) ==
    IF f \in {"none", "preview"} THEN "reported"
    ELSE IF f = "deadline" THEN "expired"
    ELSE IF f \in {"active", "deadline"} THEN "suppressed"
    ELSE IF f \in {"baseline", "deadline"} THEN "accepted"
    ELSE IF f = "untrusted" THEN "suppressed-untrusted"
    ELSE "gating"

ReadState(row) ==
    CASE row.stage = "skipped" -> "skipped"
      [] row.stage # "judged" -> "failed"
      [] row.files = 2 -> "complete"
      [] OTHER -> "partial"

Coverage(row) ==
    [read |-> ReadState(row),
     analysis |-> IF row.stage # "judged" THEN "not-applicable"
                  ELSE IF row.gap THEN "incomplete" ELSE "complete",
     present |-> row.finding # "none",
     partial |-> row.finding # "none" /\ ReadState(row) = "partial",
     decision |-> Disposition(row.finding)]

Settled == {"skipped", "failed", "judged"}
Ready == discovery # "pending" /\ \A r \in Repos : rows[r].stage \in Settled
Acceptable(c) == c.read = "skipped" \/ (c.read = "complete" /\ c.analysis = "complete")

\* Only rendering freezes the status. Interrupts can still arrive after
\* the last worker settles and before the renderer starts.
Render ==
    /\ phase = "collect" /\ (Ready \/ cancelled)
    /\ LET recorded == Repos
           ledger == [r \in recorded |-> Coverage(rows[r])]
           complete == discovery = "complete" /\ recorded = Repos
                       /\ \A r \in recorded : Acceptable(ledger[r])
           blocked == {r \in recorded :
                          ledger[r].decision \in {"expired", "suppressed-untrusted", "gating"}}
           code == IF cancelled THEN 130
                   ELSE IF ~complete /\ ~partialOK THEN 4
                   ELSE IF blocked # {} THEN 1 ELSE 0
       IN report' = [ledger |-> ledger, complete |-> complete, blocked |-> blocked,
                     discovery |-> IF discovery = "pending" THEN "incomplete" ELSE discovery,
                     code |-> code]
    /\ phase' = "render"
    /\ UNCHANGED <<discovery, rows, partialOK, cancelled, late, status>>

Interrupt ==
    /\ phase = "collect"
    /\ IF cancelled
       THEN /\ phase' = "aborted" /\ status' = 130 /\ UNCHANGED cancelled
       ELSE /\ cancelled' = TRUE /\ UNCHANGED <<phase, status>>
    /\ UNCHANGED <<discovery, rows, partialOK, late, report>>

AfterCutoff ==
    /\ phase = "render" /\ ~late
    /\ late' = TRUE
    /\ UNCHANGED <<phase, discovery, rows, partialOK, cancelled, report, status>>

Publish ==
    /\ phase = "render"
    /\ phase' \in {"delivered", "write-failed"}
    /\ status' = IF phase' = "write-failed" /\ ~cancelled THEN 5 ELSE report.code
    /\ UNCHANGED <<discovery, rows, partialOK, cancelled, late, report>>

Finished == phase \in {"delivered", "write-failed", "aborted"}
Next ==
    \/ EndListing /\ ~cancelled
    \/ \E r \in Repos : (Read(r) /\ ~cancelled) \/ Judge(r)
    \/ Render
    \/ Interrupt
    \/ AfterCutoff
    \/ Publish
    \/ Finished /\ UNCHANGED vars

\* Oracles use original evidence, independent of the report calculation.
Frozen == phase \in {"render", "delivered", "write-failed"}
Gaps == {r \in Repos : rows[r].stage # "skipped" /\
           (rows[r].stage # "judged" \/ rows[r].files < 2 \/ rows[r].gap)}
Risks == {r \in Repos : rows[r].finding \in {"deadline", "untrusted", "plain", "raised"}}

EveryRow ==
    Frozen =>
        /\ DOMAIN report.ledger = Repos
        /\ report.discovery = (IF discovery = "complete" THEN "complete" ELSE "incomplete")
        /\ \A r \in Repos :
            LET row == rows[r]
                c == report.ledger[r]
            IN /\ (c.read = "skipped") = (row.stage = "skipped")
               /\ (c.read = "failed") = (row.stage \notin {"skipped", "judged"})
               /\ (c.read = "partial") = (row.stage = "judged" /\ row.files = 1)
               /\ (c.read = "complete") = (row.stage = "judged" /\ row.files = 2)
               /\ c.present = (row.finding # "none")
               /\ c.partial = (row.finding # "none" /\ row.files = 1)
               /\ (c.analysis = "incomplete") = row.gap
               /\ (c.analysis = "not-applicable") = (row.stage # "judged")

CoverageHonest ==
    Frozen => (report.complete = (Gaps = {} /\ discovery = "complete"))

TrustPolicy ==
    Frozen =>
        /\ report.blocked = Risks
        /\ \A r \in Repos :
            LET d == report.ledger[r].decision
            IN CASE rows[r].finding = "deadline" -> d = "expired"
                 [] rows[r].finding = "active" -> d = "suppressed"
                 [] rows[r].finding = "baseline" -> d = "accepted"
                 [] rows[r].finding = "untrusted" -> d = "suppressed-untrusted"
                 [] rows[r].finding \in {"plain", "raised"} -> d = "gating"
                 [] OTHER -> d = "reported"

Precedence ==
    Frozen =>
        /\ report.code \in {0, 1, 4, 130}
        /\ (report.code = 130) = cancelled
        /\ (report.code = 4) = (~cancelled /\ ~partialOK /\ ~report.complete)
        /\ (report.code = 1) = (~cancelled /\ (partialOK \/ report.complete) /\ Risks # {})

Publication ==
    /\ (phase = "aborted" => cancelled /\ report = "absent" /\ status = 130)
    /\ (phase = "delivered" => status = report.code)
    /\ (phase = "write-failed" => status = (IF cancelled THEN 130 ELSE 5))
    /\ (~Finished => status = 99)

NoFalseSuccess ==
    status = 0 =>
        /\ phase = "delivered" /\ ~cancelled /\ Risks = {}
        /\ (partialOK \/ (discovery = "complete" /\ Gaps = {}))

\* Each negative assertion has its own TLC configuration. The gate requires
\* a trace to that exact violation, independently of the safety exploration.
NoClean ==
    ~(phase = "delivered" /\ status = 0 /\ ~partialOK /\
      \E r \in Repos : rows[r].finding = "active")
NoPartialGate ==
    ~(phase = "delivered" /\ status = 1 /\ partialOK /\
      \E r \in Repos : rows[r].files = 1 /\ rows[r].finding = "deadline")
NoCancelledReport ==
    ~(phase = "delivered" /\ status = 130 /\ discovery = "pending" /\
      \E r \in Repos : rows[r].stage = "queued")
NoAbort == ~(phase = "aborted" /\ status = 130 /\ report = "absent")
NoFailedDelivery ==
    ~(phase = "write-failed" /\ status = 5 /\ late /\ report.code = 4 /\
      discovery = "incomplete" /\ \E r \in Repos : rows[r].gap)
=============================================================================
