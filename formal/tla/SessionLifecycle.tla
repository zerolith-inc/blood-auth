-------------------------- MODULE SessionLifecycle --------------------------
(*
  TLA+ specification of blood-auth's hybrid DB Session + AEAD Encrypted Short-Lived
  Cookie Cache + Key Epoch Rotation + Concurrent Single-Use Token Consumption.

  Constants `BugUnboundCache`, `BugStrictUsesCache`, and `BugNonAtomicToken` inject
  deliberate implementation flaws so `formal/laws.sh` confirms TLC refutes each bug.
*)
EXTENDS Naturals, FiniteSets

CONSTANTS
    BugUnboundCache,    \* TRUE omits session_token_hash from cookie-cache AAD
    BugStrictUsesCache, \* TRUE allows sensitive/step-up ops to trust cookie cache without DB check
    BugNonAtomicToken   \* TRUE splits one-time token read and mark-consumed into two steps

Tokens == {1, 2}
Workers == {1, 2}
MaxNow == 4
SessionTtl == 3
CacheTtl == 2

VARIABLES
    now,                \* Discrete clock 0..MaxNow
    keyEpoch,           \* Active master secret epoch 1..2
    dbSessions,         \* Set of [tok |-> t, exp |-> e, active |-> BOOLEAN]
    cookieCaches,       \* Issued cache cookies: set of [aadTok |-> t, epoch |-> k, exp |-> e, sessExp |-> se]
    lastCacheRead,      \* Most recent accepted cached read observation
    lastStrictOp,       \* Most recent accepted strict/sensitive op observation
    oneTimeConsumed,    \* Set of workers that succeeded in consuming the single-use verification token
    tokenMarked,        \* BOOLEAN: whether the single-use token is marked consumed in DB
    workerReadOpen      \* Set of workers that observed tokenMarked = FALSE before writing (for non-atomic bug)

vars == <<now, keyEpoch, dbSessions, cookieCaches, lastCacheRead,
          lastStrictOp, oneTimeConsumed, tokenMarked, workerReadOpen>>

NoCacheObs == [present |-> FALSE, reqTok |-> 0, aadTok |-> 0, at |-> 0, exp |-> 0, sessExp |-> 0]
NoStrictObs == [present |-> FALSE, reqTok |-> 0, at |-> 0, wasActiveInDb |-> TRUE]

SessionActiveInDb(t, ts) ==
    \E s \in dbSessions : s.tok = t /\ s.active = TRUE /\ ts < s.exp

SessionRecord(t) ==
    CHOOSE s \in dbSessions : s.tok = t

Min(a, b) == IF a < b THEN a ELSE b

Init ==
    /\ now = 0
    /\ keyEpoch = 1
    /\ dbSessions = {[tok |-> 1, exp |-> SessionTtl, active |-> TRUE],
                     [tok |-> 2, exp |-> SessionTtl, active |-> TRUE]}
    /\ cookieCaches = {}
    /\ lastCacheRead = NoCacheObs
    /\ lastStrictOp = NoStrictObs
    /\ oneTimeConsumed = {}
    /\ tokenMarked = FALSE
    /\ workerReadOpen = {}

IssueCacheCookie(t) ==
    /\ SessionActiveInDb(t, now)
    /\ LET s == SessionRecord(t)
           cExp == Min(s.exp, now + CacheTtl)
       IN /\ now < cExp
          /\ cookieCaches' = cookieCaches \cup
               {[aadTok |-> t, epoch |-> keyEpoch, exp |-> cExp, sessExp |-> s.exp]}
    /\ UNCHANGED <<now, keyEpoch, dbSessions, lastCacheRead, lastStrictOp,
                   oneTimeConsumed, tokenMarked, workerReadOpen>>

\* Client presents session token `reqTok` paired with an issued `c \in cookieCaches` (including swapped token attack).
CachedRead(reqTok, c) ==
    /\ c \in cookieCaches
    /\ c.epoch = keyEpoch
    /\ now < c.exp
    /\ now < c.sessExp
    /\ IF BugUnboundCache THEN TRUE ELSE c.aadTok = reqTok
    /\ lastCacheRead' = [present |-> TRUE, reqTok |-> reqTok, aadTok |-> c.aadTok,
                         at |-> now, exp |-> c.exp, sessExp |-> c.sessExp]
    /\ UNCHANGED <<now, keyEpoch, dbSessions, cookieCaches, lastStrictOp,
                   oneTimeConsumed, tokenMarked, workerReadOpen>>

\* Sensitive mutation (sign-out, password change, role mutation, 2FA step-up) MUST hit DB.
StrictOperation(reqTok) ==
    /\ LET dbOk == SessionActiveInDb(reqTok, now)
           cacheOk == \E c \in cookieCaches :
                        c.aadTok = reqTok /\ c.epoch = keyEpoch /\ now < c.exp
           allowed == IF BugStrictUsesCache THEN (dbOk \/ cacheOk) ELSE dbOk
       IN /\ allowed
          /\ lastStrictOp' = [present |-> TRUE, reqTok |-> reqTok, at |-> now, wasActiveInDb |-> dbOk]
    /\ UNCHANGED <<now, keyEpoch, dbSessions, cookieCaches, lastCacheRead,
                   oneTimeConsumed, tokenMarked, workerReadOpen>>

RevokeSession(t) ==
    /\ \E s \in dbSessions : s.tok = t /\ s.active = TRUE
    /\ dbSessions' = {IF s.tok = t THEN [s EXCEPT !.active = FALSE] ELSE s : s \in dbSessions}
    /\ UNCHANGED <<now, keyEpoch, cookieCaches, lastCacheRead, lastStrictOp,
                   oneTimeConsumed, tokenMarked, workerReadOpen>>

RotateKeyEpoch ==
    /\ keyEpoch = 1
    /\ keyEpoch' = 2
    /\ UNCHANGED <<now, dbSessions, cookieCaches, lastCacheRead, lastStrictOp,
                   oneTimeConsumed, tokenMarked, workerReadOpen>>

\* Atomic `UPDATE auth_verifications SET consumed_at_ms = now WHERE consumed_at_ms IS NULL RETURNING id`
AtomicConsumeToken(w) ==
    /\ ~BugNonAtomicToken
    /\ w \notin oneTimeConsumed
    /\ ~tokenMarked
    /\ tokenMarked' = TRUE
    /\ oneTimeConsumed' = oneTimeConsumed \cup {w}
    /\ UNCHANGED <<now, keyEpoch, dbSessions, cookieCaches, lastCacheRead,
                   lastStrictOp, workerReadOpen>>

\* Broken two-phase read-then-update without atomic WHERE consumed_at_ms IS NULL predicate
NonAtomicReadToken(w) ==
    /\ BugNonAtomicToken
    /\ w \notin workerReadOpen
    /\ ~tokenMarked
    /\ workerReadOpen' = workerReadOpen \cup {w}
    /\ UNCHANGED <<now, keyEpoch, dbSessions, cookieCaches, lastCacheRead,
                   lastStrictOp, oneTimeConsumed, tokenMarked>>

NonAtomicCommitToken(w) ==
    /\ BugNonAtomicToken
    /\ w \in workerReadOpen
    /\ w \notin oneTimeConsumed
    /\ tokenMarked' = TRUE
    /\ oneTimeConsumed' = oneTimeConsumed \cup {w}
    /\ UNCHANGED <<now, keyEpoch, dbSessions, cookieCaches, lastCacheRead,
                   lastStrictOp, workerReadOpen>>

Tick ==
    /\ now < MaxNow
    /\ now' = now + 1
    /\ UNCHANGED <<keyEpoch, dbSessions, cookieCaches, lastCacheRead, lastStrictOp,
                   oneTimeConsumed, tokenMarked, workerReadOpen>>

HorizonStutter ==
    /\ now = MaxNow
    /\ UNCHANGED vars

Next ==
    \/ \E t \in Tokens : IssueCacheCookie(t)
    \/ \E t \in Tokens : \E c \in cookieCaches : CachedRead(t, c)
    \/ \E t \in Tokens : StrictOperation(t)
    \/ \E t \in Tokens : RevokeSession(t)
    \/ RotateKeyEpoch
    \/ \E w \in Workers : AtomicConsumeToken(w)
    \/ \E w \in Workers : NonAtomicReadToken(w)
    \/ \E w \in Workers : NonAtomicCommitToken(w)
    \/ Tick
    \/ HorizonStutter

TypeOk ==
    /\ now \in 0..MaxNow
    /\ keyEpoch \in {1, 2}
    /\ oneTimeConsumed \subseteq Workers
    /\ tokenMarked \in BOOLEAN

\* Invariant 1: No cached read ever authenticates `reqTok` using a cache cookie issued for a different session token.
NoForgedOrSwappedCacheAuth ==
    lastCacheRead.present => (lastCacheRead.aadTok = lastCacheRead.reqTok)

\* Invariant 2: Cached reads only succeed strictly within both the cache TTL window and the session expiry.
BoundedCacheWindowOnly ==
    lastCacheRead.present =>
        /\ lastCacheRead.at < lastCacheRead.exp
        /\ lastCacheRead.at < lastCacheRead.sessExp

\* Invariant 3: Every accepted strict/sensitive operation observed an active unrevoked DB session at that instant.
StrictOpsImmediateRevocation ==
    lastStrictOp.present => (lastStrictOp.wasActiveInDb = TRUE)

\* Invariant 4: Concurrent workers racing to consume a magic-link / OAuth state / recovery code succeed at most once.
SingleUseTokenAtMostOnce ==
    Cardinality(oneTimeConsumed) <= 1

=============================================================================
