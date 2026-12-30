; TokenSecurity.smt2: Z3 checks for blood-auth protocol boundaries.
; Expected output sequence (8 lines): unsat sat unsat sat unsat sat unsat sat
(set-logic QF_BV)

; ---------------------------------------------------------------------------
; 1. __Host- Cookie Prefix Invariant (RFC 6265bis)
;    is_host_prefix => (secure /\ path_is_root /\ (not has_domain))
; ---------------------------------------------------------------------------
(push 1)
(declare-const allow_insecure_http Bool)
(declare-const secure Bool)
(declare-const path_is_root Bool)
(declare-const has_domain Bool)
(declare-const is_host_prefix Bool)

; Correct blood-auth cookie rule:
(assert (= is_host_prefix (not allow_insecure_http)))
(assert (= secure (not allow_insecure_http)))
(assert (= path_is_root true))
(assert (= has_domain false))

; Search for RFC 6265bis violation when __Host- prefix is used:
(assert (and is_host_prefix (or (not secure) (not path_is_root) has_domain)))
(check-sat) ; expected: unsat
(pop 1)

; Negative control 1: Weakened rule sets __Host- prefix even when allow_insecure_http = true (secure = false).
(push 1)
(declare-const allow_insecure_http_bad Bool)
(declare-const secure_bad Bool)
(declare-const is_host_prefix_bad Bool)
(assert (= is_host_prefix_bad true))
(assert (= secure_bad (not allow_insecure_http_bad)))
(assert (and is_host_prefix_bad (not secure_bad)))
(check-sat) ; expected: sat
(pop 1)

; ---------------------------------------------------------------------------
; 2. CSRF & Confused-Deputy Header Precedence Matrix
;    - Explicit X-API-Key or Authorization header MUST NOT fall back to Cookie.
;    - Browser cookie auth on mutating methods MUST have trusted Origin.
; ---------------------------------------------------------------------------
(push 1)
(declare-const has_api_key_hdr Bool)
(declare-const api_key_valid Bool)
(declare-const has_bearer_hdr Bool)
(declare-const bearer_valid Bool)
(declare-const has_cookie Bool)
(declare-const cookie_valid Bool)
(declare-const is_mutating Bool)
(declare-const origin_trusted Bool)

; Correct authentication & CSRF decision:
(define-fun auth_used_cookie () Bool
  (and (not has_api_key_hdr)
       (not has_bearer_hdr)
       has_cookie
       cookie_valid
       (or (not is_mutating) origin_trusted)))

(define-fun auth_accepted () Bool
  (ite has_api_key_hdr api_key_valid
    (ite has_bearer_hdr bearer_valid
      auth_used_cookie)))

; Safety violation: either (a) explicit invalid header fell back to valid cookie,
; or (b) mutating cookie request succeeded without trusted origin.
(assert (or
  (and has_api_key_hdr (not api_key_valid) auth_accepted)
  (and (not has_api_key_hdr) has_bearer_hdr (not bearer_valid) auth_accepted)
  (and auth_used_cookie is_mutating (not origin_trusted))))
(check-sat) ; expected: unsat
(pop 1)

; Negative control 2: Broken fallback tries cookie when Bearer token fails.
(push 1)
(declare-const has_bearer_bad Bool)
(declare-const bearer_valid_bad Bool)
(declare-const cookie_valid_bad Bool)
(define-fun broken_accept () Bool
  (or (and has_bearer_bad bearer_valid_bad) cookie_valid_bad))
(assert (and has_bearer_bad (not bearer_valid_bad) broken_accept))
(check-sat) ; expected: sat
(pop 1)

; ---------------------------------------------------------------------------
; 3. WebAuthn AuthenticatorData Bit-Flag & SignCount Clone Detection (64-bit BV)
;    flags bit 0 = UP (0x01), bit 2 = UV (0x04), bit 3 = BE (0x08), bit 4 = BS (0x10).
;    RFC/W3C WebAuthn L3: BS=1 requires BE=1; StepUp requires UV=1;
;    Clone check: if (stored_count > 0 or new_count > 0) then new_count > stored_count.
; ---------------------------------------------------------------------------
(push 1)
(declare-const flags (_ BitVec 8))
(declare-const require_uv Bool)
(declare-const stored_count (_ BitVec 32))
(declare-const new_count (_ BitVec 32))

(define-fun flag_up () Bool (not (= (bvand flags #x01) #x00)))
(define-fun flag_uv () Bool (not (= (bvand flags #x04) #x00)))
(define-fun flag_be () Bool (not (= (bvand flags #x08) #x00)))
(define-fun flag_bs () Bool (not (= (bvand flags #x10) #x00)))

(define-fun webauthn_accept () Bool
  (and flag_up
       (=> require_uv flag_uv)
       (=> flag_bs flag_be)
       (=> (or (bvugt stored_count #x00000000) (bvugt new_count #x00000000))
           (bvugt new_count stored_count))))

(define-fun grants_step_up () Bool
  (and webauthn_accept flag_uv))

; Search for accepted assertion that misses UP, violates BS=>BE, accepts cloned counter, or grants StepUp without UV:
(assert (or
  (and webauthn_accept (not flag_up))
  (and webauthn_accept flag_bs (not flag_be))
  (and webauthn_accept (bvugt stored_count #x00000000) (bvule new_count stored_count))
  (and grants_step_up (not flag_uv))))
(check-sat) ; expected: unsat
(pop 1)

; Negative control 3: Broken clone check uses `new_count >= stored_count` when stored_count > 0.
(push 1)
(declare-const sc_bad (_ BitVec 32))
(declare-const nc_bad (_ BitVec 32))
(define-fun broken_clone_ok () Bool
  (=> (bvugt sc_bad #x00000000) (bvuge nc_bad sc_bad)))
(assert (and broken_clone_ok (bvugt sc_bad #x00000000) (bvule nc_bad sc_bad)))
(check-sat) ; expected: sat
(pop 1)

; ---------------------------------------------------------------------------
; 4. TOTP Time-Step Window & Monotonic Replay Watermark (64-bit signed BV)
;    Valid timestamps in [0, 2^50], step = now / 30, candidate in [step - 1, step + 1],
;    and candidate > last_used_step prevents replay even across +/-1 skew window.
; ---------------------------------------------------------------------------
(push 1)
(declare-const now1 (_ BitVec 64))
(declare-const now2 (_ BitVec 64))
(declare-const last0 (_ BitVec 64))
(declare-const cand1 (_ BitVec 64))
(declare-const cand2 (_ BitVec 64))

(assert (and (bvsge now1 #x000000000000003c) (bvsle now1 #x0004000000000000)))
(assert (and (bvsge now2 now1) (bvsle now2 #x0004000000000000)))
(assert (bvsge last0 #x0000000000000000))

(define-fun totp_step ((t (_ BitVec 64))) (_ BitVec 64)
  (bvsdiv t #x000000000000001e))

(define-fun totp_accept ((now (_ BitVec 64)) (cand (_ BitVec 64)) (last (_ BitVec 64))) Bool
  (let ((s (totp_step now)))
    (and (bvsge cand (bvsub s #x0000000000000001))
         (bvsle cand (bvadd s #x0000000000000001))
         (bvsgt cand last))))

; Sequential accept updates watermark `last1 = cand1`; prove identical code step `cand2 == cand1` can NEVER be accepted again!
(assert (totp_accept now1 cand1 last0))
(assert (totp_accept now2 cand2 cand1))
(assert (= cand1 cand2))
(check-sat) ; expected: unsat
(pop 1)

; Negative control 4: Without `cand > last_used_step` watermark, same step replays within window.
(push 1)
(declare-const now_r (_ BitVec 64))
(declare-const cand_r (_ BitVec 64))
(assert (= now_r #x00000000000003e8))
(define-fun totp_no_watermark ((now (_ BitVec 64)) (cand (_ BitVec 64))) Bool
  (let ((s (bvsdiv now #x000000000000001e)))
    (and (bvsge cand (bvsub s #x0000000000000001))
         (bvsle cand (bvadd s #x0000000000000001)))))
(assert (and (totp_no_watermark now_r cand_r) (totp_no_watermark now_r cand_r)))
(check-sat) ; expected: sat
(pop 1)
