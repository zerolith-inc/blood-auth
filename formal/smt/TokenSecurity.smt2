; TokenSecurity.smt2: Z3 checks for blood-auth protocol boundaries.
; Each check emits a named PROOF:<id> (must be unsat) or REFUTE:<id> (must be sat) marker.
(set-logic QF_BV)

; 1. __Host- Cookie Prefix Invariant (RFC 6265bis)
(push 1)
(declare-const allow_insecure_http Bool)
(declare-const secure Bool)
(declare-const path_is_root Bool)
(declare-const has_domain Bool)
(declare-const is_host_prefix Bool)
(assert (= is_host_prefix (not allow_insecure_http)))
(assert (= secure (not allow_insecure_http)))
(assert (= path_is_root true))
(assert (= has_domain false))
(assert (and is_host_prefix (or (not secure) (not path_is_root) has_domain)))
(echo "PROOF:cookie_host_prefix")
(check-sat)
(pop 1)

(push 1)
(declare-const allow_insecure_http_bad Bool)
(declare-const secure_bad Bool)
(declare-const is_host_prefix_bad Bool)
(assert (= is_host_prefix_bad true))
(assert (= secure_bad (not allow_insecure_http_bad)))
(assert (and is_host_prefix_bad (not secure_bad)))
(echo "REFUTE:cookie_host_prefix_unconditional")
(check-sat)
(pop 1)

; 2. CSRF & Confused-Deputy Header Precedence Matrix
(push 1)
(declare-const has_api_key_hdr Bool)
(declare-const api_key_valid Bool)
(declare-const has_bearer_hdr Bool)
(declare-const bearer_valid Bool)
(declare-const has_cookie Bool)
(declare-const cookie_valid Bool)
(declare-const is_mutating Bool)
(declare-const origin_trusted Bool)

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

(assert (or
  (and has_api_key_hdr (not api_key_valid) auth_accepted)
  (and (not has_api_key_hdr) has_bearer_hdr (not bearer_valid) auth_accepted)
  (and auth_used_cookie is_mutating (not origin_trusted))))
(echo "PROOF:csrf_and_header_precedence")
(check-sat)
(pop 1)

(push 1)
(declare-const has_bearer_bad Bool)
(declare-const bearer_valid_bad Bool)
(declare-const cookie_valid_bad Bool)
(define-fun broken_accept () Bool
  (or (and has_bearer_bad bearer_valid_bad) cookie_valid_bad))
(assert (and has_bearer_bad (not bearer_valid_bad) broken_accept))
(echo "REFUTE:bearer_cookie_fallback")
(check-sat)
(pop 1)

; 3. WebAuthn AuthenticatorData Bit-Flag & SignCount Clone Detection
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

(assert (or
  (and webauthn_accept (not flag_up))
  (and webauthn_accept flag_bs (not flag_be))
  (and webauthn_accept (bvugt stored_count #x00000000) (bvule new_count stored_count))
  (and grants_step_up (not flag_uv))))
(echo "PROOF:webauthn_flags_and_clone_counter")
(check-sat)
(pop 1)

(push 1)
(declare-const sc_bad (_ BitVec 32))
(declare-const nc_bad (_ BitVec 32))
(define-fun broken_clone_ok () Bool
  (=> (bvugt sc_bad #x00000000) (bvuge nc_bad sc_bad)))
(assert (and broken_clone_ok (bvugt sc_bad #x00000000) (bvule nc_bad sc_bad)))
(echo "REFUTE:webauthn_non_strict_counter")
(check-sat)
(pop 1)

; 4. TOTP Time-Step Window & Monotonic Replay Watermark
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

(assert (totp_accept now1 cand1 last0))
(assert (totp_accept now2 cand2 cand1))
(assert (= cand1 cand2))
(echo "PROOF:totp_monotonic_watermark")
(check-sat)
(pop 1)

(push 1)
(declare-const now_r (_ BitVec 64))
(declare-const cand_r (_ BitVec 64))
(assert (= now_r #x00000000000003e8))
(define-fun totp_no_watermark ((now (_ BitVec 64)) (cand (_ BitVec 64))) Bool
  (let ((s (bvsdiv now #x000000000000001e)))
    (and (bvsge cand (bvsub s #x0000000000000001))
         (bvsle cand (bvadd s #x0000000000000001)))))
(assert (and (totp_no_watermark now_r cand_r) (totp_no_watermark now_r cand_r)))
(echo "REFUTE:totp_missing_watermark")
(check-sat)
(pop 1)

; 5. OAuth Return-To Open Redirect Guard (single-leading-slash relative path or exact trusted origin)
(push 1)
(declare-const starts_with_slash Bool)
(declare-const second_is_slash Bool)
(declare-const has_backslash Bool)
(declare-const has_ctrl_char Bool)
(declare-const matches_trusted_origin Bool)

(define-fun safe_relative_path () Bool
  (and starts_with_slash
       (not second_is_slash)
       (not has_backslash)
       (not has_ctrl_char)))

(define-fun safe_return_to () Bool
  (and (not has_ctrl_char)
       (not has_backslash)
       (or safe_relative_path matches_trusted_origin)))

(assert (and safe_return_to
             (or has_ctrl_char
                 has_backslash
                 (and (not matches_trusted_origin)
                      (or (not starts_with_slash) second_is_slash)))))
(echo "PROOF:open_redirect_guard")
(check-sat)
(pop 1)

(push 1)
(declare-const starts_slash_bad Bool)
(declare-const second_slash_bad Bool)
(define-fun naive_relative_check () Bool starts_slash_bad)
(assert (and naive_relative_check second_slash_bad))
(echo "REFUTE:open_redirect_protocol_relative")
(check-sat)
(pop 1)

; 6. Email OTP 5-Attempt Brute-Force Ceiling
(push 1)
(declare-const attempts_used (_ BitVec 8))
(declare-const max_attempts (_ BitVec 8))
(declare-const is_consumed Bool)
(declare-const code_matches Bool)

(assert (= max_attempts #x05))

(define-fun otp_verify_allowed () Bool
  (and (not is_consumed)
       (bvult attempts_used max_attempts)
       code_matches))

(assert (and otp_verify_allowed (bvuge attempts_used #x05)))
(echo "PROOF:email_otp_attempt_ceiling")
(check-sat)
(pop 1)

(push 1)
(declare-const attempts_bad (_ BitVec 8))
(declare-const consumed_bad Bool)
(declare-const match_bad Bool)
(define-fun otp_no_attempt_cap () Bool
  (and (not consumed_bad) match_bad))
(assert (and otp_no_attempt_cap (bvuge attempts_bad #x05)))
(echo "REFUTE:email_otp_unbounded_attempts")
(check-sat)
(pop 1)

; 7. Cross-Site `form_post` OAuth State Cookie (`SameSite=None` strictly requires `Secure` & `__Host-` in HTTPS mode)
(push 1)
(declare-const https_mode Bool)
(declare-const is_form_post Bool)
(declare-const cookie_samesite_none Bool)
(declare-const cookie_secure Bool)
(declare-const cookie_host_pfx Bool)

(assert (= cookie_secure https_mode))
(assert (= cookie_host_pfx https_mode))
(assert (= cookie_samesite_none (and https_mode is_form_post)))

(assert (and cookie_samesite_none (or (not cookie_secure) (not cookie_host_pfx))))
(echo "PROOF:oauth_form_post_cookie_security")
(check-sat)
(pop 1)

(push 1)
(declare-const https_bad Bool)
(declare-const form_post_bad Bool)
(declare-const ss_none_bad Bool)
(declare-const sec_bad Bool)
(assert (= sec_bad https_bad))
(assert (= ss_none_bad form_post_bad))
(assert (and ss_none_bad (not sec_bad)))
(echo "REFUTE:samesite_none_without_secure")
(check-sat)
(pop 1)
