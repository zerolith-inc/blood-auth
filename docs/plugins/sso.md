# Enterprise SSO (`sso`)

Plugin ID: `sso` · Layer: `auth.plugins.SsoPlugin` · TypeScript namespace: `auth.sso`

Requires `OrganizationPlugin`, `OrgLive`, `http.ClientFetch`, and `tls.Tls`.

## Supported Protocols

- **Enterprise OIDC**: Per-organization OIDC IdP configuration with PKCE `S256`, JWKS signature verification (`RS256`, `PS256`, `ES256`, `EdDSA`), and JIT organization provisioning.
- **SAML 2.0 Service Provider (SP)**:
  - `AuthnRequest` over HTTP-Redirect (DEFLATE).
  - Exclusive XML Canonicalization (`xml-exc-c14n#`) + RSA-SHA256 XML Signature verification.
  - Structural **XML Signature Wrapping (XSW)** defenses rejecting duplicated/unsigned assertions and mismatched references.
  - `AssertionID` replay table preventing assertion reuse.

## Verified-Domain Gate

SSO login and JIT organization membership provisioning are gated on a **verified organization domain** so one tenant cannot claim logins for another tenant's email domain.
