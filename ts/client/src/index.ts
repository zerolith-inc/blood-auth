export interface AuthUser {
  readonly id: string;
  readonly email: string;
  readonly email_normalized: string;
  readonly email_verified: boolean;
  readonly name: string;
  readonly image?: string | null;
  readonly created_at_ms: number;
  readonly updated_at_ms: number;
}

export interface AuthSession<TPlugins = Record<string, never>> {
  readonly id: string;
  readonly user_id: string;
  readonly expires_at_ms: number;
  readonly mfa_verified_at_ms?: number | null;
  readonly plugins: TPlugins;
}

export interface AuthOrganization {
  readonly id: string;
  readonly name: string;
  readonly slug: string;
  readonly created_at_ms: number;
}

export interface AuthTeam {
  readonly id: string;
  readonly org_id: string;
  readonly name: string;
  readonly slug: string;
  readonly created_at_ms: number;
}

export interface AuthMember {
  readonly id: string;
  readonly org_id: string;
  readonly user_id: string;
  readonly roles: readonly string[];
  readonly created_at_ms: number;
}

export interface AuthRole {
  readonly id: string;
  readonly org_id: string;
  readonly name: string;
  readonly permissions: readonly string[];
  readonly created_at_ms: number;
}

export interface AuthApiKeyMeta {
  readonly id: string;
  readonly name: string;
  readonly key_prefix: string;
  readonly org_id: string | null;
  readonly scopes: readonly string[];
  readonly rate_limit_max?: number | null;
  readonly rate_limit_window_ms?: number | null;
  readonly expires_at_ms?: number | null;
  readonly revoked_at_ms?: number | null;
  readonly created_at_ms: number;
}

export interface AuthPasskeyMeta {
  readonly id: string;
  readonly name: string;
  readonly credential_id: string;
  readonly sign_count: number;
  readonly created_at_ms: number;
}

export interface AuthSsoProviderMeta {
  readonly id: string;
  readonly org_id: string;
  readonly kind: string;
  readonly domain: string;
  readonly domain_verified: boolean;
  readonly default_role: string;
  readonly created_at_ms: number;
}

export interface AuthSessionInfo {
  readonly id: string;
  readonly user_id: string;
  readonly ip_address?: string | null;
  readonly user_agent?: string | null;
  readonly expires_at_ms: number;
  readonly created_at_ms: number;
  readonly updated_at_ms: number;
  readonly current: boolean;
}

export interface AuthLinkedAccount {
  readonly id: string;
  readonly provider_id: string;
  readonly account_id: string;
  readonly scope?: string | null;
  readonly created_at_ms: number;
  readonly updated_at_ms: number;
}

export interface AuthInvitationMeta {
  readonly id: string;
  readonly org_id: string;
  readonly email: string;
  readonly role: string;
  readonly inviter_user_id: string;
  readonly expires_at_ms: number;
  readonly accepted_at_ms?: number | null;
  readonly revoked_at_ms?: number | null;
}

export interface AuthAdminUser {
  readonly id: string;
  readonly email: string;
  readonly email_verified: boolean;
  readonly name: string;
  readonly image?: string | null;
  readonly is_admin: boolean;
  readonly disabled: boolean;
  readonly banned_at_ms?: number | null;
  readonly ban_reason?: string | null;
  readonly created_at_ms: number;
  readonly updated_at_ms: number;
}

export interface AuthClientOptions {
  readonly baseUrl: string;
  readonly origin?: string;
  readonly credentials?: RequestCredentials;
  readonly fetchImpl?: typeof fetch;
}

export class AuthHttpError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "AuthHttpError";
    this.status = status;
    this.code = code;
  }
}

export class AuthTransport {
  private readonly baseUrl: string;
  private readonly origin: string | undefined;
  private readonly credentials: RequestCredentials;
  private readonly fetchImpl: typeof fetch;
  private bearerToken: string | null = null;

  constructor(options: AuthClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.origin = options.origin;
    this.credentials = options.credentials ?? "include";
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
  }

  setBearerToken(token: string | null): void {
    this.bearerToken = token;
  }

  getBearerToken(): string | null {
    return this.bearerToken;
  }

  async request<TResponse>(
    method: string,
    path: string,
    payload?: Record<string, unknown>,
  ): Promise<TResponse> {
    let url = `${this.baseUrl}${path.startsWith("/") ? path : `/${path}`}`;
    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    if (this.bearerToken) {
      headers.Authorization = `Bearer ${this.bearerToken}`;
    }
    if (this.origin) {
      headers.Origin = this.origin;
    }

    let body: string | undefined;
    if (method === "GET" || method === "HEAD") {
      if (payload) {
        const params = new URLSearchParams();
        for (const [key, val] of Object.entries(payload)) {
          if (val !== undefined && val !== null) {
            params.set(key, String(val));
          }
        }
        const qs = params.toString();
        if (qs.length > 0) {
          url += `${url.includes("?") ? "&" : "?"}${qs}`;
        }
      }
    } else {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(payload ?? {});
    }

    const response = await this.fetchImpl(url, {
      method,
      headers,
      body,
      credentials: this.credentials,
    });
    const text = await response.text();
    const parsed: unknown = text.length > 0 ? JSON.parse(text) : {};
    if (!response.ok) {
      const record =
        typeof parsed === "object" && parsed !== null ? (parsed as Record<string, unknown>) : {};
      const detail =
        typeof record.error === "object" && record.error !== null
          ? (record.error as Record<string, unknown>)
          : null;
      const code = typeof detail?.code === "string" ? detail.code : `http_${response.status}`;
      const message = typeof detail?.message === "string" ? detail.message : code;
      throw new AuthHttpError(response.status, code, message);
    }
    return parsed as TResponse;
  }
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlDecode(encoded: string): Uint8Array {
  const padded =
    encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (encoded.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export interface WebAuthnRegistrationPayload {
  readonly credential_id: string;
  readonly client_data_json_b64: string;
  readonly attestation_object_b64: string;
  readonly transports?: string[];
}

export function serializeWebAuthnRegistration(input: {
  readonly rawId: ArrayBuffer;
  readonly clientDataJSON: ArrayBuffer;
  readonly attestationObject: ArrayBuffer;
  readonly transports?: readonly string[];
}): WebAuthnRegistrationPayload {
  return {
    credential_id: base64UrlEncode(new Uint8Array(input.rawId)),
    client_data_json_b64: base64UrlEncode(new Uint8Array(input.clientDataJSON)),
    attestation_object_b64: base64UrlEncode(new Uint8Array(input.attestationObject)),
    ...(input.transports ? { transports: [...input.transports] } : {}),
  };
}
