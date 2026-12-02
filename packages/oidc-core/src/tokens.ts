import type { FetchFn } from "./discovery.js";
import { OidcError } from "./errors.js";
import type { OidcDiscoveryMetadata, TokenSet } from "./types.js";

/** Client authentication material for token-endpoint requests. */
export interface TokenClientAuth {
  clientId: string;
  clientSecret?: string;
}

function base64Encode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/**
 * POST a form-encoded grant to the discovered `token_endpoint` and map the
 * JSON response to a {@link TokenSet}.
 *
 * When a client secret is configured it is sent as HTTP Basic
 * (`client_secret_basic`) — the method Cognito advertises first and the
 * one openid-client negotiates for it, matching the behaviour of the
 * existing Next.js package. Public clients (no secret) send no
 * Authorization header and authenticate with PKCE alone.
 *
 * Provider error responses are thrown as {@link OidcError} with the
 * provider's `error` / `error_description` fields preserved.
 */
export async function postTokenRequest(
  metadata: OidcDiscoveryMetadata,
  fetchFn: FetchFn,
  auth: TokenClientAuth,
  grantParams: Record<string, string>,
): Promise<TokenSet> {
  const headers: Record<string, string> = {
    "Content-Type": "application/x-www-form-urlencoded",
    Accept: "application/json",
  };

  if (auth.clientSecret) {
    const credentials = new TextEncoder().encode(
      `${auth.clientId}:${auth.clientSecret}`,
    );
    headers.Authorization = `Basic ${base64Encode(credentials)}`;
  }

  let response: Response;
  try {
    response = await fetchFn(metadata.token_endpoint, {
      method: "POST",
      headers,
      body: new URLSearchParams(grantParams).toString(),
    });
  } catch (err) {
    throw new OidcError(
      `Token request to ${metadata.token_endpoint} failed`,
      { cause: err },
    );
  }

  const json = (await response.json().catch(() => null)) as Record<
    string,
    unknown
  > | null;

  if (!response.ok) {
    const error = typeof json?.error === "string" ? json.error : undefined;
    const errorDescription =
      typeof json?.error_description === "string"
        ? json.error_description
        : undefined;
    throw new OidcError(
      `Token request failed with HTTP ${response.status}` +
        (error ? `: ${error}` : "") +
        (errorDescription ? ` (${errorDescription})` : ""),
      { error, errorDescription, status: response.status },
    );
  }

  if (!json || typeof json.access_token !== "string") {
    throw new OidcError("Token response did not contain an access_token", {
      status: response.status,
    });
  }

  return {
    accessToken: json.access_token,
    idToken: typeof json.id_token === "string" ? json.id_token : undefined,
    refreshToken:
      typeof json.refresh_token === "string" ? json.refresh_token : undefined,
    expiresIn: typeof json.expires_in === "number" ? json.expires_in : undefined,
    tokenType: typeof json.token_type === "string" ? json.token_type : undefined,
    scope: typeof json.scope === "string" ? json.scope : undefined,
  };
}
