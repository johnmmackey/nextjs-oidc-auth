const textEncoder = new TextEncoder();

/** Encode bytes as unpadded base64url (RFC 4648 §5). */
export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function randomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

/** Generate a random OAuth2 `state` value (256 bits, base64url). */
export function generateState(): string {
  return base64UrlEncode(randomBytes(32));
}

/** Generate a random OIDC `nonce` value (256 bits, base64url). */
export function generateNonce(): string {
  return base64UrlEncode(randomBytes(32));
}

/** Compute the S256 PKCE code challenge for a verifier (RFC 7636 §4.2). */
export async function calculatePkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    textEncoder.encode(verifier),
  );
  return base64UrlEncode(new Uint8Array(digest));
}

/** A PKCE verifier/challenge pair. */
export interface PkcePair {
  verifier: string;
  challenge: string;
}

/** Generate a fresh PKCE pair: a 256-bit verifier and its S256 challenge. */
export async function generatePkce(): Promise<PkcePair> {
  const verifier = base64UrlEncode(randomBytes(32));
  const challenge = await calculatePkceChallenge(verifier);
  return { verifier, challenge };
}
