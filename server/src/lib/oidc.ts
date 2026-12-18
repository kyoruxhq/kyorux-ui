import * as oidc from "openid-client";
import type { OidcConfig } from "../config.js";
import { sha256, token } from "./auth.js";
import { inTransaction, type Db } from "./db.js";
import { decryptSecret, encryptSecret, type MasterKey } from "./secrets.js";

type LoginAttempt = { nonce: string; verifier_enc: string; started_at: string };
type LoginResult = { userId: string; subject: string; startedAt: string; claims: Record<string, unknown> } | { reason: "invalid_transaction" | "invalid_provider_response" | "unlinked_identity" };
const verifierAad = (stateHash: string) => `oidc-verifier:${stateHash}`;
const httpsEndpoint = (value: string | undefined) => {
  const url = value && URL.parse(value);
  return Boolean(url && url.protocol === "https:" && !url.username && !url.password && !url.hash);
};

export function createOidcLogin(db: Db, settings: OidcConfig, key: MasterKey) {
  let discovery: Promise<oidc.Configuration> | undefined;
  const discover = () => discovery ??= oidc.discovery(new URL(settings.issuer), settings.clientId, undefined,
    oidc.ClientSecretBasic(settings.clientSecret), { execute: [oidc.enableNonRepudiationChecks] }).then((client) => {
      const metadata = client.serverMetadata();
      if (metadata.issuer !== settings.issuer || ![metadata.authorization_endpoint, metadata.token_endpoint, metadata.jwks_uri].every(httpsEndpoint))
        throw new Error("Invalid OIDC provider metadata");
      return client;
    }).catch((error: unknown) => {
      // A temporary provider outage must not prevent sign-in after it recovers.
      discovery = undefined;
      throw error;
    });

  return {
    async start(reauthenticate: boolean) {
      const client = await discover();
      const state = token();
      const browser = token();
      const nonce = oidc.randomNonce();
      const verifier = oidc.randomPKCECodeVerifier();
      const url = oidc.buildAuthorizationUrl(client, {
        redirect_uri: settings.callbackUrl,
        scope: "openid",
        response_type: "code",
        response_mode: "query",
        state,
        nonce,
        code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
        code_challenge_method: "S256",
        ...(reauthenticate ? { prompt: "login" } : {}),
      });
      const stateHash = sha256(state);
      await inTransaction(db, async (tx) => {
        await tx.query("DELETE FROM oidc_login_attempts WHERE expires_at <= clock_timestamp()");
        await tx.query(`INSERT INTO oidc_login_attempts (state_hash, browser_hash, nonce, verifier_enc, expires_at)
          VALUES ($1, $2, $3, $4, clock_timestamp() + interval '5 minutes')`,
        [stateHash, sha256(browser), nonce, encryptSecret(key, verifier, verifierAad(stateHash))]);
      });
      return { url, browser };
    },
    async complete(response: URL, state: string, browser: string): Promise<LoginResult> {
      const stateHash = sha256(state);
      const { rows: [attempt] } = await db.query<LoginAttempt>(`DELETE FROM oidc_login_attempts
        WHERE state_hash = $1 AND browser_hash = $2 AND expires_at > clock_timestamp()
        RETURNING nonce, verifier_enc, (expires_at - interval '5 minutes')::text AS started_at`, [stateHash, sha256(browser)]);
      if (!attempt) return { reason: "invalid_transaction" };

      try {
        const result = await oidc.authorizationCodeGrant(await discover(), response, {
          expectedState: state,
          expectedNonce: attempt.nonce,
          pkceCodeVerifier: decryptSecret(key, attempt.verifier_enc, verifierAad(stateHash)),
        });
        const claims = result.claims();
        if (claims?.iss !== settings.issuer || !claims.sub) return { reason: "invalid_provider_response" };
        const userId = settings.subjects.get(claims.sub);
        return userId ? { userId, subject: claims.sub, startedAt: attempt.started_at, claims } : { reason: "unlinked_identity" };
      } catch {
        // Provider bodies and library errors may contain codes or tokens.
        return { reason: "invalid_provider_response" };
      }
    },
  };
}
