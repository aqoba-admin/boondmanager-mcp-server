// BoondManager JSON:API response types

export interface JsonApiResource {
  id: string;
  type: string;
  attributes: Record<string, unknown>;
  relationships?: Record<
    string,
    {
      data: { id: string; type: string } | { id: string; type: string }[] | null;
    }
  >;
  links?: Record<string, string>;
}

export interface JsonApiResponse {
  data: JsonApiResource | JsonApiResource[];
  included?: JsonApiResource[];
  meta?: {
    totals?: { rows: number };
    [key: string]: unknown;
  };
  links?: Record<string, string>;
}

/** A single request header contributed by an auth provider. */
export type AuthHeader = { name: string; value: string };

/**
 * Async auth provider. Returning a fresh header on every call lets us
 * support both static credentials (returns the same value forever) and
 * OAuth2 (refreshes the access token transparently before expiry).
 *
 * A provider may return one header or several (an external header provider
 * can supply more than one opaque header); returning a single header stays
 * backward compatible.
 */
export type BoondAuthProvider = () => Promise<AuthHeader | AuthHeader[]>;

export interface BoondConfig {
  baseUrl: string;
  auth: BoondAuthProvider;
  /**
   * Optional provider tried when the primary `auth` yields a 401 — the
   * built-in credentials, kept available behind an external header provider.
   */
  fallbackAuth?: BoondAuthProvider;
}

export interface SearchParams {
  // `| undefined` on purpose: the Zod-inferred search params carry it on every
  // optional key, and exactOptionalPropertyTypes rejects passing them otherwise.
  keywords?: string | undefined;
  page?: number | undefined;
  pageSize?: number | undefined;
  [key: string]: unknown;
}
