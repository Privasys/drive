// Paying for what a share link requires of its visitors.
//
// The platform charges the account of the session that authorises a payment,
// and takes only its own tokens, which no app is ever given. So the page
// talks to the platform itself: it reads the prices there, authorises the
// payment there, and hands Drive the authorisation's id and what it covers.

import { isGovVerified, marketplaceKeyOf, type CanonicalAttribute } from '@privasys/auth';
import { RUNTIME } from './runtime-config';

/** One disclosure and what it costs, as the platform answers it. */
export interface PricedAttribute {
    key: string;
    assurance?: string;
    price_credits: number;
}

/** A payment the sharer authorised, in the shape Drive takes it. */
export interface LinkPayment {
    grant_id: string;
    expires_at?: string;
    attributes: PricedAttribute[];
}

async function call<T>(token: string, method: string, path: string, body?: unknown): Promise<T> {
    const res = await fetch(`${RUNTIME.apiBase}/api/v1${path}`, {
        method,
        headers: {
            Accept: 'application/json',
            Authorization: `Bearer ${token}`,
            ...(body === undefined ? {} : { 'Content-Type': 'application/json' })
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) })
    });
    const data = (await res.json().catch(() => null)) as (T & { error?: string }) | null;
    if (!res.ok || !data) {
        throw new Error(data?.error ?? `The platform did not accept the payment (${res.status}). Try again.`);
    }
    return data;
}

/** What each disclosure costs one visitor, by marketplace key. */
export async function fetchPrices(token: string): Promise<Map<string, number>> {
    const data = await call<{ attributes?: PricedAttribute[] | null }>(token, 'GET', '/attributes');
    return new Map(
        (data.attributes ?? []).filter((a) => a.key && typeof a.price_credits === 'number').map((a) => [a.key, a.price_credits])
    );
}

/**
 * The marketplace keys behind the chosen attributes that have to be paid for:
 * those certified from a government ID. The same field typed by its holder is
 * another key, and free.
 */
export function paidKeys(attrs: readonly CanonicalAttribute[], chosen: readonly string[]): string[] {
    return attrs
        .filter((a) => chosen.includes(a.key) && isGovVerified(a))
        .map((a) => marketplaceKeyOf(a))
        .filter((k): k is string => !!k);
}

/**
 * Authorise the payment for a link's visitors: charged to this session's
 * account, only when a visitor proves what is asked, until it is withdrawn or
 * its limit is reached.
 */
export async function authorisePayment(
    token: string,
    terms: { clientID: string; attributes: string[]; once: boolean; spendLimitCredits?: number }
): Promise<LinkPayment> {
    const g = await call<{ id: string; expires_at?: string; attributes: PricedAttribute[] }>(
        token,
        'POST',
        '/attribute-billing-grants',
        {
            client_id: terms.clientID,
            attributes: terms.attributes,
            standing: true,
            ...(terms.once ? { max_uses: 1 } : {}),
            ...(!terms.once && terms.spendLimitCredits ? { spend_limit_credits: terms.spendLimitCredits } : {})
        }
    );
    return { grant_id: g.id, ...(g.expires_at ? { expires_at: g.expires_at } : {}), attributes: g.attributes };
}

/** Withdraw a payment: nothing new is charged to it. */
export async function withdrawPayment(token: string, grantID: string): Promise<void> {
    await call(token, 'DELETE', `/attribute-billing-grants/${encodeURIComponent(grantID)}`);
}
