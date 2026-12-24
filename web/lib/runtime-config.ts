// Where this UI's backend lives, read at runtime rather than baked at build.
//
// The UI ships inside the Drive image, and one image runs on every platform
// (dev and production alike), so nothing per-environment may be compiled in.
// The Drive service writes window.__DRIVE_CFG__ inline at the top of each
// page's <head> (service/internal/api/webui.go), from its own identity and
// the platform host the gateway names it by, so it is set before any of the
// app's chunks can run.
//
// Under `next dev` there is no Drive serving the page, so the NEXT_PUBLIC_*
// variables fill in, and failing those the production platform.

export interface DriveRuntimeConfig {
    /** Control plane base URL: attestation reports, attribute prices, /me. */
    apiBase: string;
    /** The Drive app's id on that control plane. */
    appId: string;
    /** The Drive enclave's platform hostname, which the sealed session is
     * attested against. An alias domain in the address bar never changes it. */
    appHost: string;
    /** The OAuth client a link's visitor signs in with: the one Drive binds a
     * link's billing grant to. Empty means the page's own client. */
    linkClientId: string;
    /** The audience the sign-in asks privasys.id for: this environment's
     * platform audience. Empty means the sign-in default. */
    audience: string;
    /** The OAuth client the sign-in uses (ui_client_id). Empty means the
     * built-in client. */
    clientId: string;
    /** Drive signs people in with subjects of its own (own_subjects). */
    ownSubjects: boolean;
}

declare global {
    interface Window {
        __DRIVE_CFG__?: Partial<DriveRuntimeConfig>;
    }
}

const FALLBACK: DriveRuntimeConfig = {
    apiBase: process.env.NEXT_PUBLIC_API_BASE_URL ?? 'https://api.developer.privasys.org',
    appId: process.env.NEXT_PUBLIC_DRIVE_APP_ID ?? '',
    appHost: process.env.NEXT_PUBLIC_DRIVE_APP_HOST ?? '',
    linkClientId: process.env.NEXT_PUBLIC_DRIVE_LINK_CLIENT_ID ?? '',
    audience: process.env.NEXT_PUBLIC_AUTH_AUDIENCE ?? '',
    clientId: '',
    ownSubjects: false
};

function read(): DriveRuntimeConfig {
    const injected = typeof window === 'undefined' ? undefined : window.__DRIVE_CFG__;
    return {
        apiBase: injected?.apiBase || FALLBACK.apiBase,
        appId: injected?.appId || FALLBACK.appId,
        appHost: injected?.appHost || FALLBACK.appHost,
        linkClientId: injected?.linkClientId || FALLBACK.linkClientId,
        audience: injected?.audience || FALLBACK.audience,
        clientId: injected?.clientId || FALLBACK.clientId,
        ownSubjects: injected?.ownSubjects === true
    };
}

/** privasys.id, where people sign in and approvals are asked for. */
export const IDP_ORIGIN = process.env.NEXT_PUBLIC_IDP_ORIGIN ?? 'https://privasys.id';

/** The audience of the platform this Drive runs on. */
export const PLATFORM_AUDIENCE_DEFAULT = 'privasys-platform';

/** This page's backend, fixed for the life of the page. */
export const RUNTIME: DriveRuntimeConfig = read();
