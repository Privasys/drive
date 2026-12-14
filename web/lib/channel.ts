import type { AppChannel, AppResponse } from '@privasys/auth';

/**
 * `ch` with its `request` replaced and everything else passed through, so a
 * wrapper keeps up with what the SDK's channel offers. `fetch` and
 * `webSocket` are the channel's own and do not go through `request`.
 */
export function withRequest(
    ch: AppChannel,
    request: (method: string, path: string, body?: unknown, init?: RequestInit) => Promise<AppResponse>
): AppChannel {
    return {
        get transport() {
            return ch.transport;
        },
        get state() {
            return ch.state;
        },
        get ended() {
            return ch.ended;
        },
        onState: (cb) => ch.onState(cb),
        request,
        stream: (method, path, body, init) => ch.stream(method, path, body, init),
        openWebSocket: (path) => ch.openWebSocket(path),
        fetch: ch.fetch,
        webSocket: (url, opts) => ch.webSocket(url, opts)
    };
}
