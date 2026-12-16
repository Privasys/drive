'use client';

// The file picker. An app the holder connected to their Drive opens this page
// in its own window (never a frame: the enclave serves it with
// frame-ancestors 'none') to have the holder choose files for it to read, or a
// folder for it to save one file into. The app never sees the Drive: it gets,
// through postMessage to its own registered origins only, one single-use grant
// per file chosen, or one for the save.

import { useCallback, useEffect, useMemo, useState } from 'react';
import { useDrive } from '~/lib/use-drive';
import { SignInGate } from '~/components/sign-in-gate';
import {
    createPick,
    getPickApp,
    listChildren,
    type DriveNode,
    type PickApp,
    type PickResult
} from '~/lib/drive-api';
import { ChevronRight, FileIcon, FolderIcon } from '~/components/icons';

const MAX_FILES = 20;
const MAX_BYTES = 100 * 1024 * 1024;
const COPY_LINE = "A copy goes into the app's workspace; removing access later does not recall it.";

interface Params {
    mode: 'open' | 'save' | null;
    app: string;
    nonce: string;
    name: string;
}

function readParams(): Params {
    const q = new URLSearchParams(window.location.search);
    const mode = q.get('mode');
    return {
        mode: mode === 'open' || mode === 'save' ? mode : null,
        app: q.get('app') ?? '',
        nonce: q.get('nonce') ?? '',
        name: q.get('name') ?? ''
    };
}

/** Sends the outcome to the app's own origins, one exact target each, never '*'. */
function deliver(origins: string[], message: PickResult | Record<string, unknown>) {
    const opener = window.opener as Window | null;
    if (!opener) return false;
    for (const origin of origins) {
        try {
            opener.postMessage(message, origin);
        } catch {
            // An origin the browser refuses to address: the next may be the one.
        }
    }
    return true;
}

function formatSize(n: number): string {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
    return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export default function PickPage() {
    const { status } = useDrive();
    if (status === 'ready') return <Picker />;
    return <SignInGate />;
}

interface Crumb {
    id: string | null;
    name: string;
}

function Picker() {
    const { session, tenants, tenant: activeTenant } = useDrive();
    const [params] = useState<Params>(() => readParams());
    const [app, setApp] = useState<PickApp | null>(null);
    const [error, setError] = useState<string | null>(null);
    const [tenantID, setTenantID] = useState<string>(
        () => tenants.find((t) => t.kind === 'user')?.id ?? activeTenant?.id ?? ''
    );
    const [path, setPath] = useState<Crumb[]>([{ id: null, name: 'My Drive' }]);
    const [nodes, setNodes] = useState<DriveNode[]>([]);
    const [loading, setLoading] = useState(true);
    const [selected, setSelected] = useState<Map<string, DriveNode>>(new Map());
    const [name, setName] = useState(params.name);
    const [step, setStep] = useState<'choose' | 'confirm' | 'done'>('choose');
    const [busy, setBusy] = useState(false);
    const current = path[path.length - 1];

    const bad = !params.mode || !params.app || !params.nonce;

    useEffect(() => {
        if (!session || bad) return;
        getPickApp(session, params.app)
            .then(setApp)
            .catch((e) => setError(e instanceof Error ? e.message : 'Could not look the app up.'));
    }, [session, params.app, bad]);

    const load = useCallback(async () => {
        if (!session || !tenantID) return;
        setLoading(true);
        try {
            const kids = await listChildren(session, tenantID, current.id);
            const sorted = [...kids].sort((a, b) =>
                a.kind === b.kind ? a.name.localeCompare(b.name) : a.kind === 'folder' ? -1 : 1
            );
            setNodes(params.mode === 'save' ? sorted.filter((n) => n.kind === 'folder') : sorted);
        } catch (e) {
            setError(e instanceof Error ? e.message : 'Could not list this folder.');
        } finally {
            setLoading(false);
        }
    }, [session, tenantID, current.id, params.mode]);

    useEffect(() => {
        void load();
    }, [load]);

    const cancel = useCallback(() => {
        if (app) {
            deliver(app.origins, {
                type: 'privasys-drive-pick',
                nonce: params.nonce,
                mode: params.mode,
                app_id: app.app_id,
                cancelled: true,
                items: []
            });
        }
        window.close();
    }, [app, params]);

    const toggle = (n: DriveNode) => {
        setSelected((prev) => {
            const next = new Map(prev);
            if (next.has(n.id)) next.delete(n.id);
            else if (next.size < MAX_FILES && n.size_bytes <= MAX_BYTES) next.set(n.id, n);
            return next;
        });
    };

    const confirm = async () => {
        if (!session || !app || !params.mode) return;
        setBusy(true);
        setError(null);
        try {
            const result =
                params.mode === 'open'
                    ? await createPick(session, {
                          app_id: app.app_id,
                          mode: 'open',
                          nonce: params.nonce,
                          files: [...selected.values()].map((n) => ({ tenant_id: n.tenant_id, node_id: n.id }))
                      })
                    : await createPick(session, {
                          app_id: app.app_id,
                          mode: 'save',
                          nonce: params.nonce,
                          tenant_id: tenantID,
                          folder_id: current.id ?? '',
                          name: name.trim()
                      });
            if (!deliver(result.origins, result)) {
                setError('The app that asked is no longer open. Start again from the app.');
                return;
            }
            setStep('done');
            window.setTimeout(() => window.close(), 600);
        } catch (e) {
            setError(e instanceof Error ? e.message : 'Could not complete this.');
        } finally {
            setBusy(false);
        }
    };

    const destination = path.map((c) => c.name).join(' / ');
    const canContinue =
        params.mode === 'open' ? selected.size > 0 : current.id !== null && name.trim().length > 0;

    const headline = useMemo(() => {
        const who = app?.display_name ?? 'An app';
        return params.mode === 'open'
            ? `${who} wants to read files from your Drive`
            : `${who} wants to save "${name.trim() || 'a file'}" into a folder you choose`;
    }, [app, params.mode, name]);

    if (bad) {
        return (
            <Shell>
                <p className="text-sm">This page opens from an app that asks for your files. Start again from the app.</p>
            </Shell>
        );
    }
    if (!app) {
        return (
            <Shell>
                <p className="text-sm" style={{ color: error ? 'var(--drv-danger, #c00)' : 'var(--drv-text-muted)' }}>
                    {error ?? 'Loading…'}
                </p>
            </Shell>
        );
    }
    if (!app.connected) {
        return (
            <Shell title={app.display_name}>
                <p className="text-sm">
                    {app.display_name} is not connected to your Drive. Connect it from the app first, then try again.
                </p>
                <Actions>
                    <button onClick={cancel} className="rounded-full px-4 py-1.5 text-sm hover:bg-[var(--drv-hover)]">
                        Close
                    </button>
                </Actions>
            </Shell>
        );
    }
    if (step === 'done') {
        return (
            <Shell title={app.display_name}>
                <p className="text-sm">Done. You can return to {app.display_name}.</p>
            </Shell>
        );
    }

    if (step === 'confirm') {
        return (
            <Shell title={headline}>
                {params.mode === 'open' ? (
                    <ul className="mb-3 max-h-[40vh] overflow-auto text-sm">
                        {[...selected.values()].map((n) => (
                            <li key={n.id} className="flex items-center gap-2 py-1">
                                <FileIcon width={16} height={16} />
                                <span className="flex-1 truncate">{n.name}</span>
                                <span style={{ color: 'var(--drv-text-muted)' }}>{formatSize(n.size_bytes)}</span>
                            </li>
                        ))}
                    </ul>
                ) : (
                    <p className="mb-3 text-sm">
                        &ldquo;{name.trim()}&rdquo; will be saved in <strong>{destination}</strong>. If a file of that
                        name is there, the new one gets a different name; nothing is overwritten.
                    </p>
                )}
                <p className="rounded-lg px-3 py-2 text-sm" style={{ background: 'var(--drv-accent-weak)' }}>
                    {COPY_LINE}
                </p>
                <p className="mt-2 text-xs" style={{ color: 'var(--drv-text-muted)' }}>
                    {params.mode === 'open'
                        ? `${app.display_name} can read each file once, within 10 minutes. It sees nothing else in your Drive.`
                        : `${app.display_name} can save this one file once, within 10 minutes. It cannot see or change anything else in your Drive.`}
                </p>
                {error && (
                    <p className="mt-2 text-sm" style={{ color: 'var(--drv-danger, #c00)' }}>
                        {error}
                    </p>
                )}
                <Actions>
                    <button
                        onClick={() => setStep('choose')}
                        disabled={busy}
                        className="rounded-full px-4 py-1.5 text-sm hover:bg-[var(--drv-hover)]"
                    >
                        Back
                    </button>
                    <button onClick={() => void confirm()} disabled={busy} className="drv-btn-primary rounded-full px-4 py-1.5 text-sm">
                        {busy ? 'Allowing…' : params.mode === 'open' ? 'Allow reading' : 'Allow saving'}
                    </button>
                </Actions>
            </Shell>
        );
    }

    return (
        <Shell title={headline}>
            {tenants.length > 1 && (
                <select
                    value={tenantID}
                    onChange={(e) => {
                        setTenantID(e.target.value);
                        setPath([{ id: null, name: 'My Drive' }]);
                        setSelected(new Map());
                    }}
                    className="mb-2 rounded-lg border px-2 py-1 text-sm"
                    style={{ borderColor: 'var(--drv-border)', background: 'var(--drv-surface)' }}
                >
                    {tenants.map((t) => (
                        <option key={t.id} value={t.id}>
                            {t.kind === 'user' ? 'My Drive' : t.name}
                        </option>
                    ))}
                </select>
            )}
            <div className="flex flex-wrap items-center gap-1 border-b pb-2 text-sm" style={{ borderColor: 'var(--drv-border)' }}>
                {path.map((c, i) => (
                    <span key={`${c.id ?? 'root'}-${i}`} className="flex items-center gap-1">
                        {i > 0 && <ChevronRight style={{ color: 'var(--drv-text-muted)' }} />}
                        <button
                            onClick={() => setPath((p) => p.slice(0, i + 1))}
                            className="rounded px-1 py-0.5 hover:bg-[var(--drv-hover)]"
                        >
                            {c.name}
                        </button>
                    </span>
                ))}
            </div>
            <div className="max-h-[46vh] min-h-[180px] overflow-auto py-1">
                {loading ? (
                    <p className="py-8 text-center text-sm" style={{ color: 'var(--drv-text-muted)' }}>
                        Loading…
                    </p>
                ) : nodes.length === 0 ? (
                    <p className="py-8 text-center text-sm" style={{ color: 'var(--drv-text-muted)' }}>
                        {params.mode === 'save' ? 'No subfolders here.' : 'This folder is empty.'}
                    </p>
                ) : (
                    nodes.map((n) =>
                        n.kind === 'folder' ? (
                            <button
                                key={n.id}
                                onClick={() => setPath((p) => [...p, { id: n.id, name: n.name }])}
                                className="flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left text-sm hover:bg-[var(--drv-hover)]"
                            >
                                <FolderIcon width={20} height={20} style={{ color: 'var(--drv-accent)' }} />
                                <span className="flex-1 truncate">{n.name}</span>
                                <ChevronRight style={{ color: 'var(--drv-text-muted)' }} />
                            </button>
                        ) : (
                            <label
                                key={n.id}
                                className="flex w-full cursor-pointer items-center gap-3 rounded-lg px-3 py-2 text-sm hover:bg-[var(--drv-hover)]"
                                style={{ opacity: n.size_bytes > MAX_BYTES ? 0.5 : 1 }}
                                title={n.size_bytes > MAX_BYTES ? 'Larger than 100 MB' : undefined}
                            >
                                <input
                                    type="checkbox"
                                    checked={selected.has(n.id)}
                                    disabled={n.size_bytes > MAX_BYTES || (!selected.has(n.id) && selected.size >= MAX_FILES)}
                                    onChange={() => toggle(n)}
                                />
                                <FileIcon width={18} height={18} />
                                <span className="flex-1 truncate">{n.name}</span>
                                <span className="text-xs" style={{ color: 'var(--drv-text-muted)' }}>
                                    {formatSize(n.size_bytes)}
                                </span>
                            </label>
                        )
                    )
                )}
            </div>
            {params.mode === 'save' && (
                <label className="mt-2 flex items-center gap-2 text-sm">
                    <span>File name</span>
                    <input
                        value={name}
                        onChange={(e) => setName(e.target.value)}
                        maxLength={200}
                        className="flex-1 rounded-lg border px-2 py-1"
                        style={{ borderColor: 'var(--drv-border)', background: 'var(--drv-surface)' }}
                    />
                </label>
            )}
            {error && (
                <p className="mt-2 text-sm" style={{ color: 'var(--drv-danger, #c00)' }}>
                    {error}
                </p>
            )}
            <Actions>
                <span className="mr-auto truncate text-xs" style={{ color: 'var(--drv-text-muted)' }}>
                    {params.mode === 'open'
                        ? `${selected.size} of at most ${MAX_FILES} files chosen`
                        : current.id === null
                          ? 'Open the folder to save into'
                          : `Save into ${current.name}`}
                </span>
                <button onClick={cancel} className="rounded-full px-4 py-1.5 text-sm hover:bg-[var(--drv-hover)]">
                    Cancel
                </button>
                <button
                    onClick={() => setStep('confirm')}
                    disabled={!canContinue}
                    className="drv-btn-primary rounded-full px-4 py-1.5 text-sm disabled:opacity-50"
                >
                    Continue
                </button>
            </Actions>
        </Shell>
    );
}

function Shell({ title, children }: { title?: string; children: React.ReactNode }) {
    return (
        <main className="mx-auto max-w-lg px-5 py-6">
            <div className="mb-1 text-xs font-semibold uppercase tracking-wide" style={{ color: 'var(--drv-text-muted)' }}>
                Privasys Drive
            </div>
            {title && <h1 className="mb-3 text-[17px] font-semibold">{title}</h1>}
            {children}
        </main>
    );
}

function Actions({ children }: { children: React.ReactNode }) {
    return <div className="mt-4 flex items-center justify-end gap-2">{children}</div>;
}
