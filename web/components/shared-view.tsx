'use client';

import { useCallback, useEffect, useState } from 'react';
import type { AppChannel } from '@privasys/auth';
import { downloadFile, listShared, type SharedItem } from '~/lib/drive-api';
import { avatarColor, formatBytes, granteeLabel, initials } from '~/lib/format';
import { SharedBrowser } from './shared-browser';
import { ChevronRight, DownloadIcon, FileIcon, FolderIcon, PeopleIcon } from './icons';

/** A shared item, by the drive it lives in and its id there. */
export interface Share {
    tenantID: string;
    nodeID: string;
}

export function SharedView({
    session,
    share,
    insideID,
    onOpen,
    onLeave
}: {
    session: AppChannel;
    /** The item the page's address names: a folder opens, a file is
     * highlighted. */
    share: Share | null;
    /** The item open inside that folder. */
    insideID?: string;
    /** Go to a shared folder, an item inside it, or with none to the list. */
    onOpen: (share?: Share, insideID?: string) => void;
    /** Close what is open inside the shared folder. */
    onLeave: (share?: Share, insideID?: string) => void;
}) {
    const [items, setItems] = useState<SharedItem[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const named = share ? items.find((x) => x.tenant_id === share.tenantID && x.node_id === share.nodeID) : undefined;
    const browsing = named?.kind === 'folder' ? named : null;
    const focused = named?.kind === 'file' ? named.grant_id : null;

    const load = useCallback(async () => {
        setLoading(true);
        setError(null);
        try {
            setItems(await listShared(session));
        } catch (e) {
            setError(e instanceof Error ? e.message : 'Could not load shared items.');
        } finally {
            setLoading(false);
        }
    }, [session]);

    useEffect(() => {
        void load();
    }, [load]);

    useEffect(() => {
        if (focused) document.getElementById(`shared-${focused}`)?.scrollIntoView({ block: 'center' });
    }, [focused]);

    const download = async (it: SharedItem) => {
        try {
            const bytes = await downloadFile(session, it.tenant_id, it.node_id);
            const blob = new Blob([bytes as BlobPart]);
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = it.name;
            document.body.appendChild(a);
            a.click();
            a.remove();
            URL.revokeObjectURL(url);
        } catch (e) {
            setError(e instanceof Error ? e.message : 'Download failed.');
        }
    };

    if (browsing) {
        const here = { tenantID: browsing.tenant_id, nodeID: browsing.node_id };
        return (
            <div className="flex h-full flex-col">
                <div className="flex items-center gap-1 border-b px-5 py-3.5" style={{ borderColor: 'var(--drv-border)' }}>
                    <button
                        onClick={() => onOpen()}
                        className="rounded px-1.5 py-0.5 text-[15px] font-medium hover:bg-[var(--drv-hover)]"
                        style={{ color: 'var(--drv-text-muted)' }}
                    >
                        Shared with me
                    </button>
                    <ChevronRight style={{ color: 'var(--drv-text-muted)' }} />
                    <span className="truncate text-[15px] font-medium">{browsing.name}</span>
                </div>
                <div className="drv-scroll min-h-0 flex-1 overflow-auto p-4">
                    <SharedBrowser
                        key={browsing.node_id}
                        session={session}
                        tenantID={browsing.tenant_id}
                        rootID={browsing.node_id}
                        rootName={browsing.name}
                        nodeID={insideID}
                        onOpen={(id) => onOpen(here, id)}
                        onLeave={(id) => onLeave(here, id)}
                    />
                </div>
            </div>
        );
    }

    return (
        <div className="flex h-full flex-col">
            <div className="border-b px-5 py-3.5" style={{ borderColor: 'var(--drv-border)' }}>
                <h2 className="text-[15px] font-medium">Shared with me</h2>
            </div>
            <div className="drv-scroll min-h-0 flex-1 overflow-auto p-4">
                {error && (
                    <div className="mb-3 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-500">
                        {error}
                    </div>
                )}
                {loading ? (
                    <div className="py-20 text-center text-sm" style={{ color: 'var(--drv-text-muted)' }}>
                        Loading…
                    </div>
                ) : items.length === 0 ? (
                    <div className="flex flex-col items-center justify-center py-24 text-center">
                        <PeopleIcon width={52} height={52} style={{ color: 'var(--drv-border)' }} />
                        <p className="mt-4 text-sm font-medium">Nothing shared with you yet</p>
                        <p className="mt-1 text-sm" style={{ color: 'var(--drv-text-muted)' }}>
                            Files and folders others share with you will appear here.
                        </p>
                    </div>
                ) : (
                    <div
                        className="overflow-hidden rounded-xl border"
                        style={{ borderColor: 'var(--drv-border)', background: 'var(--drv-surface)' }}
                    >
                        {items.map((it) => (
                            <div
                                key={it.grant_id}
                                id={`shared-${it.grant_id}`}
                                className={`group flex items-center gap-3 px-4 py-3 hover:bg-[var(--drv-hover)]${it.kind === 'folder' ? ' cursor-pointer' : ''}`}
                                style={{
                                    borderBottom: '1px solid var(--drv-border)',
                                    background: focused === it.grant_id ? 'var(--drv-accent-weak)' : undefined
                                }}
                                onClick={
                                    it.kind === 'folder' ? () => onOpen({ tenantID: it.tenant_id, nodeID: it.node_id }) : undefined
                                }
                            >
                                {it.kind === 'folder' ? (
                                    <FolderIcon width={22} height={22} style={{ color: 'var(--drv-accent)' }} />
                                ) : (
                                    <FileIcon width={22} height={22} style={{ color: 'var(--drv-text-muted)' }} />
                                )}
                                <div className="min-w-0 flex-1">
                                    <div className="truncate text-sm font-medium">{it.name}</div>
                                    <div className="flex items-center gap-1.5 text-xs" style={{ color: 'var(--drv-text-muted)' }}>
                                        <span
                                            className="flex h-4 w-4 items-center justify-center rounded-full text-[8px] font-semibold text-white"
                                            style={{ background: avatarColor(it.shared_by) }}
                                        >
                                            {initials(granteeLabel(`subject:${it.shared_by}`))}
                                        </span>
                                        Shared by {granteeLabel(`subject:${it.shared_by}`)}
                                        {it.kind === 'file' && <> · {formatBytes(it.size_bytes)}</>}
                                    </div>
                                </div>
                                <span
                                    className="rounded-full px-2 py-0.5 text-xs"
                                    style={{ background: 'var(--drv-accent-weak)', color: 'var(--drv-accent)' }}
                                >
                                    {it.scope === 'write' ? 'Can edit' : 'Can view'}
                                </span>
                                {it.kind === 'file' && (
                                    <button
                                        title="Download"
                                        onClick={() => void download(it)}
                                        className="flex h-8 w-8 items-center justify-center rounded-lg opacity-0 transition-opacity hover:bg-[var(--drv-selected)] group-hover:opacity-100"
                                        style={{ color: 'var(--drv-text-muted)' }}
                                    >
                                        <DownloadIcon width={18} height={18} />
                                    </button>
                                )}
                            </div>
                        ))}
                    </div>
                )}
            </div>
        </div>
    );
}
