'use client';

import { useEffect, useMemo, useState } from 'react';
import { AttestationStatusBadge } from '@privasys/attestation-view';
import { Navbar, Footer } from '@privasys/ui';
import { EnclaveAttestationProvider, useEnclaveAttestation } from '~/lib/enclave-attestation';
import { useDrive } from '~/lib/use-drive';
import type { Route, View } from '~/lib/route';
import { useRoute } from '~/lib/use-route';
import { avatarColor, initials } from '~/lib/format';
import { FileBrowser } from './file-browser';
import { SharedView } from './shared-view';
import { RequestsView } from './requests-view';
import { MembersView } from './members-view';
import { KeyBanner } from './key-banner';
import { KeyRenewalNotice } from './key-renewals';
import { InsightsView } from './insights-view';
import { GraphView } from './graph-view';
import { SecurityView } from './security-view';
import { TrustFooter } from './trust-footer';
import { StorageGauge } from './storage-gauge';
import { AppsView } from './apps-view';
import { AppFoldersView } from './app-folders-view';
import { AppsIcon, ChartIcon, FolderIcon, GraphIcon, HomeIcon, InboxIcon, PeopleIcon, PlusIcon } from './icons';

const FOOTER_LINKS = [{ label: 'Legal', href: 'https://privasys.org/legal/', external: true }];

export function DriveApp() {
    const { me, name, tenant: lastTenant, tenants: listed, switchTenant, newWorkspace, session, signOut, holderToken } = useDrive();
    const { route, go, leave } = useRoute();
    const [creating, setCreating] = useState(false);
    const [wsName, setWsName] = useState('');
    const [wsError, setWsError] = useState<string | null>(null);
    const [wsBusy, setWsBusy] = useState(false);

    // The address decides what is shown, and everything that moves around
    // Drive changes the address: so back, forward, a reload and a bookmark all
    // lead where they say. The drive it names is the one shown; a view that
    // names none keeps the last.
    // A drive made by this very sign-in is not in the list read before it.
    const tenants = useMemo(
        () => (lastTenant && !listed.some((t) => t.id === lastTenant.id) ? [...listed, lastTenant] : listed),
        [listed, lastTenant]
    );
    const personal = tenants.find((t) => t.kind === 'user');
    const named = route && route.view !== 'shared' ? route.driveID : undefined;
    const tenant = named ? (tenants.find((t) => t.id === named) ?? null) : lastTenant;
    useEffect(() => {
        if (tenant && tenant.id !== lastTenant?.id) switchTenant(tenant);
    }, [tenant, lastTenant, switchTenant]);

    // An address that names no place, or a drive that is not this person's
    // (somebody else signed in here before), becomes their own drive's.
    const guestOnly = !!session && !lastTenant && !!me?.guest;
    const homeID = (personal ?? tenants[0])?.id;
    const lost = guestOnly
        ? route?.view !== 'shared'
        : !route || !tenant || (route.view === 'files' && !route.driveID);
    useEffect(() => {
        if (!session || !lost) return;
        if (guestOnly) go({ view: 'shared' }, { replace: true });
        else if (homeID) go({ view: 'files', driveID: homeID }, { replace: true });
    }, [session, lost, guestOnly, homeID, go]);

    const view: View = route?.view ?? 'files';
    const shared = (
        <SharedView
            session={session!}
            share={
                route?.view === 'shared' && route.driveID && route.nodeID
                    ? { tenantID: route.driveID, nodeID: route.nodeID }
                    : null
            }
            insideID={route?.view === 'shared' ? route.insideID : undefined}
            onOpen={(s, insideID) =>
                go({ view: 'shared', ...(s ? { driveID: s.tenantID, nodeID: s.nodeID, insideID } : {}) })
            }
            onLeave={(s, insideID) =>
                leave({ view: 'shared', ...(s ? { driveID: s.tenantID, nodeID: s.nodeID, insideID } : {}) })
            }
        />
    );

    // A guest signed in without the wallet and owns no drive: what was shared
    // with them is all there is to show.
    if (guestOnly) {
        return (
            <div className="flex min-h-screen flex-col" style={{ background: 'var(--drv-surface)' }}>
                <Navbar
                    brandSuffix="Drive"
                    fullWidth
                    trailing={<UserMenu name={name} email={me?.email} onSignOut={() => signOut()} note="Signed in without the Privasys Wallet" />}
                />
                <main className="flex min-w-0 flex-1 flex-col pt-14" style={{ background: 'var(--drv-surface-2)' }}>
                    {shared}
                </main>
                <Footer
                    className="!mt-0"
                    companyLine="Every file is sealed inside a hardware-protected enclave. A drive of your own comes with the Privasys Wallet."
                    links={FOOTER_LINKS}
                />
            </div>
        );
    }

    if (!session || !tenant || lost) return null;

    const workspaces = tenants.filter((t) => t.kind === 'enterprise');
    const isEnterprise = tenant.kind === 'enterprise';
    // Insights is owner/admin only (a personal drive is always yours).
    const canSeeInsights =
        tenant.kind === 'user' || tenant.role === 'owner' || tenant.role === 'admin';

    const pick = (t: typeof tenant) => go({ view: 'files', driveID: t.id });
    const show = (v: View) => go(v === 'shared' || v === 'security' ? { view: v } : { view: v, driveID: tenant.id });
    const files = (nodeID?: string): Route => ({ view: 'files', driveID: tenant.id, nodeID });

    const createWs = async () => {
        const n = wsName.trim();
        if (!n) return;
        setWsBusy(true);
        setWsError(null);
        try {
            const t = await newWorkspace(n);
            setCreating(false);
            setWsName('');
            go({ view: 'files', driveID: t.id });
        } catch (e) {
            setWsError(e instanceof Error ? e.message : 'Could not create the workspace.');
        } finally {
            setWsBusy(false);
        }
    };

    return (
        <EnclaveAttestationProvider>
            <div className="flex min-h-screen flex-col" style={{ background: 'var(--drv-surface)' }}>
                <Navbar
                    brandSuffix="Drive"
                    fullWidth
                    trailing={
                        <div className="flex items-center gap-3">
                            <HeaderBadge onOpen={() => show('security')} />
                            <UserMenu name={name} email={me?.email} onSignOut={() => signOut()} />
                        </div>
                    }
                />

                <div className="flex flex-1 pt-14">
                    {/* Sidebar: stretches with the row; the nav sticks under the
                        header. */}
                    <aside
                        className="hidden w-56 shrink-0 flex-col border-r sm:flex"
                        style={{ borderColor: 'var(--drv-border)' }}
                    >
                        <nav className="flex flex-1 flex-col gap-1 overflow-auto p-3">
                            {personal && (
                                <SidebarItem
                                    active={view === 'files' && tenant.id === personal.id}
                                    onClick={() => pick(personal)}
                                    icon={<HomeIcon width={18} height={18} />}
                                    label="My Drive"
                                />
                            )}
                            <SidebarItem
                                active={view === 'shared'}
                                onClick={() => show('shared')}
                                icon={<PeopleIcon width={18} height={18} />}
                                label="Shared with me"
                            />
                            <SidebarItem
                                active={view === 'requests'}
                                onClick={() => show('requests')}
                                icon={<InboxIcon width={18} height={18} />}
                                label="Requests"
                            />
                            <SidebarItem
                                active={view === 'graph'}
                                onClick={() => show('graph')}
                                icon={<GraphIcon width={18} height={18} />}
                                label="Graph"
                            />
                            <SidebarItem
                                active={view === 'apps'}
                                onClick={() => show('apps')}
                                icon={<AppsIcon width={18} height={18} />}
                                label="Apps with access"
                            />
                            <SidebarItem
                                active={view === 'app-folders'}
                                onClick={() => show('app-folders')}
                                icon={<FolderIcon width={18} height={18} />}
                                label="App folders"
                            />
                            {canSeeInsights && (
                                <SidebarItem
                                    active={view === 'insights'}
                                    onClick={() => show('insights')}
                                    icon={<ChartIcon width={18} height={18} />}
                                    label="Insights"
                                />
                            )}

                            {/* Workspaces (enterprise tenants) */}
                            <div
                                className="mt-4 mb-1 flex items-center justify-between px-4 text-xs font-medium"
                                style={{ color: 'var(--drv-text-muted)' }}
                            >
                                Workspaces
                                <button
                                    title="New workspace"
                                    onClick={() => setCreating((v) => !v)}
                                    className="rounded p-0.5 hover:bg-[var(--drv-hover)]"
                                >
                                    <PlusIcon width={14} height={14} />
                                </button>
                            </div>
                            {creating && (
                                <div className="mb-1 px-2">
                                    <input
                                        autoFocus
                                        value={wsName}
                                        onChange={(e) => setWsName(e.target.value)}
                                        onKeyDown={(e) => {
                                            if (e.key === 'Enter') void createWs();
                                            if (e.key === 'Escape') setCreating(false);
                                        }}
                                        placeholder="Workspace name"
                                        disabled={wsBusy}
                                        className="w-full rounded-lg border px-2.5 py-1.5 text-sm outline-none focus:border-[var(--drv-accent)]"
                                        style={{ borderColor: 'var(--drv-border)', background: 'var(--drv-surface)' }}
                                    />
                                    {wsError && <p className="mt-1 text-xs text-red-500">{wsError}</p>}
                                </div>
                            )}
                            {workspaces.length === 0 && !creating && (
                                <p className="px-4 py-1 text-xs" style={{ color: 'var(--drv-text-muted)' }}>
                                    Shared drives for a team.
                                </p>
                            )}
                            {workspaces.map((w) => (
                                <SidebarItem
                                    key={w.id}
                                    active={view === 'files' && tenant.id === w.id}
                                    onClick={() => pick(w)}
                                    icon={<FolderIcon width={18} height={18} />}
                                    label={w.name}
                                />
                            ))}

                            {isEnterprise && (
                                <>
                                    <div
                                        className="mt-4 mb-1 px-4 text-xs font-medium"
                                        style={{ color: 'var(--drv-text-muted)' }}
                                    >
                                        {tenant.name}
                                    </div>
                                    <SidebarItem
                                        active={view === 'members'}
                                        onClick={() => show('members')}
                                        icon={<PeopleIcon width={18} height={18} />}
                                        label="Members"
                                    />
                                </>
                            )}
                        </nav>
                        <StorageGauge key={tenant.id} session={session} tenant={tenant} />
                        <TrustFooter session={session} onOpenSecurity={() => show('security')} />
                    </aside>

                    {/* Main */}
                    <main className="flex min-w-0 flex-1 flex-col" style={{ background: 'var(--drv-surface-2)' }}>
                        <KeyBanner />
                        <KeyRenewalNotice key={`renewal-${tenant.id}`} session={session} tenantID={tenant.id} />
                        {view === 'files' ? (
                            <FileBrowser
                                key={tenant.id}
                                session={session}
                                tenant={tenant}
                                me={me}
                                nodeID={route?.nodeID}
                                onOpen={(id) => go(files(id))}
                                onLeave={(parentID) => leave(files(parentID))}
                            />
                        ) : view === 'shared' ? (
                            shared
                        ) : view === 'requests' ? (
                            <RequestsView session={session} tenant={tenant} />
                        ) : view === 'insights' ? (
                            <InsightsView key={tenant.id} session={session} tenant={tenant} />
                        ) : view === 'graph' ? (
                            <GraphView key={tenant.id} session={session} tenant={tenant} />
                        ) : view === 'apps' ? (
                            <AppsView key={tenant.id} session={session} tenant={tenant} />
                        ) : view === 'app-folders' ? (
                            <AppFoldersView key={tenant.id} session={session} token={holderToken} />
                        ) : view === 'security' ? (
                            <SecurityView session={session} tenantID={tenant.id} onBack={() => leave(files())} />
                        ) : (
                            <MembersView session={session} tenant={tenant} mySub={me?.sub ?? ''} />
                        )}
                    </main>
                </div>

                {/* !mt-0 overrides the shared footer's 7.5rem marketing-page
                    top margin, which does not belong in an app shell. */}
                <Footer
                    className="!mt-0"
                    companyLine="Every file is sealed inside a hardware-protected enclave. Verify its attestation yourself; you don't have to trust us."
                    links={FOOTER_LINKS}
                />
            </div>
        </EnclaveAttestationProvider>
    );
}

// The result of the page's live check of the enclave, in the header. Opens the
// full report.
function HeaderBadge({ onOpen }: { onOpen: () => void }) {
    const { status, reason } = useEnclaveAttestation();
    return (
        <button
            type="button"
            onClick={onOpen}
            title="Open the enclave attestation report"
            className="hidden items-center rounded-full transition-opacity hover:opacity-80 sm:flex"
        >
            <AttestationStatusBadge status={status} reason={reason} verifiedLabel="Enclave verified" />
        </button>
    );
}

function UserMenu({
    name,
    email,
    onSignOut,
    note = 'Your personal drive'
}: {
    name: string;
    email?: string;
    onSignOut: () => void;
    note?: string;
}) {
    const [open, setOpen] = useState(false);
    const label = name || email || 'You';
    return (
        <div className="relative">
            <button
                onClick={() => setOpen((v) => !v)}
                className="flex h-9 w-9 items-center justify-center rounded-full text-sm font-semibold text-white"
                style={{ background: avatarColor(label) }}
                title={label}
            >
                {initials(label)}
            </button>
            {open && (
                <>
                    <div className="fixed inset-0 z-10" onClick={() => setOpen(false)} />
                    <div
                        className="absolute right-0 z-20 mt-2 w-64 rounded-xl border p-2 shadow-lg"
                        style={{ background: 'var(--drv-surface)', borderColor: 'var(--drv-border)' }}
                    >
                        <div className="px-3 py-2">
                            <div className="truncate text-sm font-medium">{name || 'Your account'}</div>
                            {email && (
                                <div className="mt-0.5 truncate text-xs" style={{ color: 'var(--drv-text-muted)' }}>
                                    {email}
                                </div>
                            )}
                            <div className="mt-0.5 text-xs" style={{ color: 'var(--drv-text-muted)' }}>
                                {note}
                            </div>
                        </div>
                        <button
                            onClick={onSignOut}
                            className="mt-1 w-full rounded-lg px-3 py-2 text-left text-sm hover:bg-[var(--drv-hover)]"
                        >
                            Sign out
                        </button>
                    </div>
                </>
            )}
        </div>
    );
}

function SidebarItem({
    active,
    onClick,
    icon,
    label
}: {
    active: boolean;
    onClick: () => void;
    icon: React.ReactNode;
    label: string;
}) {
    return (
        <button
            onClick={onClick}
            className="flex items-center gap-3 rounded-full px-4 py-2.5 text-left text-sm font-medium transition-colors"
            style={{
                background: active ? 'var(--drv-accent-weak)' : 'transparent',
                color: active ? 'var(--drv-accent)' : 'var(--drv-text)'
            }}
        >
            {icon}
            <span className="truncate">{label}</span>
        </button>
    );
}
