/** Whether this page is a share link's, not the drive itself. */
export function isLinkPage(): boolean {
    return typeof window !== 'undefined' && /^\/l\/?$/.test(window.location.pathname);
}
