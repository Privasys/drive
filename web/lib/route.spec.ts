import { formatRoute, parseRoute, type Route } from './route';

const T = '031b5151-c496-4373-8377-5f17b72795dc';
const N = '9d0c6f1e-2b7a-4c55-8e3f-6a1b2c3d4e5f';
const M = '1c2d3e4f-0000-4c55-8e3f-6a1b2c3d4e5f';

describe('routes', () => {
    it('reads the addresses notifications and the wallet open', () => {
        expect(parseRoute('#files')).toEqual({ view: 'files' });
        expect(parseRoute('#shared')).toEqual({ view: 'shared' });
        expect(parseRoute(`#requests/${T}`)).toEqual({ view: 'requests', driveID: T });
        expect(parseRoute(`#shared/${T}/${N}`)).toEqual({ view: 'shared', driveID: T, nodeID: N });
        expect(parseRoute(`#/shared/${T}/${N}`)).toEqual({ view: 'shared', driveID: T, nodeID: N });
    });

    it('round-trips every place in Drive', () => {
        const places: Route[] = [
            { view: 'files', driveID: T },
            { view: 'files', driveID: T, nodeID: N },
            { view: 'shared' },
            { view: 'shared', driveID: T, nodeID: N },
            { view: 'shared', driveID: T, nodeID: N, insideID: M },
            { view: 'graph', driveID: T },
            { view: 'app-folders', driveID: T },
            { view: 'members', driveID: T },
            { view: 'security' }
        ];
        for (const r of places) expect(parseRoute(formatRoute(r))).toEqual(r);
    });

    it('ignores anything malformed', () => {
        for (const h of [
            '',
            '#',
            '#unknown',
            '#files/',
            `#files/${T}/${N}/x`,
            `#shared/${T}`,
            `#shared/${T}/${N}/${M}/x`,
            `#requests/${T}/${N}`,
            '#shared/../x',
            '#shared/a b/c',
            `#shared/${T}/<script>`
        ]) {
            expect(parseRoute(h)).toBeNull();
        }
    });
});
