import Gate from '../src/access/gate';
import Response from '../src/access/response';
import AuthorizationException from '../src/access/authorizationException';
import Authorizable from '../src/access/authorizable';
import { implement } from '@ostro/support/function';
import Authorize from '../src/middleware/authorize';
import AuthServiceProvider from '../src/authServiceProvider';

describe('Authorization Gate, Policy, Response, Authorizable, and Authorize Middleware', () => {
    describe('AuthorizationException', () => {
        test('defaults to 403 and supports custom status / asNotFound / response()', () => {
            const defaultEx = new AuthorizationException();
            expect(defaultEx.message).toBe('This action is unauthorized.');
            expect(defaultEx.statusCode).toBe(403);
            expect(defaultEx.code).toBeNull();
            expect(defaultEx.response()).toBeNull();

            const resp = Response.denyWithStatus(422, 'Custom deny', 'ERR_DENY');
            const ex = new AuthorizationException('Custom deny', 'ERR_DENY', resp);
            expect(ex.statusCode).toBe(422);
            expect(ex.code).toBe('ERR_DENY');
            expect(ex.response()).toBe(resp);

            ex.asNotFound();
            expect(ex.statusCode).toBe(404);
        });
    });

    describe('Response', () => {
        test('allow, deny, denyWithStatus, denyAsNotFound, authorize, toArray, toString', () => {
            const ok = Response.allow('Allowed', 'OK');
            expect(ok.allowed()).toBe(true);
            expect(ok.denied()).toBe(false);
            expect(ok.message()).toBe('Allowed');
            expect(ok.code()).toBe('OK');
            expect(ok.status()).toBeNull();
            expect(ok.authorize()).toBe(ok);
            expect(ok.toArray()).toEqual({ allowed: true, message: 'Allowed', code: 'OK' });
            expect(ok.toString()).toBe('Allowed');

            const blankAllow = Response.allow();
            expect(blankAllow.toString()).toBe('');

            const denied = Response.deny();
            expect(denied.denied()).toBe(true);
            expect(() => denied.authorize()).toThrow(AuthorizationException);

            const notFound = Response.denyAsNotFound('Hidden');
            expect(notFound.status()).toBe(404);
            try {
                notFound.authorize();
                fail('Expected AuthorizationException');
            } catch (err: any) {
                expect(err).toBeInstanceOf(AuthorizationException);
                expect(err.statusCode).toBe(404);
                expect(err.message).toBe('Hidden');
            }

            const manualNotFound = Response.deny('Nope').asNotFound();
            expect(manualNotFound.status()).toBe(404);

            // Default parameter branches
            expect(new Response(true).message()).toBeNull();
            expect(Response.denyWithStatus(403).message()).toBeNull();
            expect(Response.denyAsNotFound().status()).toBe(404);
        });
    });

    describe('Gate', () => {
        class Post {
            constructor(public ownerId: number) {}
        }

        class PostPolicy {
            public before(user: any, ability: string) {
                if (user?.isSuperAdmin) return true;
                if (ability === 'blocked-by-policy') return false;
                return null;
            }
            public update(user: any, post: Post) {
                return user?.id === post.ownerId;
            }
            public delete(user: any, post: Post) {
                return user?.id === post.ownerId
                    ? Response.allow('Owner can delete')
                    : Response.deny('Only owner can delete', 'NOT_OWNER');
            }
        }

        test('define, has, allows, denies, check, any, none, abilities, policies', async () => {
            const user = { id: 1, role: 'editor' };
            const gate = new Gate(null, () => user);

            gate.define('edit-post', (u, post) => u.id === post.ownerId);
            gate.define('publish-post', (u) => u.role === 'admin');

            expect(gate.has('edit-post')).toBe(true);
            expect(gate.has(['edit-post', 'publish-post'])).toBe(true);
            expect(gate.has(['edit-post', 'missing'])).toBe(false);
            expect(Object.keys(gate.abilities())).toEqual(['edit-post', 'publish-post']);

            const ownPost = new Post(1);
            const otherPost = new Post(2);

            expect(await gate.allows('edit-post', ownPost)).toBe(true);
            expect(await gate.denies('edit-post', otherPost)).toBe(true);
            expect(await gate.allows('unknown-ability')).toBe(false);

            expect(await gate.check(['edit-post'], ownPost)).toBe(true);
            expect(await gate.check(['edit-post', 'publish-post'], ownPost)).toBe(false);
            expect(await gate.any(['publish-post', 'edit-post'], ownPost)).toBe(true);
            expect(await gate.any(['publish-post'], ownPost)).toBe(false);
            expect(await gate.none(['publish-post'], ownPost)).toBe(true);
            expect(await gate.none(['edit-post'], ownPost)).toBe(false);
        });

        test('policy resolution (instance, class, container.make, object instance, null)', async () => {
            const container = { make: jest.fn((Cls: any) => new Cls()) };
            const gate = new Gate(container, () => ({ id: 1 }));
            gate.policy(Post, PostPolicy);

            expect(gate.policies().get(Post)).toBe(PostPolicy);
            expect(gate.getPolicyFor(null)).toBeNull();
            expect(gate.getPolicyFor(undefined)).toBeNull();
            expect(gate.getPolicyFor('Unknown')).toBeNull();

            const post = new Post(1);
            expect(await gate.allows('update', post)).toBe(true);
            expect(container.make).toHaveBeenCalledWith(PostPolicy);

            const res = await gate.inspect('delete', new Post(2));
            expect(res.denied()).toBe(true);
            expect(res.message()).toBe('Only owner can delete');
            expect(res.code()).toBe('NOT_OWNER');

            await expect(gate.authorize('update', post)).resolves.toBeInstanceOf(Response);
            await expect(gate.authorize('delete', new Post(2))).rejects.toThrow(AuthorizationException);

            // Policy before() returning true and false
            expect(await gate.forUser({ id: 99, isSuperAdmin: true }).allows('update', post)).toBe(true);
            expect(await gate.forUser({ id: 1 }).allows('blocked-by-policy', post)).toBe(false);

            // Fallback to defined ability when policy lacks the method
            gate.define('custom-action', () => true);
            expect(await gate.allows('custom-action', post)).toBe(true);

            // Policy registered as plain object instance & without container.make
            const gateNoContainer = new Gate(null, () => ({ id: 1 }));
            gateNoContainer.policy(Post, PostPolicy);
            expect(await gateNoContainer.allows('update', post)).toBe(true);

            const plainPolicy = { view: () => true };
            gateNoContainer.policy('Article', plainPolicy);
            expect(gateNoContainer.getPolicyFor('Article')).toBe(plainPolicy);
            expect(await gateNoContainer.allows('view', 'Article')).toBe(true);
        });

        test('before and after callbacks', async () => {
            const gate = new Gate(null, () => ({ id: 1, super: false }));
            gate.define('manage', () => false);
            gate.before((u) => (u?.super ? true : null));
            gate.after((_u, ability, result) => (ability === 'override' ? true : result));

            expect(await gate.allows('manage')).toBe(false);
            expect(await gate.forUser({ id: 2, super: true }).allows('manage')).toBe(true);
            expect(await gate.allows('override')).toBe(true);

            // after callback returning null/undefined preserves current result
            gate.after(() => undefined);
            expect(await gate.allows('override')).toBe(true);
        });
    });

    describe('Authorizable trait (with implement)', () => {
        class BaseUser {
            constructor(public id: number) {}
        }

        test('delegates can/cannot/canAny to gate via setGate, global app, or returns false when missing', async () => {
            const gate = new Gate(null, () => null);
            gate.define('edit', (u) => u.id === 1);
            gate.define('publish', () => false);

            class User extends implement(BaseUser, Authorizable) {}
            const u1: any = new User(1);
            expect(await u1.can('edit')).toBe(false);
            expect(await u1.cannot('edit')).toBe(true);
            expect(await u1.canAny(['edit'])).toBe(false);

            u1.setGate(gate);
            expect(await u1.can('edit')).toBe(true);
            expect(await u1.cannot('edit')).toBe(false);
            expect(await u1.canAny(['publish', 'edit'])).toBe(true);

            (globalThis as any).app = { make: (k: string) => (k === 'gate' ? gate : null) };
            try {
                expect(await (new User(1) as any).can('edit')).toBe(true);
            } finally {
                delete (globalThis as any).app;
            }
        });
    });

    describe('Authorize middleware', () => {
        test('authorizes via request.gate, request.app, global app, and throws when missing or denied', async () => {
            const gate = new Gate(null, () => null);
            gate.define('edit-post', (u, postId) => u?.id === 1 && postId === '42');

            const mw = new Authorize('edit-post', 'id', 'extra');
            const next = jest.fn(() => 'ok');

            const req = {
                gate,
                auth: { user: async () => ({ id: 1 }) },
            };
            expect(await mw.handle({ request: req, params: { id: '42' }, next })).toBe('ok');
            expect(next).toHaveBeenCalledTimes(1);

            // Denied
            const reqDenied = {
                app: { make: () => gate },
                auth: { user: async () => ({ id: 2 }) },
            };
            await expect(mw.handle({ request: reqDenied, params: { id: '42' }, next })).rejects.toThrow(
                AuthorizationException
            );

            // Global app fallback + no request.auth
            (globalThis as any).app = { make: () => gate };
            try {
                await expect(mw.handle({ request: {}, params: { id: '42' }, next })).rejects.toThrow(
                    AuthorizationException
                );
            } finally {
                delete (globalThis as any).app;
            }

            // Missing gate
            await expect(mw.handle({ request: {}, next })).rejects.toThrow('Authorization gate is not configured.');
        });
    });

    describe('AuthServiceProvider gate binding', () => {
        test('registers gate singleton and resolves user from app.auth.guard().user()', async () => {
            const bindings: Record<string, any> = {};
            const app: any = {
                singleton: (name: string, fn: any) => {
                    bindings[name] = fn;
                },
                auth: {
                    guard: () => ({ user: async () => ({ id: 7 }) }),
                },
            };

            const provider = new AuthServiceProvider(app);
            provider.register();
            expect(typeof bindings['gate']).toBe('function');

            const gate = bindings['gate'](app);
            gate.define('is-seven', (u: any) => u?.id === 7);
            expect(await gate.allows('is-seven')).toBe(true);

            // When auth is missing
            const gateNoAuth = bindings['gate']({});
            gateNoAuth.define('any', (u: any) => u === null);
            expect(await gateNoAuth.allows('any')).toBe(true);
        });
    });
});
