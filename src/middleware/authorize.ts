import AuthorizationException from '../access/authorizationException';

/**
 * Route middleware to authorize an incoming request against a Gate ability.
 * Usage: `route.put('/posts/:id', ...).middleware('can:update-post')`
 */
class Authorize {
    public $ability: string;
    public $models: any[];

    /**
     * Create a new Authorize middleware instance.
     *
     * @param ability - Ability name to check
     * @param models - Optional route parameter names or model classes
     */
    constructor(ability: string, ...models: any[]) {
        this.$ability = ability;
        this.$models = models;
    }

    /**
     * Handle an incoming request.
     */
    public async handle({ request, params, next }: { request: any; params?: any; next: () => any }): Promise<any> {
        const gate = this.resolveGate(request);
        if (!gate) {
            throw new AuthorizationException('Authorization gate is not configured.');
        }

        const user = request?.auth ? await request.auth.user() : null;
        const resolvedModels = this.$models.map((model) => {
            if (typeof model === 'string' && params && Object.prototype.hasOwnProperty.call(params, model)) {
                return params[model];
            }
            return model;
        });

        await gate.forUser(user).authorize(this.$ability, ...resolvedModels);
        return next();
    }

    protected resolveGate(request: any): any {
        if (request?.gate) {
            return request.gate;
        }
        if (request?.app && typeof request.app.make === 'function') {
            return request.app.make('gate');
        }
        const globalApp = (globalThis as any).app;
        if (typeof globalApp === 'function') {
            return globalApp('gate');
        }
        if (globalApp && typeof globalApp.make === 'function') {
            return globalApp.make('gate');
        }
        return null;
    }
}

export default Authorize;
