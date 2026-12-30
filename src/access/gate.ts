import Response from './response';

export type GateResult = boolean | Response | null | undefined;
export type GateCallback = (user: any, ...args: any[]) => Promise<GateResult> | GateResult;
export type GateBeforeCallback = (user: any, ability: string, ...args: any[]) => Promise<GateResult> | GateResult;
export type GateAfterCallback = (
    user: any,
    ability: string,
    result: GateResult,
    ...args: any[]
) => Promise<GateResult> | GateResult;

/**
 * Class Gate — Laravel-style Authorization Gate & Policy resolver.
 */
class Gate {
    protected $container: any;
    protected $userResolver: () => Promise<any> | any;
    protected $abilities: Record<string, GateCallback>;
    protected $policies: Map<any, any>;
    protected $beforeCallbacks: GateBeforeCallback[];
    protected $afterCallbacks: GateAfterCallback[];

    constructor(
        container: any,
        userResolver: () => Promise<any> | any,
        abilities: Record<string, GateCallback> = {},
        policies: Map<any, any> = new Map(),
        beforeCallbacks: GateBeforeCallback[] = [],
        afterCallbacks: GateAfterCallback[] = []
    ) {
        this.$container = container;
        this.$userResolver = userResolver;
        this.$abilities = abilities;
        this.$policies = policies;
        this.$beforeCallbacks = beforeCallbacks;
        this.$afterCallbacks = afterCallbacks;
    }

    /**
     * Determine if a given ability (or all abilities) has been defined.
     */
    public has(ability: string | string[]): boolean {
        const abilities = Array.isArray(ability) ? ability : [ability];
        return abilities.every((name) => Object.prototype.hasOwnProperty.call(this.$abilities, name));
    }

    /**
     * Define a new ability.
     */
    public define(ability: string, callback: GateCallback): this {
        this.$abilities[ability] = callback;
        return this;
    }

    /**
     * Define a policy class for a given model class or name.
     */
    public policy(modelClass: any, policyClass: any): this {
        this.$policies.set(modelClass, policyClass);
        return this;
    }

    /**
     * Register a callback to run before all Gate checks.
     */
    public before(callback: GateBeforeCallback): this {
        this.$beforeCallbacks.push(callback);
        return this;
    }

    /**
     * Register a callback to run after all Gate checks.
     */
    public after(callback: GateAfterCallback): this {
        this.$afterCallbacks.push(callback);
        return this;
    }

    /**
     * Determine if the given ability should be granted for the current user.
     */
    public async allows(ability: string, ...args: any[]): Promise<boolean> {
        return this.check(ability, ...args);
    }

    /**
     * Determine if the given ability should be denied for the current user.
     */
    public async denies(ability: string, ...args: any[]): Promise<boolean> {
        return !(await this.allows(ability, ...args));
    }

    /**
     * Determine if all of the given abilities should be granted for the current user.
     */
    public async check(abilities: string | string[], ...args: any[]): Promise<boolean> {
        const list = Array.isArray(abilities) ? abilities : [abilities];
        for (const ability of list) {
            const response = await this.inspect(ability, ...args);
            if (response.denied()) {
                return false;
            }
        }
        return true;
    }

    /**
     * Determine if any one of the given abilities should be granted for the current user.
     */
    public async any(abilities: string[], ...args: any[]): Promise<boolean> {
        for (const ability of abilities) {
            if (await this.allows(ability, ...args)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Determine if all of the given abilities should be denied for the current user.
     */
    public async none(abilities: string[], ...args: any[]): Promise<boolean> {
        return !(await this.any(abilities, ...args));
    }

    /**
     * Determine if the given ability should be granted and throw AuthorizationException if denied.
     */
    public async authorize(ability: string, ...args: any[]): Promise<Response> {
        return (await this.inspect(ability, ...args)).authorize();
    }

    /**
     * Inspect the user for the given ability and return an authorization Response.
     */
    public async inspect(ability: string, ...args: any[]): Promise<Response> {
        const result = await this.raw(ability, ...args);
        if (result instanceof Response) {
            return result;
        }
        return result ? Response.allow() : Response.deny();
    }

    /**
     * Get the raw result from the authorization callback.
     */
    public async raw(ability: string, ...args: any[]): Promise<GateResult> {
        const user = await this.resolveUser();

        let result = await this.callBeforeCallbacks(user, ability, args);

        if (result === null || result === undefined) {
            result = await this.callAuthCallback(user, ability, args);
        }

        return this.callAfterCallbacks(user, ability, args, result);
    }

    /**
     * Get a guard instance for the given user.
     */
    public forUser(user: any): Gate {
        return new Gate(
            this.$container,
            () => user,
            this.$abilities,
            this.$policies,
            this.$beforeCallbacks,
            this.$afterCallbacks
        );
    }

    /**
     * Get all defined abilities.
     */
    public abilities(): Record<string, GateCallback> {
        return this.$abilities;
    }

    /**
     * Get all registered policies.
     */
    public policies(): Map<any, any> {
        return this.$policies;
    }

    /**
     * Resolve a policy instance for the given model instance, class, or string name.
     */
    public getPolicyFor(modelOrClass: any): any {
        if (modelOrClass === null || modelOrClass === undefined) {
            return null;
        }

        let policyClass = this.$policies.get(modelOrClass);
        if (!policyClass && typeof modelOrClass === 'object' && modelOrClass.constructor) {
            policyClass = this.$policies.get(modelOrClass.constructor);
        }

        if (!policyClass) {
            return null;
        }

        if (typeof policyClass === 'function') {
            if (this.$container && typeof this.$container.make === 'function') {
                return this.$container.make(policyClass);
            }
            return new policyClass();
        }

        return policyClass;
    }

    protected async resolveUser(): Promise<any> {
        return await this.$userResolver();
    }

    protected async callBeforeCallbacks(user: any, ability: string, args: any[]): Promise<GateResult> {
        for (const before of this.$beforeCallbacks) {
            const result = await before(user, ability, ...args);
            if (result !== null && result !== undefined) {
                return result;
            }
        }
        return null;
    }

    protected async callAuthCallback(user: any, ability: string, args: any[]): Promise<GateResult> {
        const policy = args.length > 0 ? this.getPolicyFor(args[0]) : null;
        if (policy) {
            if (typeof policy.before === 'function') {
                const beforeResult = await policy.before(user, ability, ...args);
                if (beforeResult !== null && beforeResult !== undefined) {
                    return beforeResult;
                }
            }
            if (typeof policy[ability] === 'function') {
                return await policy[ability](user, ...args);
            }
        }

        const callback = this.$abilities[ability];
        if (typeof callback === 'function') {
            return await callback(user, ...args);
        }

        return false;
    }

    protected async callAfterCallbacks(
        user: any,
        ability: string,
        args: any[],
        result: GateResult
    ): Promise<GateResult> {
        let current = result;
        for (const after of this.$afterCallbacks) {
            const afterResult = await after(user, ability, current, ...args);
            if (afterResult !== null && afterResult !== undefined) {
                current = afterResult;
            }
        }
        return current;
    }
}

export default Gate;
