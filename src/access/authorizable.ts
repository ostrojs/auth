import type { IAuthorizable } from '@ostro/contracts/auth/authorizable';

/**
 * Plain trait class for `implement(Base, Authorizable)` adding `can` / `cannot` / `canAny`
 * authorization helpers to any User model (matching `@ostro/auth/authenticatable`).
 */
class Authorizable implements IAuthorizable {
    public $gate?: any;

    public setGate(gate: any): this {
        this.$gate = gate;
        return this;
    }

    public resolveAuthorizableGate(): any {
        if (this.$gate) {
            return this.$gate;
        }
        const globalApp = (globalThis as any).app;
        if (globalApp && typeof globalApp.make === 'function') {
            return globalApp.make('gate');
        }
        return null;
    }

    public async can(ability: string, ...args: any[]): Promise<boolean> {
        const gate = this.resolveAuthorizableGate();
        if (!gate) {
            return false;
        }
        return gate.forUser(this).allows(ability, ...args);
    }

    public async cannot(ability: string, ...args: any[]): Promise<boolean> {
        return !(await this.can(ability, ...args));
    }

    public async canAny(abilities: string[], ...args: any[]): Promise<boolean> {
        const gate = this.resolveAuthorizableGate();
        if (!gate) {
            return false;
        }
        return gate.forUser(this).any(abilities, ...args);
    }
}

export default Authorizable;
