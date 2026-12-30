import AuthorizationException from './authorizationException';

/**
 * Class Response representing an authorization decision.
 */
class Response {
    protected $allowed: boolean;
    protected $message: string | null;
    protected $code: number | string | null;
    protected $status: number | null = null;

    /**
     * Create a new authorization Response instance.
     *
     * @param allowed - Whether the action is allowed
     * @param message - Optional message
     * @param code - Optional error/decision code
     */
    constructor(
        allowed: boolean,
        message: string | null = null,
        code: number | string | null = null
    ) {
        this.$allowed = allowed;
        this.$message = message;
        this.$code = code;
    }

    /**
     * Create a new allowed response.
     */
    public static allow(message: string | null = null, code: number | string | null = null): Response {
        return new Response(true, message, code);
    }

    /**
     * Create a new denied response.
     */
    public static deny(message: string | null = null, code: number | string | null = null): Response {
        return new Response(false, message, code);
    }

    /**
     * Create a new denied response with a specific HTTP status code.
     */
    public static denyWithStatus(
        status: number,
        message: string | null = null,
        code: number | string | null = null
    ): Response {
        return Response.deny(message, code).withStatus(status);
    }

    /**
     * Create a new denied response with HTTP status 404.
     */
    public static denyAsNotFound(message: string | null = null, code: number | string | null = null): Response {
        return Response.denyWithStatus(404, message, code);
    }

    public allowed(): boolean {
        return this.$allowed;
    }

    public denied(): boolean {
        return !this.$allowed;
    }

    public message(): string | null {
        return this.$message;
    }

    public code(): number | string | null {
        return this.$code;
    }

    public status(): number | null {
        return this.$status;
    }

    public withStatus(status: number): this {
        this.$status = status;
        return this;
    }

    public asNotFound(): this {
        return this.withStatus(404);
    }

    /**
     * Throw an AuthorizationException if this response is denied.
     */
    public authorize(): this {
        if (this.denied()) {
            const exception = new AuthorizationException(
                this.$message || 'This action is unauthorized.',
                this.$code,
                this
            );
            if (this.$status !== null) {
                exception.withStatus(this.$status);
            }
            throw exception;
        }
        return this;
    }

    public toArray(): { allowed: boolean; message: string | null; code: number | string | null } {
        return {
            allowed: this.$allowed,
            message: this.$message,
            code: this.$code,
        };
    }

    public toString(): string {
        return this.$message || '';
    }
}

export default Response;
