import BaseAuthorizationException from '@ostro/contracts/auth/access/authorizationException';

/**
 * Exception thrown when an authorization check fails.
 */
class AuthorizationException extends BaseAuthorizationException {
    public override statusCode: number = 403;
    public code: number | string | null;
    protected $response: any;

    /**
     * Create a new AuthorizationException instance.
     *
     * @param message - Denial message
     * @param code - Optional application error code
     * @param response - Optional authorization Response instance
     */
    constructor(
        message: string = 'This action is unauthorized.',
        code: number | string | null = null,
        response: any = null
    ) {
        super(message);
        this.name = 'AuthorizationException';
        this.code = code;
        this.$response = response;
        this.statusCode = response?.status?.() ?? 403;
        Object.setPrototypeOf(this, new.target.prototype);
    }

    /**
     * Get the underlying authorization response.
     */
    public response(): any {
        return this.$response;
    }

    /**
     * Set the HTTP status code to be used for the response.
     *
     * @param status - HTTP status code
     */
    public withStatus(status: number): this {
        this.statusCode = status;
        return this;
    }

    /**
     * Convert the exception status to 404 Not Found.
     */
    public asNotFound(): this {
        return this.withStatus(404);
    }
}

export default AuthorizationException;
