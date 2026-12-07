package com.tokenization.tokenagent.token;

/** Failures the API and proxy turn into HTTP answers. Messages never contain a PI value. */
public final class TokenErrors {

    private TokenErrors() { }

    /** 403: the purpose may not reveal this value, or its usage limit is reached. */
    public static class RevealDeniedException extends RuntimeException {
        public RevealDeniedException(String msg) { super(msg); }
    }

    /** 404: no value is stored for this token (or it was erased). */
    public static class TokenNotFoundException extends RuntimeException {
        public TokenNotFoundException(String token) { super("Unknown token: " + token); }
    }

    /** 409: the requested token already belongs to a different value. */
    public static class TokenInUseException extends RuntimeException {
        public TokenInUseException(String msg) { super(msg); }
    }

    /**
     * The bank vault or the token broker could not do its part. Nothing is forwarded to central when this happens
     * during tokenization. {@code status} is 503 (try again later) or 502 (a configuration fault between the services).
     */
    public static class UpstreamException extends RuntimeException {
        private final int status;

        public UpstreamException(int status, String msg) {
            super(msg);
            this.status = status;
        }

        public UpstreamException(int status, String msg, Throwable cause) {
            super(msg, cause);
            this.status = status;
        }

        public int status() { return status; }
    }
}
