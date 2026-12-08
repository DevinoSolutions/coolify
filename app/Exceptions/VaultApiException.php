<?php

namespace App\Exceptions;

use RuntimeException;

/**
 * A Vault-compatible API (HashiCorp Vault, OpenBao, Resync) answered a request with an error status. The message
 * holds the error text of the API, never the token or a secret value. Providers built on VaultService read the
 * status to explain the error in their own terms.
 */
class VaultApiException extends RuntimeException
{
    public function __construct(string $message, public readonly int $status)
    {
        parent::__construct($message);
    }
}
