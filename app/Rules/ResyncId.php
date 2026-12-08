<?php

namespace App\Rules;

use App\Exceptions\RemoteSecretException;
use App\Services\ResyncService;
use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Translation\PotentiallyTranslatedString;

/**
 * A Resync organisation, project, environment, or entry id, checked by ResyncService itself so a form, the API, and
 * coolify.json refuse it with the same Resync message the deployment would show. The refused id is never shown back.
 */
class ResyncId implements ValidationRule
{
    /**
     * @param  Closure(string): string  $check
     */
    private function __construct(private Closure $check) {}

    /** The organisation id, with or without the `o-` of its namespace. */
    public static function organization(): self
    {
        return new self(fn (string $id): string => ResyncService::organizationId($id));
    }

    /** The project id, with or without the `p-` of its mount. */
    public static function project(): self
    {
        return new self(fn (string $id): string => ResyncService::projectId($id));
    }

    public static function environment(): self
    {
        return new self(fn (string $id): string => ResyncService::environmentId($id));
    }

    public static function entry(): self
    {
        return new self(fn (string $id): string => ResyncService::entryId($id));
    }

    /**
     * @param  Closure(string, ?string=): PotentiallyTranslatedString  $fail
     */
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        try {
            ($this->check)(is_string($value) ? $value : '');
        } catch (RemoteSecretException $e) {
            $fail($e->getMessage());
        }
    }
}
