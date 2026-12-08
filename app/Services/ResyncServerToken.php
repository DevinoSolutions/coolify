<?php

namespace App\Services;

use App\Exceptions\RemoteSecretException;
use Carbon\CarbonImmutable;
use Carbon\CarbonInterface;
use Throwable;

/**
 * What a Resync server token reads and when it expires, from its `lookup-self` data. Resync gives a server exactly
 * one policy: `p-<project>-<environment>-m` reads the whole environment, `p-<project>-<environment>-m-<server>` one
 * entry of it. A token with any other policy set (a member's login, an operator's token, a token with the default
 * policy) is not a server token and is refused, so Coolify only ever stores a read-only token for one environment.
 * A server token lasts at most 30 days and cannot be renewed.
 */
final class ResyncServerToken
{
    private const SERVER_POLICY = '/^p-([a-z0-9]{3,32})-([a-z0-9]{3,32})-m(?:-([a-z0-9]{3,32}))?$/';

    private function __construct(
        public readonly string $project,
        public readonly string $environment,
        public readonly bool $oneEntry,
        public readonly CarbonImmutable $expiresAt,
    ) {}

    /**
     * @param  array<string, mixed>  $lookup  The `data` of `auth/token/lookup-self`
     *
     * @throws RemoteSecretException when the token is not a Resync server token; the policies are never shown
     */
    public static function fromLookup(array $lookup): self
    {
        $policies = array_values((array) ($lookup['policies'] ?? []));
        $identityPolicies = array_values((array) ($lookup['identity_policies'] ?? []));
        if (count($policies) !== 1 || $identityPolicies !== [] || ! is_string($policies[0])
            || preg_match(self::SERVER_POLICY, $policies[0], $match) !== 1) {
            throw new RemoteSecretException('Resync: this is not a Resync server token. Coolify accepts only a token created for a server in Resync, which reads one environment, or one entry of it.');
        }

        $expireTime = $lookup['expire_time'] ?? null;
        try {
            $expiresAt = is_string($expireTime) && $expireTime !== '' ? CarbonImmutable::parse($expireTime)->utc() : null;
        } catch (Throwable) {
            $expiresAt = null;
        }
        if ($expiresAt === null) {
            throw new RemoteSecretException('Resync: this token has no expiry, so it is not a Resync server token. Create the token for a server in Resync.');
        }

        return new self($match[1], $match[2], isset($match[3]) && $match[3] !== '', $expiresAt);
    }

    /** `p-<project>/<environment>`, and whether the token reads one entry only. */
    public function reads(): string
    {
        return "p-{$this->project}/{$this->environment}".($this->oneEntry ? ' (one entry)' : '');
    }

    /** Whole days until the token expires; 0 on its last day, negative once it expired. */
    public function daysLeft(?CarbonInterface $now = null): int
    {
        return self::daysUntil($this->expiresAt, $now);
    }

    public static function daysUntil(CarbonInterface $expiresAt, ?CarbonInterface $now = null): int
    {
        return (int) floor(($now ?? CarbonImmutable::now())->diffInSeconds($expiresAt, false) / 86400);
    }

    /**
     * The token metadata Coolify keeps about the token, shown on the token and in deployment logs.
     *
     * @return array{reads: string, expires_at: string}
     */
    public function metadata(): array
    {
        return ['reads' => $this->reads(), 'expires_at' => $this->expiresAt->toIso8601String()];
    }

    /**
     * Refuses a link that the token cannot read, before any read: another project or environment, or a whole
     * environment with a token limited to one entry.
     *
     * @throws RemoteSecretException
     */
    public function assertReads(string $project, string $environment, ?string $entry): void
    {
        $project = ResyncService::projectId($project);
        $environment = ResyncService::environmentId($environment);
        if ($project !== $this->project || $environment !== $this->environment) {
            throw new RemoteSecretException("Resync: this server token reads p-{$this->project}/{$this->environment}, not p-{$project}/{$environment}. Link the server token created for that environment.");
        }
        if ($this->oneEntry && blank($entry)) {
            throw new RemoteSecretException("Resync: this server token reads one entry of p-{$this->project}/{$this->environment} only. Set the entry it was created for.");
        }
    }
}
