<?php

namespace App\Services;

use App\Exceptions\RemoteSecretException;
use App\Exceptions\VaultApiException;
use Illuminate\Http\Client\ConnectionException;

/**
 * Reads secrets from Resync (https://resyncsecrets.com), a secret manager built on OpenBao. Resync keeps one
 * namespace per organisation (`o-<organisation>`), one KV v2 mount per project (`p-<project>`), and one folder per
 * environment that holds entries (`<environment>/<entry>`). A Resync server token reads one environment, or one
 * entry of it, and only from the IP address of the server it was created for.
 *
 * Every HTTP call goes through VaultService. Ids are checked against Resync's id grammar before any request, and
 * errors name Resync and the location, never the token or a value.
 */
class ResyncService
{
    public const DEFAULT_ENGINE_URL = 'https://engine.resyncsecrets.com';

    /** Resync's one grammar for organisation, project, environment, and entry ids (`ValidID` / `ValidEntry`). */
    public const ID_PATTERN = '/^[a-z0-9]{3,32}$/';

    private VaultService $vault;

    private string $organization;

    /**
     * @throws RemoteSecretException when the organisation id is not a Resync id; nothing is sent then
     */
    public function __construct(string $engineUrl, string $token, string $organization, private ?int $timeout = null)
    {
        $this->organization = self::organizationId($organization);
        $this->vault = new VaultService($engineUrl, $token, self::namespaceFor($this->organization), $this->timeout);
    }

    /** The organisation id without the `o-` prefix of the namespace. */
    public static function organizationId(string $organization): string
    {
        return self::checkedId(self::withoutPrefix($organization, 'o-'), 'organisation id', 'the id in the namespace o-<id>');
    }

    /** The project id without the `p-` prefix of the mount. */
    public static function projectId(string $project): string
    {
        return self::checkedId(self::withoutPrefix($project, 'p-'), 'project id', 'the id in the mount p-<id>');
    }

    public static function environmentId(string $environment): string
    {
        return self::checkedId($environment, 'environment', 'such as prod');
    }

    public static function entryId(string $entry): string
    {
        return self::checkedId($entry, 'entry', 'such as app');
    }

    public static function namespaceFor(string $organization): string
    {
        return 'o-'.self::organizationId($organization);
    }

    public static function mountFor(string $project): string
    {
        return 'p-'.self::projectId($project);
    }

    /** The KV v2 path of one entry, or of the environment folder when the entry is empty. */
    public static function pathFor(string $environment, ?string $entry = null): string
    {
        $environment = self::environmentId($environment);
        if (blank($entry)) {
            return $environment;
        }

        return $environment.'/'.self::entryId((string) $entry);
    }

    /** Where a link reads, for the UI and for errors: `p-<project>/<environment>[/<entry>]`. */
    public static function location(string $project, string $environment, ?string $entry = null): string
    {
        return self::mountFor($project).'/'.self::pathFor($environment, $entry);
    }

    /**
     * The token checked as a Resync server token (`auth/token/lookup-self` inside the organisation's namespace):
     * exactly one server policy and an expiry. On save and on every deployment.
     *
     * @throws RemoteSecretException when the engine refuses the token or it is not a server token
     */
    public function serverToken(): ResyncServerToken
    {
        $lookup = $this->call(fn () => $this->vault->lookupSelf(), self::namespaceFor($this->organization));

        return ResyncServerToken::fromLookup($lookup);
    }

    /** True for a Resync server token that the engine accepts; see serverToken() for the reason of a refusal. */
    public function validate(): bool
    {
        try {
            $this->serverToken();

            return true;
        } catch (RemoteSecretException) {
            return false;
        }
    }

    /**
     * The secrets of one entry, or of every entry of the environment when the entry is empty. Entries are read in
     * name order, the way `resync pull` reads them; a key that two entries both set is refused instead of one value
     * silently winning.
     *
     * @return array<string, string>
     *
     * @throws RemoteSecretException
     */
    public function fetchSecrets(string $project, string $environment, ?string $entry = null): array
    {
        $mount = self::mountFor($project);
        $location = self::location($project, $environment, $entry);

        if (filled($entry)) {
            return $this->read($mount, self::pathFor($environment, $entry), $location, $environment, $entry);
        }

        $folder = self::pathFor($environment);
        $names = $this->call(fn () => $this->vault->listSecretNames($mount, $folder), $location, listing: true);

        $secrets = [];
        $setBy = [];
        foreach ($names as $name) {
            if (preg_match(self::ID_PATTERN, $name) !== 1) {
                // Resync only writes entries with id names. Reading one by its raw name would put it in the URL as is.
                throw new RemoteSecretException("Resync: the environment {$environment} holds an entry whose name is not a Resync id. Set the entry to read one entry.");
            }
            foreach ($this->read($mount, "{$folder}/{$name}", "{$location}/{$name}", $environment, $name) as $key => $value) {
                if (isset($setBy[$key])) {
                    throw new RemoteSecretException("Resync: the key {$key} is set in both entries {$setBy[$key]} and {$name} of the environment {$environment}. Set the entry to read only one of them.");
                }
                $setBy[$key] = $name;
                $secrets[$key] = $value;
            }
        }

        return $secrets;
    }

    /** @return array<string, string> */
    private function read(string $mount, string $path, string $location, string $environment, string $entry): array
    {
        try {
            return $this->call(fn () => $this->vault->fetchSecrets($mount, $path), $location);
        } catch (RemoteSecretException $e) {
            if ($e->getPrevious() instanceof VaultApiException && $e->getPrevious()->status === 404) {
                throw new RemoteSecretException("Resync has no entry {$environment}/{$entry} in the project {$mount}.", previous: $e->getPrevious());
            }

            throw $e;
        }
    }

    /**
     * Runs one engine call and turns its failure into an error that names Resync and the location. The token and
     * the engine's own error text never reach the message.
     *
     * @template T
     *
     * @param  callable(): T  $call
     * @return T
     */
    private function call(callable $call, string $location, bool $listing = false): mixed
    {
        try {
            return $call();
        } catch (ConnectionException $e) {
            throw new RemoteSecretException('Resync could not be reached. Check the engine URL and the network of this Coolify instance.', previous: $e);
        } catch (VaultApiException $e) {
            $message = match (true) {
                $e->status === 403 && $listing => "Resync refused to list {$location} with this server token. A token limited to one entry cannot list its environment: set the entry. Otherwise the token was created for another environment, another organisation, or another server address, or it was revoked (its server was removed in Resync) or has expired.",
                $e->status === 403 => "Resync refused this server token for {$location}: it was created for another environment, entry or server address, or it was revoked (its server was removed in Resync) or has expired.",
                default => "Resync answered HTTP {$e->status} for {$location}.",
            };

            throw new RemoteSecretException($message, previous: $e);
        }
    }

    private static function withoutPrefix(string $id, string $prefix): string
    {
        return str_starts_with($id, $prefix) ? substr($id, strlen($prefix)) : $id;
    }

    /**
     * The id itself never reaches the message: a token pasted into the wrong field must not be shown back.
     */
    private static function checkedId(string $id, string $what, string $hint): string
    {
        if (preg_match(self::ID_PATTERN, $id) !== 1) {
            throw new RemoteSecretException("Resync: the {$what} must be 3 to 32 lowercase letters and digits ({$hint}).");
        }

        return $id;
    }
}
