<?php

namespace App\Services;

use App\Exceptions\VaultApiException;
use App\Rules\SafeExternalUrl;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Validator;

class VaultService
{
    private string $baseUrl;

    /** @var array<string, mixed> */
    private array $httpClientOptions;

    public function __construct(string $baseUrl, private string $token, private ?string $namespace = null, private ?int $timeout = null)
    {
        $this->baseUrl = rtrim($baseUrl, '/');
        Validator::make(['base_url' => $this->baseUrl], ['base_url' => new SafeExternalUrl])->validate();
        $this->httpClientOptions = SafeExternalUrl::httpClientOptions($this->baseUrl);
    }

    public function validate(): bool
    {
        try {
            return $this->client()->get($this->baseUrl.'/v1/auth/token/lookup-self')->successful();
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * Read a KV v2 secret. Non-string values are stored as JSON strings.
     *
     * @return array<string, string>
     */
    public function fetchSecrets(string $mount, string $path): array
    {
        $mount = trim($mount, '/');
        $path = trim($path, '/');

        $response = $this->client()->get($this->baseUrl."/v1/{$mount}/data/{$path}");

        if (! $response->successful()) {
            throw new VaultApiException('Vault API error: '.($response->json('errors.0') ?? 'HTTP '.$response->status()), $response->status());
        }

        return collect($response->json('data.data', []))
            ->map(fn ($value) => is_string($value) ? $value : json_encode($value))
            ->all();
    }

    /**
     * The token's own `auth/token/lookup-self` data: its policies, expiry, and other metadata, never its id.
     *
     * @return array<string, mixed>
     *
     * @throws VaultApiException when the engine refuses the token
     */
    public function lookupSelf(): array
    {
        $response = $this->client()->get($this->baseUrl.'/v1/auth/token/lookup-self');
        if (! $response->successful()) {
            throw new VaultApiException('Vault API error: '.($response->json('errors.0') ?? 'HTTP '.$response->status()), $response->status());
        }

        return collect((array) $response->json('data', []))->except(['id', 'accessor'])->all();
    }

    /**
     * The names of the KV v2 secrets directly inside a folder, sorted, without subfolders. An empty or missing
     * folder has none: Vault answers 404 for it.
     *
     * @return list<string>
     */
    public function listSecretNames(string $mount, string $path): array
    {
        $mount = trim($mount, '/');
        $path = trim($path, '/');

        $response = $this->client()->get($this->baseUrl."/v1/{$mount}/metadata/{$path}", ['list' => 'true']);

        if ($response->status() === 404) {
            return [];
        }
        if (! $response->successful()) {
            throw new VaultApiException('Vault API error: '.($response->json('errors.0') ?? 'HTTP '.$response->status()), $response->status());
        }

        $names = collect($response->json('data.keys', []))
            ->filter(fn ($name) => is_string($name) && ! str_ends_with($name, '/'))
            ->values()
            ->all();
        sort($names);

        return $names;
    }

    private function client(): PendingRequest
    {
        $client = Http::withHeaders(['X-Vault-Token' => $this->token])
            ->acceptJson()
            ->withOptions($this->httpClientOptions)
            ->connectTimeout($this->timeout ?? 5)
            ->timeout($this->timeout ?? 10);

        if (filled($this->namespace)) {
            $client = $client->withHeaders(['X-Vault-Namespace' => $this->namespace]);
        }

        return $client;
    }
}
