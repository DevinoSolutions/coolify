<?php

namespace App\Models;

use App\Services\ResyncServerToken;
use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Support\Arr;
use Illuminate\Support\Str;

class IntegrationToken extends BaseModel
{
    use HasFactory;

    public const SECRET_MANAGER_PROVIDERS = ['doppler', 'infisical', 'vault', 'resync'];

    public const PROVIDER_NAMES = [
        'cloudflare' => 'Cloudflare',
        'doppler' => 'Doppler',
        'infisical' => 'Infisical',
        'vault' => 'HashiCorp Vault',
        'resync' => 'Resync',
    ];

    /**
     * Metadata keys the provider reports about the token (set by Coolify on save and refreshed on use), never typed
     * by the user: Resync's `reads` (what the server token reads) and `expires_at` (ISO 8601).
     */
    public const REPORTED_METADATA = ['resync' => ['reads', 'expires_at']];

    /** A Resync server token is flagged in the UI and in deployment logs from this many days before it expires. */
    public const EXPIRY_WARNING_DAYS = 7;

    protected $fillable = [
        'team_id',
        'provider',
        'name',
        'token',
        'capabilities',
        'metadata',
    ];

    protected $hidden = [
        'token',
    ];

    protected function casts(): array
    {
        return [
            'token' => 'encrypted',
            'capabilities' => 'array',
            'metadata' => 'array',
        ];
    }

    public function team(): BelongsTo
    {
        return $this->belongsTo(Team::class);
    }

    /**
     * The metadata without the keys the provider reports, i.e. only what the user set.
     *
     * @param  array<string, mixed>  $metadata
     * @return array<string, mixed>
     */
    public static function userMetadata(string $provider, array $metadata): array
    {
        return Arr::except($metadata, self::REPORTED_METADATA[$provider] ?? []);
    }

    /**
     * Stores what the provider reported about the token, without touching the user's settings or `updated_at`.
     *
     * @param  array<string, mixed>  $reported
     */
    public function recordReportedMetadata(array $reported): void
    {
        $reported = Arr::only($reported, self::REPORTED_METADATA[$this->provider] ?? []);
        $metadata = array_merge($this->metadata ?? [], $reported);
        if ($reported === [] || $metadata == ($this->metadata ?? [])) {
            return;
        }
        $this->metadata = $metadata;
        $this->timestamps = false;
        $this->saveQuietly();
        $this->timestamps = true;
    }

    public function expiresAt(): ?CarbonImmutable
    {
        $expiresAt = data_get($this->metadata, 'expires_at');
        try {
            return is_string($expiresAt) && $expiresAt !== '' ? CarbonImmutable::parse($expiresAt)->utc() : null;
        } catch (\Throwable) {
            return null;
        }
    }

    /** Whole days until the token expires (0 on its last day, negative once expired), or null when unknown. */
    public function expiresInDays(): ?int
    {
        $expiresAt = $this->expiresAt();

        return $expiresAt === null ? null : ResyncServerToken::daysUntil($expiresAt);
    }

    /** One line about the token's expiry for the token list and deployment logs, or null when it has none. */
    public function expiryNotice(): ?string
    {
        $days = $this->expiresInDays();
        if ($days === null) {
            return null;
        }
        $date = $this->expiresAt()?->toDateString();
        $name = self::PROVIDER_NAMES[$this->provider] ?? $this->provider;

        return match (true) {
            $days < 0 => "The {$name} token \"{$this->name}\" expired on {$date}. Paste a new one.",
            $days === 0 => "The {$name} token \"{$this->name}\" expires today ({$date}). Paste a new one.",
            default => "The {$name} token \"{$this->name}\" expires in {$days} ".Str::plural('day', $days)." ({$date}).",
        };
    }

    public function secretManagerLinks(): HasMany
    {
        return $this->hasMany(SecretManagerLink::class);
    }

    public function dnsZones(): HasMany
    {
        return $this->hasMany(DnsProviderZone::class);
    }

    public function managedDnsRecords(): HasMany
    {
        return $this->hasMany(ManagedDnsRecord::class);
    }

    /**
     * Why the token cannot be deleted yet, or null when it can.
     */
    public function deletionBlocker(): ?string
    {
        if ($this->secretManagerLinks()->exists()) {
            return 'This token is used by one or more resources as a secret manager source. Remove those links first.';
        }

        if ($this->managedDnsRecords()->exists()) {
            return 'This token manages DNS records. Remove those domains or records first.';
        }

        return null;
    }

    public function isSecretManager(): bool
    {
        return in_array($this->provider, self::SECRET_MANAGER_PROVIDERS, true);
    }

    public function providerName(): string
    {
        return self::PROVIDER_NAMES[$this->provider] ?? ucfirst($this->provider);
    }

    /**
     * Capabilities a token of the provider can have. Cloudflare Tunnel setup also writes DNS records, so `tunnel` needs `dns`.
     *
     * @return array<int, string>
     */
    public static function allowedCapabilities(string $provider): array
    {
        return $provider === 'cloudflare' ? ['dns', 'tunnel'] : ['secrets'];
    }

    /**
     * Cloudflare dashboard link that pre-fills a user API token with the permissions the capabilities need.
     *
     * @param  array<int, string>  $capabilities
     */
    public static function cloudflareTokenTemplateUrl(array $capabilities): string
    {
        $permissions = [
            ['key' => 'dns', 'type' => 'edit'],
            ['key' => 'zone', 'type' => 'read'],
        ];
        if (in_array('tunnel', $capabilities, true)) {
            // `argotunnel` is Cloudflare's internal key for the "Cloudflare Tunnel" permission group.
            $permissions[] = ['key' => 'argotunnel', 'type' => 'edit'];
        }

        return 'https://dash.cloudflare.com/profile/api-tokens?'.http_build_query([
            'permissionGroupKeys' => json_encode($permissions),
            'accountId' => '*',
            'zoneId' => 'all',
            'name' => in_array('tunnel', $capabilities, true) ? 'Coolify DNS and Tunnel Management' : 'Coolify DNS Management',
            'ref' => 'coolify.io',
        ], '', '&', PHP_QUERY_RFC3986);
    }

    public function hasCapability(string $capability): bool
    {
        return in_array($capability, $this->capabilities ?? [], true);
    }

    public function automaticDnsEnabled(): bool
    {
        return $this->provider === 'cloudflare' && data_get($this->metadata, 'automatic_dns', true) !== false;
    }

    /** New Cloudflare records are created proxied (orange cloud) when enabled, so the server IP is not exposed. */
    public function proxiedDnsEnabled(): bool
    {
        return $this->provider === 'cloudflare' && data_get($this->metadata, 'proxied_dns') === true;
    }

    /**
     * Optional request timeout in seconds for self-hosted secret managers.
     *
     * @param  array<string, mixed>  $metadata
     */
    public static function requestTimeout(array $metadata): ?int
    {
        return filled($metadata['timeout'] ?? null) ? (int) $metadata['timeout'] : null;
    }

    public function dopplerTokenType(): ?string
    {
        if ($this->provider !== 'doppler') {
            return null;
        }

        return match (true) {
            str_starts_with($this->token, 'dp.st.') => 'service',
            str_starts_with($this->token, 'dp.sa.') => 'service_account',
            default => null,
        };
    }

    public static function ownedByCurrentTeam()
    {
        return self::query()->where('team_id', currentTeam()->id);
    }
}
