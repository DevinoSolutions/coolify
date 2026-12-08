<?php

use App\Actions\IntegrationToken\UpdateIntegrationToken;
use App\Exceptions\RemoteSecretException;
use App\Livewire\Security\IntegrationTokenEditor;
use App\Livewire\Security\IntegrationTokenForm;
use App\Models\Application;
use App\Models\Environment;
use App\Models\InstanceSettings;
use App\Models\IntegrationToken;
use App\Models\Project;
use App\Models\Server;
use App\Models\Team;
use App\Models\User;
use App\Rules\SafeExternalUrl;
use App\Services\ResyncServerToken;
use Carbon\CarbonImmutable;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Livewire\Livewire;

uses(RefreshDatabase::class);

const RESYNC_SERVER_TOKEN = 's.resync-server-token-stage-one';

/**
 * @param  array<int, string>  $policies
 * @return array<string, mixed>
 */
function resyncLookup(array $policies = ['p-api1-prod-m'], ?string $expireTime = '2027-01-07T08:00:00Z', array $extra = []): array
{
    return ['data' => ['policies' => $policies, 'expire_time' => $expireTime] + $extra];
}

beforeEach(function () {
    if (! InstanceSettings::query()->whereKey(0)->exists()) {
        $settings = new InstanceSettings;
        $settings->id = 0;
        $settings->save();
    }
    SafeExternalUrl::resolveHostsUsing(fn (string $host): array => ['93.184.215.14']);
    CarbonImmutable::setTestNow('2026-12-08 08:00:00');

    $this->team = Team::factory()->create();
    $this->user = User::factory()->create();
    $this->team->members()->attach($this->user->id, ['role' => 'owner']);
    session(['currentTeam' => $this->team]);
    $this->actingAs($this->user);
});

afterEach(function () {
    SafeExternalUrl::resolveHostsUsing(null);
    CarbonImmutable::setTestNow();
});

describe('a server token', function () {
    test('is one server policy for a whole environment or for one entry, with an expiry', function () {
        $environment = ResyncServerToken::fromLookup(resyncLookup()['data']);
        $entry = ResyncServerToken::fromLookup(resyncLookup(['p-api1-prod-m-srv123abc'])['data']);

        expect($environment->reads())->toBe('p-api1/prod')
            ->and($environment->oneEntry)->toBeFalse()
            ->and($environment->daysLeft())->toBe(30)
            ->and($environment->metadata())->toBe(['reads' => 'p-api1/prod', 'expires_at' => '2027-01-07T08:00:00+00:00'])
            ->and($entry->reads())->toBe('p-api1/prod (one entry)')
            ->and($entry->oneEntry)->toBeTrue();
    });

    test('is refused when its policies are anything but exactly one server policy, and the policies are never shown', function (array $lookup) {
        try {
            ResyncServerToken::fromLookup($lookup);
            $this->fail('The token was accepted.');
        } catch (RemoteSecretException $e) {
            expect($e->getMessage())->toStartWith('Resync: this is not a Resync server token.')
                ->not->toContain('root')->not->toContain('default')->not->toContain('p-api1');
        }
    })->with([
        'root' => [resyncLookup(['root'], null)['data']],
        'default policy too' => [resyncLookup(['default', 'p-api1-prod-m'])['data']],
        'two server policies' => [resyncLookup(['p-api1-prod-m', 'p-api1-staging-m'])['data']],
        'a member login policy' => [resyncLookup(['p-api1-prod-login-g1'])['data']],
        'a writer policy' => [resyncLookup(['p-api1-prod-w'])['data']],
        'no policy' => [resyncLookup([])['data']],
        'identity policies' => [resyncLookup(['p-api1-prod-m'], extra: ['identity_policies' => ['o-admin']])['data']],
    ]);

    test('without an expiry is refused', function () {
        expect(fn () => ResyncServerToken::fromLookup(resyncLookup(expireTime: null)['data']))
            ->toThrow(RemoteSecretException::class, 'Resync: this token has no expiry');
    });

    test('refuses a link to another project or environment, and a whole environment with a one-entry token', function () {
        $token = ResyncServerToken::fromLookup(resyncLookup()['data']);
        $entryToken = ResyncServerToken::fromLookup(resyncLookup(['p-api1-prod-m-srv123abc'])['data']);

        $token->assertReads('p-api1', 'prod', null);
        $entryToken->assertReads('api1', 'prod', 'app');

        expect(fn () => $token->assertReads('api1', 'staging', null))
            ->toThrow(RemoteSecretException::class, 'Resync: this server token reads p-api1/prod, not p-api1/staging.')
            ->and(fn () => $token->assertReads('web1', 'prod', null))
            ->toThrow(RemoteSecretException::class, 'Resync: this server token reads p-api1/prod, not p-web1/prod.')
            ->and(fn () => $entryToken->assertReads('api1', 'prod', null))
            ->toThrow(RemoteSecretException::class, 'Resync: this server token reads one entry of p-api1/prod only.');
    });
});

describe('saving', function () {
    test('a token that is not a server token is refused with the resync reason and is not stored', function () {
        Http::fake(['https://example.com/v1/auth/token/lookup-self' => Http::response(resyncLookup(['root'], null))]);

        Livewire::test(IntegrationTokenForm::class)
            ->set('provider', 'resync')
            ->set('name', 'Resync prod')
            ->set('token', RESYNC_SERVER_TOKEN)
            ->set('metadata', ['base_url' => 'https://example.com', 'organization' => 'org123'])
            ->call('addToken')
            ->assertDispatched('error', fn (string $event, array $params): bool => str_contains(json_encode($params), 'not a Resync server token')
                && ! str_contains(json_encode($params), RESYNC_SERVER_TOKEN));

        $this->assertDatabaseCount('integration_tokens', 0);
    });

    test('one refused save shows exactly one message', function (array|int $lookup, string $message) {
        Http::fake(['https://example.com/v1/auth/token/lookup-self' => is_int($lookup)
            ? Http::response(['errors' => ['permission denied']], $lookup)
            : Http::response($lookup)]);

        $component = Livewire::test(IntegrationTokenForm::class)
            ->set('provider', 'resync')
            ->set('name', 'Resync prod')
            ->set('token', RESYNC_SERVER_TOKEN)
            ->set('metadata', ['base_url' => 'https://example.com', 'organization' => 'org123'])
            ->call('addToken');

        $messages = collect($component->effects['dispatches'] ?? [])
            ->whereIn('name', ['error', 'success'])
            ->map(fn (array $dispatch): string => (string) json_encode($dispatch['params']))
            ->values();
        expect($messages)->toHaveCount(1)
            ->and($messages->first())->toContain($message)
            ->and($messages->first())->not->toContain(RESYNC_SERVER_TOKEN);
        $this->assertDatabaseCount('integration_tokens', 0);
    })->with([
        'a token that cannot look itself up (a member token, the wrong address, or a revoked token)' => [403, 'or it was revoked (its server was removed in Resync) or has expired.'],
        'a token that is not one server policy (an org-wide token)' => [fn () => resyncLookup(['default', 'p-api1-prod-r']), 'not a Resync server token'],
    ]);

    test('the server token is stored encrypted, never in the clear', function () {
        Http::fake(['https://example.com/v1/auth/token/lookup-self' => Http::response(resyncLookup())]);

        Livewire::test(IntegrationTokenForm::class)
            ->set('provider', 'resync')
            ->set('name', 'Resync prod')
            ->set('token', RESYNC_SERVER_TOKEN)
            ->set('metadata', ['base_url' => 'https://example.com', 'organization' => 'org123'])
            ->call('addToken')
            ->assertHasNoErrors();

        $raw = (string) DB::table('integration_tokens')->value('token');
        expect($raw)->not->toContain(RESYNC_SERVER_TOKEN)
            ->and(decrypt($raw, false))->toBe(RESYNC_SERVER_TOKEN)
            ->and(IntegrationToken::query()->firstOrFail()->toArray())->not->toHaveKey('token');
    });

    test('renaming keeps what resync reported and sends nothing; a new token is checked again', function () {
        Http::fake(['https://example.com/v1/auth/token/lookup-self' => Http::sequence()
            ->push(resyncLookup(['p-api1-staging-m'], '2027-01-01T08:00:00Z'))]);
        $token = IntegrationToken::query()->create([
            'team_id' => $this->team->id, 'provider' => 'resync', 'name' => 'Resync prod', 'token' => RESYNC_SERVER_TOKEN,
            'capabilities' => ['secrets'],
            'metadata' => ['base_url' => 'https://example.com', 'organization' => 'org123', 'reads' => 'p-api1/prod', 'expires_at' => '2027-01-07T08:00:00+00:00'],
        ]);
        $settings = ['base_url' => 'https://example.com', 'organization' => 'org123', 'expires_at' => '2099-01-01T00:00:00+00:00'];

        UpdateIntegrationToken::run($token, 'Resync production', null, ['secrets'], $settings, false, false, 'ui');
        Http::assertNothingSent();
        expect($token->fresh()->metadata)->toBe(['base_url' => 'https://example.com', 'organization' => 'org123', 'reads' => 'p-api1/prod', 'expires_at' => '2027-01-07T08:00:00+00:00']);

        UpdateIntegrationToken::run($token->fresh(), 'Resync production', 's.new-server-token', ['secrets'], $settings, false, false, 'ui');
        expect($token->fresh()->metadata)->toBe(['base_url' => 'https://example.com', 'organization' => 'org123', 'reads' => 'p-api1/staging', 'expires_at' => '2027-01-01T08:00:00+00:00']);
    });
});

describe('password managers', function () {
    test('are told to leave the Resync server token field alone, and other providers keep the plain field', function () {
        $tokenInput = function (string $html, string $name): string {
            preg_match('/<input\b[^>]*\bname="'.preg_quote($name, '/').'"[^>]*>/', $html, $match);

            return $match[0] ?? '';
        };
        $ignored = fn (string $input): bool => str_contains($input, 'autocomplete="off"')
            && str_contains($input, 'data-bwignore="true"')
            && str_contains($input, 'data-1p-ignore="true"')
            && str_contains($input, 'data-lpignore="true"');

        $resyncForm = $tokenInput(Livewire::test(IntegrationTokenForm::class)->set('provider', 'resync')->html(), 'token');
        $vaultForm = $tokenInput(Livewire::test(IntegrationTokenForm::class)->set('provider', 'vault')->html(), 'token');
        $saved = IntegrationToken::query()->create([
            'team_id' => $this->team->id, 'provider' => 'resync', 'name' => 'Resync prod', 'token' => RESYNC_SERVER_TOKEN,
            'capabilities' => ['secrets'], 'metadata' => ['base_url' => 'https://example.com', 'organization' => 'org123'],
        ]);
        $resyncEditor = $tokenInput(Livewire::test(IntegrationTokenEditor::class, ['integration_token_uuid' => $saved->uuid])->html(), 'newToken');

        // The masked field: its type is "password" through Alpine (x-bind:type), not a static attribute.
        expect($resyncForm)->toContain('x-bind:type="type"')
            ->and($ignored($resyncForm))->toBeTrue()
            ->and($ignored($resyncEditor))->toBeTrue()
            ->and($resyncEditor)->not->toContain(RESYNC_SERVER_TOKEN)
            ->and($vaultForm)->toContain('autocomplete="off"')
            ->and($vaultForm)->not->toContain('data-bwignore');
    });
});

describe('the expiry', function () {
    test('is shown in days, flagged in the last week, and says when it passed', function () {
        $token = new IntegrationToken(['provider' => 'resync', 'name' => 'Resync prod', 'metadata' => ['expires_at' => '2027-01-07T08:00:00+00:00']]);
        $soon = new IntegrationToken(['provider' => 'resync', 'name' => 'Resync prod', 'metadata' => ['expires_at' => '2026-12-11T09:00:00+00:00']]);
        $expired = new IntegrationToken(['provider' => 'resync', 'name' => 'Resync prod', 'metadata' => ['expires_at' => '2026-12-01T08:00:00+00:00']]);
        $vault = new IntegrationToken(['provider' => 'vault', 'name' => 'Vault', 'metadata' => []]);

        expect($token->expiresInDays())->toBe(30)
            ->and($token->expiryNotice())->toBe('The Resync token "Resync prod" expires in 30 days (2027-01-07).')
            ->and($soon->expiresInDays())->toBe(3)
            ->and($soon->expiresInDays())->toBeLessThanOrEqual(IntegrationToken::EXPIRY_WARNING_DAYS)
            ->and($expired->expiryNotice())->toBe('The Resync token "Resync prod" expired on 2026-12-01. Paste a new one.')
            ->and($vault->expiryNotice())->toBeNull();
    });

    test('is on the token list', function () {
        IntegrationToken::query()->create([
            'team_id' => $this->team->id, 'provider' => 'resync', 'name' => 'Resync prod', 'token' => RESYNC_SERVER_TOKEN,
            'capabilities' => ['secrets'],
            'metadata' => ['base_url' => 'https://example.com', 'organization' => 'org123', 'reads' => 'p-api1/prod', 'expires_at' => '2027-01-07T08:00:00+00:00'],
        ]);

        $this->get(route('security.integration-tokens'))->assertOk()->assertSee('Expires in 30 days');
    });
});

describe('a deployment', function () {
    beforeEach(function () {
        $server = Server::factory()->create(['team_id' => $this->team->id]);
        $destination = $server->standaloneDockers()->firstOrFail();
        $project = Project::factory()->create(['team_id' => $this->team->id]);
        $environment = Environment::factory()->create(['project_id' => $project->id]);
        $this->application = Application::factory()->create([
            'environment_id' => $environment->id,
            'destination_id' => $destination->id,
            'destination_type' => $destination->getMorphClass(),
        ]);
        $this->resyncToken = IntegrationToken::query()->create([
            'team_id' => $this->team->id, 'provider' => 'resync', 'name' => 'Resync prod', 'token' => RESYNC_SERVER_TOKEN,
            'capabilities' => ['secrets'],
            'metadata' => ['base_url' => 'https://engine.example.com', 'organization' => 'org123', 'reads' => 'p-api1/prod', 'expires_at' => '2027-01-01T08:00:00+00:00'],
        ]);
    });

    test('checks the token first, refreshes its expiry, then reads', function () {
        Http::fake([
            'https://engine.example.com/v1/auth/token/lookup-self' => Http::response(resyncLookup(expireTime: '2027-01-07T08:00:00Z')),
            'https://engine.example.com/v1/p-api1/data/prod/app' => Http::response(['data' => ['data' => ['DB_URL' => 'postgres://remote']]]),
        ]);
        $link = $this->application->secretManagerLink()->create([
            'integration_token_id' => $this->resyncToken->id,
            'settings' => ['project' => 'api1', 'environment' => 'prod', 'entry' => 'app'],
        ]);

        expect($link->fetchSecrets())->toBe(['DB_URL' => 'postgres://remote'])
            ->and($this->resyncToken->fresh()->metadata['expires_at'])->toBe('2027-01-07T08:00:00+00:00');
        Http::assertSentInOrder([
            fn ($request) => str_ends_with($request->url(), '/v1/auth/token/lookup-self'),
            fn ($request) => str_ends_with($request->url(), '/v1/p-api1/data/prod/app'),
        ]);
    });

    test('with a token for another environment is refused before any read', function () {
        Http::fake([
            'https://engine.example.com/v1/auth/token/lookup-self' => Http::response(resyncLookup()),
            'https://engine.example.com/*' => Http::response(['data' => ['data' => ['DB_URL' => 'never-read']]]),
        ]);
        $link = $this->application->secretManagerLink()->create([
            'integration_token_id' => $this->resyncToken->id,
            'settings' => ['project' => 'api1', 'environment' => 'staging', 'entry' => 'app'],
        ]);

        expect(fn () => $link->fetchSecrets())
            ->toThrow(RemoteSecretException::class, 'Resync: this server token reads p-api1/prod, not p-api1/staging.');
        Http::assertSentCount(1);
    });

    test('with a token revoked in Resync (its server removed) is refused before any read, and the error says it may be revoked', function () {
        Http::fake([
            'https://engine.example.com/v1/auth/token/lookup-self' => Http::response(['errors' => ['permission denied']], 403),
            'https://engine.example.com/*' => Http::response(['data' => ['data' => ['DB_URL' => 'never-read']]]),
        ]);
        $link = $this->application->secretManagerLink()->create([
            'integration_token_id' => $this->resyncToken->id,
            'settings' => ['project' => 'api1', 'environment' => 'prod', 'entry' => 'app'],
        ]);

        try {
            $link->fetchSecrets();
            $this->fail('The revoked token was accepted.');
        } catch (RemoteSecretException $e) {
            expect($e->getMessage())->toStartWith('Resync refused this server token for o-org123:')
                ->toContain('or it was revoked (its server was removed in Resync) or has expired.')
                ->not->toContain(RESYNC_SERVER_TOKEN)
                ->not->toContain('permission denied');
        }
        Http::assertSentCount(1);
        expect($this->resyncToken->fresh()->metadata['expires_at'])->toBe('2027-01-01T08:00:00+00:00');
    });

    test('with a token that stopped being a server token is refused before any read', function () {
        Http::fake([
            'https://engine.example.com/v1/auth/token/lookup-self' => Http::response(resyncLookup(['default', 'p-api1-prod-m'])),
            'https://engine.example.com/*' => Http::response(['data' => ['data' => ['DB_URL' => 'never-read']]]),
        ]);
        $link = $this->application->secretManagerLink()->create([
            'integration_token_id' => $this->resyncToken->id,
            'settings' => ['project' => 'api1', 'environment' => 'prod'],
        ]);

        expect(fn () => $link->fetchSecrets())->toThrow(RemoteSecretException::class, 'Resync: this is not a Resync server token.');
        Http::assertSentCount(1);
    });
});
