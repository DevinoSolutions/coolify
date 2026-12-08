<?php

use App\Livewire\Security\IntegrationTokenForm;
use App\Models\InstanceSettings;
use App\Models\IntegrationToken;
use App\Models\Team;
use App\Models\User;
use App\Services\IntegrationTokenValidator;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Http;
use Livewire\Livewire;

uses(RefreshDatabase::class);

beforeEach(function () {
    if (! InstanceSettings::query()->whereKey(0)->exists()) {
        $settings = new InstanceSettings;
        $settings->id = 0;
        $settings->save();
    }

    $this->team = Team::factory()->create();
    $this->user = User::factory()->create();
    $this->team->members()->attach($this->user->id, ['role' => 'owner']);

    session(['currentTeam' => $this->team]);
    $this->actingAs($this->user);
});

test('a doppler token is validated against the doppler api before it is saved', function () {
    Http::fake([
        'https://api.doppler.com/v3/me' => Http::response(['type' => 'service_token']),
    ]);

    Livewire::test(IntegrationTokenForm::class, ['modal_mode' => true])
        ->set('provider', 'doppler')
        ->set('name', 'Production secrets')
        ->set('token', 'dp.st.token')
        ->call('addToken')
        ->assertHasNoErrors()
        ->assertDispatched('close-modal');

    $this->assertDatabaseHas('integration_tokens', [
        'team_id' => $this->team->id,
        'provider' => 'doppler',
        'name' => 'Production secrets',
    ]);
});

test('selecting a secret manager provider switches the capability to secrets', function () {
    Livewire::test(IntegrationTokenForm::class)
        ->set('provider', 'doppler')
        ->assertSet('capabilities', ['secrets'])
        ->set('provider', 'cloudflare')
        ->assertSet('capabilities', ['dns']);
});

test('an invalid doppler token is not saved', function () {
    Http::fake([
        'https://api.doppler.com/v3/me' => Http::response([], 401),
    ]);

    Livewire::test(IntegrationTokenForm::class)
        ->set('provider', 'doppler')
        ->set('name', 'Bad token')
        ->set('token', 'dp.st.rejected')
        ->call('addToken')
        ->assertHasNoErrors()
        ->assertDispatched('error');

    $this->assertDatabaseCount('integration_tokens', 0);
});

test('doppler only accepts service and service account tokens', function (string $token) {
    Livewire::test(IntegrationTokenForm::class)
        ->set('provider', 'doppler')
        ->set('name', 'Unsupported token')
        ->set('token', $token)
        ->call('addToken')
        ->assertHasErrors(['token']);

    $this->assertDatabaseCount('integration_tokens', 0);
})->with([
    'personal token' => 'dp.pt.token',
    'unknown token' => 'token',
]);

test('a doppler service account token is accepted', function () {
    Http::fake([
        'https://api.doppler.com/v3/me' => Http::response(['type' => 'service_account']),
    ]);

    Livewire::test(IntegrationTokenForm::class)
        ->set('provider', 'doppler')
        ->set('name', 'Shared secrets')
        ->set('token', 'dp.sa.token')
        ->call('addToken')
        ->assertHasNoErrors();

    $this->assertDatabaseHas('integration_tokens', [
        'provider' => 'doppler',
        'name' => 'Shared secrets',
    ]);
});

test('an infisical token requires a base url and a client id', function () {
    Livewire::test(IntegrationTokenForm::class)
        ->set('provider', 'infisical')
        ->set('name', 'Infisical')
        ->set('token', 'client-secret')
        ->set('metadata', [])
        ->call('addToken')
        ->assertHasErrors(['metadata.base_url', 'metadata.client_id']);

    $this->assertDatabaseCount('integration_tokens', 0);
});

test('secret manager provider base urls only accept http and https', function (string $provider, array $metadata) {
    Http::fake();

    Livewire::test(IntegrationTokenForm::class)
        ->set('provider', $provider)
        ->set('name', 'Invalid base URL')
        ->set('token', 'token')
        ->set('metadata', $metadata)
        ->call('addToken')
        ->assertHasErrors(['metadata.base_url']);

    Http::assertNothingSent();
    $this->assertDatabaseCount('integration_tokens', 0);
})->with([
    'infisical' => ['infisical', ['base_url' => 'ftp://infisical.example.com', 'client_id' => 'client-1']],
    'vault' => ['vault', ['base_url' => 'ftp://vault.example.com']],
    'resync' => ['resync', ['base_url' => 'ftp://engine.example.com', 'organization' => 'org123']],
]);

test('an infisical token stores its metadata after a successful login', function () {
    Http::fake([
        'https://example.com/api/v1/auth/universal-auth/login' => Http::response([
            'accessToken' => 'token',
        ]),
    ]);

    Livewire::test(IntegrationTokenForm::class)
        ->set('provider', 'infisical')
        ->set('name', 'Infisical')
        ->set('token', 'client-secret')
        ->set('metadata', ['base_url' => 'https://example.com', 'client_id' => 'client-1'])
        ->call('addToken')
        ->assertHasNoErrors();

    $token = IntegrationToken::query()->where('provider', 'infisical')->firstOrFail();

    expect($token->metadata)->toBe(['base_url' => 'https://example.com', 'client_id' => 'client-1'])
        ->and($token->capabilities)->toBe(['secrets']);
});

test('a vault token is validated with lookup-self before it is saved', function () {
    Http::fake([
        'https://example.com:8200/v1/auth/token/lookup-self' => Http::response(['data' => []]),
    ]);

    Livewire::test(IntegrationTokenForm::class)
        ->set('provider', 'vault')
        ->set('name', 'Vault')
        ->set('token', 'hvs.token')
        ->set('metadata', ['base_url' => 'https://example.com:8200'])
        ->call('addToken')
        ->assertHasNoErrors();

    $this->assertDatabaseHas('integration_tokens', [
        'provider' => 'vault',
        'name' => 'Vault',
    ]);
});

test('the dns capability is rejected for secret manager providers', function () {
    Livewire::test(IntegrationTokenForm::class)
        ->set('provider', 'doppler')
        ->set('name', 'Doppler')
        ->set('token', 'dp.st.token')
        ->set('capabilities', ['dns'])
        ->call('addToken')
        ->assertHasErrors(['capabilities.0']);

    $this->assertDatabaseCount('integration_tokens', 0);
});

test('choosing resync fills in the resync engine url', function () {
    Livewire::test(IntegrationTokenForm::class)
        ->set('provider', 'resync')
        ->assertSet('metadata', ['base_url' => 'https://engine.resyncsecrets.com'])
        ->assertSet('capabilities', ['secrets']);
});

test('a resync server token is validated with lookup-self in the organisation namespace before it is saved', function () {
    Http::fake([
        'https://example.com/v1/auth/token/lookup-self' => Http::response(['data' => [
            'policies' => ['p-api1-prod-m'], 'expire_time' => '2027-01-07T08:00:00Z',
        ]]),
    ]);

    Livewire::test(IntegrationTokenForm::class)
        ->set('provider', 'resync')
        ->set('name', 'Resync prod')
        ->set('token', 's.resync-token')
        ->set('metadata', ['base_url' => 'https://example.com', 'organization' => 'o-org123', 'expires_at' => '2099-01-01T00:00:00+00:00'])
        ->call('addToken')
        ->assertHasNoErrors();

    Http::assertSent(fn ($request) => $request->hasHeader('X-Vault-Namespace', 'o-org123')
        && $request->hasHeader('X-Vault-Token', 's.resync-token'));

    $token = IntegrationToken::query()->where('provider', 'resync')->firstOrFail();
    // The expiry is what Resync reported, never a value typed into the form.
    expect($token->metadata)->toBe([
        'base_url' => 'https://example.com', 'organization' => 'o-org123',
        'reads' => 'p-api1/prod', 'expires_at' => '2027-01-07T08:00:00+00:00',
    ])
        ->and($token->capabilities)->toBe(['secrets'])
        ->and($token->providerName())->toBe('Resync')
        ->and($token->isSecretManager())->toBeTrue();
});

test('a resync server token that the engine refuses is not saved and the error names resync', function () {
    Http::fake([
        'https://example.com/v1/auth/token/lookup-self' => Http::response(['errors' => ['permission denied']], 403),
    ]);

    Livewire::test(IntegrationTokenForm::class)
        ->set('provider', 'resync')
        ->set('name', 'Resync prod')
        ->set('token', 's.resync-token')
        ->set('metadata', ['base_url' => 'https://example.com', 'organization' => 'org123'])
        ->call('addToken');

    $this->assertDatabaseCount('integration_tokens', 0);
    expect(app(IntegrationTokenValidator::class)->errorMessage('resync'))
        ->toStartWith('Resync did not accept this server token.')
        ->toContain('revoked (its server was removed in Resync) or have expired.');
});

test('a resync organisation id outside the resync grammar is refused before any request', function (string $organization) {
    Http::fake();

    Livewire::test(IntegrationTokenForm::class)
        ->set('provider', 'resync')
        ->set('name', 'Resync prod')
        ->set('token', 's.resync-token')
        ->set('metadata', ['base_url' => 'https://example.com', 'organization' => $organization])
        ->call('addToken')
        ->assertHasErrors(['metadata.organization']);

    Http::assertNothingSent();
    $this->assertDatabaseCount('integration_tokens', 0);
})->with(['uppercase' => 'Org123', 'glob' => 'org*', 'segment' => 'org/123', 'dash' => 'my-org', 'short' => 'ab', 'missing' => '']);

test('a refused resync organisation id is explained in Resync terms', function () {
    Http::fake();

    $component = Livewire::test(IntegrationTokenForm::class)
        ->set('provider', 'resync')
        ->set('name', 'Resync prod')
        ->set('token', 's.resync-token')
        ->set('metadata', ['base_url' => 'https://example.com', 'organization' => 'O-Org/123'])
        ->call('addToken')
        ->assertHasErrors(['metadata.organization']);

    // assertHasErrors() reads "Resync:" as a rule name, so the message is checked on the error bag.
    expect($component->errors()->first('metadata.organization'))
        ->toBe('Resync: the organisation id must be 3 to 32 lowercase letters and digits (the id in the namespace o-<id>).');
    Http::assertNothingSent();
});
