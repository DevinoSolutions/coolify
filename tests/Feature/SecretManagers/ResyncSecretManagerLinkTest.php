<?php

use App\Actions\IntegrationToken\UpdateIntegrationToken;
use App\Exceptions\RemoteSecretException;
use App\Models\Application;
use App\Models\Environment;
use App\Models\InstanceSettings;
use App\Models\IntegrationToken;
use App\Models\Project;
use App\Models\Server;
use App\Models\Team;
use App\Models\User;
use App\Rules\SafeExternalUrl;
use App\Services\ProjectConfig\Children\SecretManager;
use App\Services\SecretManagers\ResourceSecretManager;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\ValidationException;

uses(RefreshDatabase::class);

beforeEach(function () {
    if (! InstanceSettings::query()->whereKey(0)->exists()) {
        $settings = new InstanceSettings;
        $settings->id = 0;
        $settings->save();
    }
    SafeExternalUrl::resolveHostsUsing(fn (string $host): array => ['93.184.215.14']);

    $this->team = Team::factory()->create();
    $this->user = User::factory()->create();
    $this->team->members()->attach($this->user->id, ['role' => 'owner']);
    session(['currentTeam' => $this->team]);
    $this->actingAs($this->user);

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
        'team_id' => $this->team->id,
        'provider' => 'resync',
        'name' => 'Resync prod',
        'token' => 's.resync-server-token',
        'capabilities' => ['secrets'],
        'metadata' => ['base_url' => 'https://engine.example.com', 'organization' => 'org123'],
    ]);
});

afterEach(function () {
    SafeExternalUrl::resolveHostsUsing(null);
});

function resyncSettingsErrors(array $settings): array
{
    $rules = app(ResourceSecretManager::class)->settingsRules(test()->resyncToken);

    return Validator::make(['settings' => $settings], $rules)->errors()->keys();
}

test('resync settings need a project and an environment, and take an optional entry', function () {
    expect(resyncSettingsErrors(['project' => 'p-api1', 'environment' => 'prod']))->toBe([])
        ->and(resyncSettingsErrors(['project' => 'api1', 'environment' => 'prod', 'entry' => 'postify']))->toBe([])
        ->and(resyncSettingsErrors([]))->toBe(['settings.project', 'settings.environment']);
});

test('resync settings outside the resync grammar are refused', function (array $settings, string $field) {
    expect(resyncSettingsErrors($settings))->toContain($field);
})->with([
    'project glob' => [['project' => 'api*', 'environment' => 'prod'], 'settings.project'],
    'project with another prefix' => [['project' => 'o-api1', 'environment' => 'prod'], 'settings.project'],
    'environment with a segment' => [['project' => 'api1', 'environment' => 'prod/app'], 'settings.environment'],
    'environment traversal' => [['project' => 'api1', 'environment' => '..'], 'settings.environment'],
    'entry uppercase' => [['project' => 'api1', 'environment' => 'prod', 'entry' => 'Postify'], 'settings.entry'],
    'entry glob' => [['project' => 'api1', 'environment' => 'prod', 'entry' => 'post+'], 'settings.entry'],
]);

test('a refused resync setting names Resync and the field, and never shows the value back', function () {
    $rules = app(ResourceSecretManager::class)->settingsRules($this->resyncToken);
    $errors = Validator::make(['settings' => ['project' => 'p-../x', 'environment' => 'Prod', 'entry' => '../Prod*']], $rules)->errors();

    expect($errors->first('settings.project'))->toBe('Resync: the project id must be 3 to 32 lowercase letters and digits (the id in the mount p-<id>).')
        ->and($errors->first('settings.environment'))->toBe('Resync: the environment must be 3 to 32 lowercase letters and digits (such as prod).')
        ->and($errors->first('settings.entry'))->toBe('Resync: the entry must be 3 to 32 lowercase letters and digits (such as app).')
        ->and($errors->toJson())->not->toContain('../');
});

test('a resync link reads its entry with the team token and resolves a reference at deployment', function () {
    Http::fake([
        'https://engine.example.com/v1/auth/token/lookup-self' => Http::response(['data' => ['policies' => ['p-api1-prod-m'], 'expire_time' => '2099-01-07T08:00:00Z']]),
        'https://engine.example.com/v1/p-api1/data/prod/postify' => Http::response([
            'data' => ['data' => ['DB_URL' => 'postgres://remote']],
        ]),
    ]);
    $link = $this->application->secretManagerLink()->create([
        'integration_token_id' => $this->resyncToken->id,
        'settings' => ['project' => 'api1', 'environment' => 'prod', 'entry' => 'postify'],
    ]);
    $variable = $this->application->environment_variables()->create(['key' => 'DB_URL', 'value' => '{{vault.DB_URL}}']);

    expect($link->sourceSummary())->toBe('p-api1/prod/postify')
        ->and($this->application->resolveSecretManagerEnvironmentVariableValue($variable))->toBe('postgres://remote');

    Http::assertSent(fn ($request) => $request->hasHeader('X-Vault-Namespace', 'o-org123')
        && $request->hasHeader('X-Vault-Token', 's.resync-server-token'));
});

test('a deployment whose read the engine refuses (another server address) fails with the resync error and without the token', function () {
    Http::fake([
        'https://engine.example.com/v1/auth/token/lookup-self' => Http::response(['data' => ['policies' => ['p-api1-staging-m'], 'expire_time' => '2099-01-07T08:00:00Z']]),
        'https://engine.example.com/v1/p-api1/data/staging/app' => Http::response(['errors' => ['permission denied']], 403),
    ]);
    $this->application->secretManagerLink()->create([
        'integration_token_id' => $this->resyncToken->id,
        'settings' => ['project' => 'api1', 'environment' => 'staging', 'entry' => 'app'],
    ]);
    $variable = $this->application->environment_variables()->create(['key' => 'DB_URL', 'value' => '{{vault.DB_URL}}']);

    try {
        $this->application->resolveSecretManagerEnvironmentVariableValue($variable);
        $this->fail('The reference resolved.');
    } catch (RemoteSecretException $e) {
        expect($e->getMessage())->toStartWith('Resync refused this server token for p-api1/staging/app:')
            ->not->toContain('s.resync-server-token');
    }
});

test('a stored resync link with a bad id fails before any request', function () {
    Http::fake();
    $this->application->secretManagerLink()->create([
        'integration_token_id' => $this->resyncToken->id,
        'settings' => ['project' => 'api1', 'environment' => 'prod', 'entry' => '../other'],
    ]);
    $variable = $this->application->environment_variables()->create(['key' => 'DB_URL', 'value' => '{{vault.DB_URL}}']);

    expect(fn () => $this->application->resolveSecretManagerEnvironmentVariableValue($variable))
        ->toThrow(RemoteSecretException::class, 'Resync: the entry must be 3 to 32 lowercase letters and digits');
    Http::assertNothingSent();
});

test('changing the resync organisation without the server token again is refused', function () {
    Http::fake();

    expect(fn () => UpdateIntegrationToken::run(
        $this->resyncToken,
        'Resync prod',
        null,
        ['secrets'],
        ['base_url' => 'https://engine.example.com', 'organization' => 'other123'],
        false,
        false,
        'ui',
    ))->toThrow(ValidationException::class, 'Enter the server token again when you change the engine URL or the organisation id.');
    Http::assertNothingSent();
});

test('coolify.json knows the resync settings and refuses an entry for another provider', function () {
    IntegrationToken::query()->create([
        'team_id' => $this->team->id,
        'provider' => 'vault',
        'name' => 'Vault prod',
        'token' => 'hvs.token',
        'capabilities' => ['secrets'],
        'metadata' => ['base_url' => 'https://vault.example.com'],
    ]);

    $resync = SecretManager::errors('app', ['token' => 'Resync prod', 'settings' => ['project' => 'api1', 'environment' => 'prod', 'entry' => 'postify']], $this->team->id);
    $vault = SecretManager::errors('app', ['token' => 'Vault prod', 'settings' => ['mount' => 'secret', 'path' => 'app', 'entry' => 'postify']], $this->team->id);
    $badEntry = SecretManager::errors('app', ['token' => 'Resync prod', 'settings' => ['project' => 'api1', 'environment' => 'prod', 'entry' => 'a/b']], $this->team->id);

    expect($resync)->toBe([])
        ->and(collect($vault)->map(fn ($error) => $error->path)->all())->toBe(['app.secret_manager.settings.entry'])
        ->and(collect($badEntry)->map(fn ($error) => $error->path)->all())->toBe(['app.secret_manager.settings.entry']);
});
