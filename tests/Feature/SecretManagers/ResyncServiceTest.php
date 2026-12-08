<?php

use App\Exceptions\RemoteSecretException;
use App\Rules\SafeExternalUrl;
use App\Services\ResyncService;
use Illuminate\Support\Facades\Http;
use Illuminate\Validation\ValidationException;

const RESYNC_TEST_TOKEN = 's.resync-server-token-never-shown';

beforeEach(function () {
    SafeExternalUrl::resolveHostsUsing(fn (string $host): array => ['93.184.215.14']);
});

afterEach(function () {
    SafeExternalUrl::resolveHostsUsing(null);
});

function resyncTestService(string $organization = 'org123'): ResyncService
{
    return new ResyncService('https://engine.example.com', RESYNC_TEST_TOKEN, $organization);
}

describe('names', function () {
    test('derive the namespace, the mount, and the path from the ids', function () {
        expect(ResyncService::namespaceFor('org123'))->toBe('o-org123')
            ->and(ResyncService::mountFor('api1'))->toBe('p-api1')
            ->and(ResyncService::pathFor('prod'))->toBe('prod')
            ->and(ResyncService::pathFor('prod', 'postify'))->toBe('prod/postify')
            ->and(ResyncService::location('api1', 'prod', 'postify'))->toBe('p-api1/prod/postify');
    });

    test('accept the o- and p- prefixes that the Resync token hand-off shows', function () {
        expect(ResyncService::namespaceFor('o-org123'))->toBe('o-org123')
            ->and(ResyncService::mountFor('p-api1'))->toBe('p-api1');
    });

    test('refuse an id outside the Resync grammar', function (string $id) {
        expect(fn () => ResyncService::pathFor('prod', $id))->toThrow(RemoteSecretException::class, 'Resync: the entry must be 3 to 32 lowercase letters and digits');
        expect(fn () => ResyncService::pathFor($id))->toThrow(RemoteSecretException::class, 'Resync: the environment must be');
        expect(fn () => ResyncService::mountFor($id))->toThrow(RemoteSecretException::class, 'Resync: the project id must be');
        expect(fn () => ResyncService::namespaceFor($id))->toThrow(RemoteSecretException::class, 'Resync: the organisation id must be');
    })->with([
        'too short' => 'ab',
        'too long' => str_repeat('a', 33),
        'uppercase' => 'Prod',
        'glob' => 'pro*',
        'glob plus' => 'pro+',
        'another segment' => 'prod/app',
        'traversal' => '..',
        'encoded traversal' => '%2e%2e',
        'dash' => 'my-app',
        'dot' => 'app.v2',
        'space' => 'my app',
        'quote' => 'app"',
        'double prefix' => 'o-o-org',
    ]);

    test('refuse an empty organisation, project, or environment', function () {
        expect(fn () => ResyncService::namespaceFor(''))->toThrow(RemoteSecretException::class, 'Resync: the organisation id');
        expect(fn () => ResyncService::mountFor(''))->toThrow(RemoteSecretException::class, 'Resync: the project id');
        expect(fn () => ResyncService::pathFor(''))->toThrow(RemoteSecretException::class, 'Resync: the environment');
    });

    test('never show the refused id back, so a token pasted into the wrong field stays hidden', function () {
        try {
            ResyncService::organizationId(RESYNC_TEST_TOKEN);
            $this->fail('The id was accepted.');
        } catch (RemoteSecretException $e) {
            expect($e->getMessage())->not->toContain(RESYNC_TEST_TOKEN)->not->toContain('resync-server-token');
        }
    });
});

describe('requests', function () {
    test('a bad organisation id is refused before any request', function () {
        Http::fake();

        expect(fn () => resyncTestService('Org/../x'))->toThrow(RemoteSecretException::class, 'Resync: the organisation id');

        Http::assertNothingSent();
    });

    test('a bad project, environment, or entry is refused before any request', function (string $project, string $environment, ?string $entry) {
        Http::fake();

        expect(fn () => resyncTestService()->fetchSecrets($project, $environment, $entry))->toThrow(RemoteSecretException::class, 'Resync: the');

        Http::assertNothingSent();
    })->with([
        'project' => ['../api1', 'prod', null],
        'environment' => ['api1', 'prod/*', null],
        'entry' => ['api1', 'prod', 'post*'],
        'entry with a segment' => ['api1', 'prod', 'a/b'],
    ]);

    test('an unapproved engine url is refused before the token is sent', function () {
        SafeExternalUrl::resolveHostsUsing(null);
        Http::fake();

        expect(fn () => new ResyncService('http://127.0.0.1:8200', RESYNC_TEST_TOKEN, 'org123'))
            ->toThrow(ValidationException::class);

        Http::assertNothingSent();
    });

    test('the token is checked with lookup-self inside the organisation namespace', function () {
        Http::fake([
            'https://engine.example.com/v1/auth/token/lookup-self' => Http::response(['data' => ['policies' => ['p-api1-prod-m'], 'expire_time' => '2027-01-07T08:00:00Z']]),
        ]);

        expect(resyncTestService('o-org123')->validate())->toBeTrue();

        Http::assertSent(fn ($request) => $request->hasHeader('X-Vault-Token', RESYNC_TEST_TOKEN)
            && $request->hasHeader('X-Vault-Namespace', 'o-org123'));
    });

    test('a token that the engine refuses does not validate', function () {
        Http::fake([
            'https://engine.example.com/v1/auth/token/lookup-self' => Http::response(['errors' => ['permission denied']], 403),
        ]);

        expect(resyncTestService()->validate())->toBeFalse();
    });

    test('one entry is read from p-<project>/data/<environment>/<entry> in the namespace', function () {
        Http::fake([
            'https://engine.example.com/v1/p-api1/data/prod/postify' => Http::response([
                'data' => ['data' => ['GOOGLE_CLIENT_SECRET' => 'value-1', 'PORT' => 8080]],
            ]),
        ]);

        expect(resyncTestService()->fetchSecrets('p-api1', 'prod', 'postify'))->toBe([
            'GOOGLE_CLIENT_SECRET' => 'value-1',
            'PORT' => '8080',
        ]);

        Http::assertSentCount(1);
        Http::assertSent(fn ($request) => $request->hasHeader('X-Vault-Namespace', 'o-org123'));
    });

    test('without an entry, every entry of the environment is read in name order and merged', function () {
        Http::fake([
            'https://engine.example.com/v1/p-api1/metadata/prod?list=true' => Http::response([
                'data' => ['keys' => ['worker', 'app', 'nested/']],
            ]),
            'https://engine.example.com/v1/p-api1/data/prod/app' => Http::response(['data' => ['data' => ['DB_URL' => 'db']]]),
            'https://engine.example.com/v1/p-api1/data/prod/worker' => Http::response(['data' => ['data' => ['QUEUE' => 'q']]]),
        ]);

        expect(resyncTestService()->fetchSecrets('api1', 'prod'))->toBe(['DB_URL' => 'db', 'QUEUE' => 'q']);

        Http::assertSentCount(3);
        Http::assertNotSent(fn ($request) => str_contains($request->url(), 'nested'));
    });

    test('an environment without entries has no secrets', function () {
        Http::fake([
            'https://engine.example.com/v1/p-api1/metadata/prod?list=true' => Http::response(['errors' => []], 404),
        ]);

        expect(resyncTestService()->fetchSecrets('api1', 'prod'))->toBe([]);
    });

    test('a key set in two entries is refused instead of one value winning, and no value is shown', function () {
        Http::fake([
            'https://engine.example.com/v1/p-api1/metadata/prod?list=true' => Http::response(['data' => ['keys' => ['app', 'worker']]]),
            'https://engine.example.com/v1/p-api1/data/prod/app' => Http::response(['data' => ['data' => ['DB_URL' => 'value-from-app']]]),
            'https://engine.example.com/v1/p-api1/data/prod/worker' => Http::response(['data' => ['data' => ['DB_URL' => 'value-from-worker']]]),
        ]);

        try {
            resyncTestService()->fetchSecrets('api1', 'prod');
            $this->fail('The duplicate key was accepted.');
        } catch (RemoteSecretException $e) {
            expect($e->getMessage())->toBe('Resync: the key DB_URL is set in both entries app and worker of the environment prod. Set the entry to read only one of them.')
                ->not->toContain('value-from');
        }
    });

    test('an entry name that is not a Resync id is refused, not put in the url', function () {
        Http::fake([
            'https://engine.example.com/v1/p-api1/metadata/prod?list=true' => Http::response(['data' => ['keys' => ['app', '..%2f']]]),
            'https://engine.example.com/v1/p-api1/data/prod/app' => Http::response(['data' => ['data' => ['A' => 'a']]]),
        ]);

        expect(fn () => resyncTestService()->fetchSecrets('api1', 'prod'))
            ->toThrow(RemoteSecretException::class, 'holds an entry whose name is not a Resync id');
        Http::assertNotSent(fn ($request) => str_contains($request->url(), '..'));
    });
});

describe('errors', function () {
    test('a token for another environment is refused with an error that names Resync and the location, never the token', function () {
        Http::fake([
            'https://engine.example.com/v1/p-api1/data/staging/app' => Http::response(['errors' => ['1 error occurred: permission denied']], 403),
        ]);

        try {
            resyncTestService()->fetchSecrets('api1', 'staging', 'app');
            $this->fail('The read was accepted.');
        } catch (RemoteSecretException $e) {
            expect($e->getMessage())->toStartWith('Resync refused this server token for p-api1/staging/app:')
                ->toContain('or it was revoked (its server was removed in Resync) or has expired.')
                ->not->toContain(RESYNC_TEST_TOKEN)
                ->not->toContain('1 error occurred');
        }
    });

    test('a token limited to one entry cannot list its environment, and the error says to set the entry', function () {
        Http::fake([
            'https://engine.example.com/v1/p-api1/metadata/prod?list=true' => Http::response(['errors' => ['permission denied']], 403),
        ]);

        expect(fn () => resyncTestService()->fetchSecrets('api1', 'prod'))
            ->toThrow(RemoteSecretException::class, 'Resync refused to list p-api1/prod with this server token. A token limited to one entry cannot list its environment: set the entry.');
    });

    test('a missing entry names the entry and the project', function () {
        Http::fake([
            'https://engine.example.com/v1/p-api1/data/prod/missing' => Http::response(['errors' => []], 404),
        ]);

        expect(fn () => resyncTestService()->fetchSecrets('api1', 'prod', 'missing'))
            ->toThrow(RemoteSecretException::class, 'Resync has no entry prod/missing in the project p-api1.');
    });

    test('another engine error names Resync and the status', function () {
        Http::fake([
            'https://engine.example.com/v1/p-api1/data/prod/app' => Http::response(['errors' => ['Vault is sealed']], 503),
        ]);

        expect(fn () => resyncTestService()->fetchSecrets('api1', 'prod', 'app'))
            ->toThrow(RemoteSecretException::class, 'Resync answered HTTP 503 for p-api1/prod/app.');
    });

    test('an unreachable engine names Resync', function () {
        Http::fake(['*' => Http::failedConnection()]);

        expect(fn () => resyncTestService()->fetchSecrets('api1', 'prod', 'app'))
            ->toThrow(RemoteSecretException::class, 'Resync could not be reached.');
    });
});
