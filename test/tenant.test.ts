import 'reflect-metadata';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { TenantService } from '../src/tenant.service.js';
import { CredentialVault } from '../src/vault.js';
import { MemoryRepository } from './memory-repository.js';

const actor = 'user_platform_operator';
const input = (id = 'winikon') => ({
  id,
  environment: 'development',
  hostname: `${id}.localhost:4311`,
  aliases: [],
  public: { name: id, locale: 'de-CH' },
  secretReferences: { mongoUri: `local:${id}:mongo`, key: `local:${id}:key` },
  identityRealm: 'https://example.clerk.accounts.dev',
});
function fixture() {
  const repository = new MemoryRepository();
  const vault = new CredentialVault(Buffer.alloc(32, 7));
  return { repository, vault, service: new TenantService(repository, vault) };
}

test('creates a provisioning tenant with coherent domains and runtime authority', async () => {
  const { service, repository } = fixture();
  const result = await service.create(input(), actor);
  assert.equal(result.status, 'provisioning');
  assert.equal(result.configRevision, 1);
  assert.equal((await service.list({ page: 1, pageSize: 20 })).total, 1);
  const saved = await repository.read('development', 'winikon');
  assert.equal(saved?.authority?.status, 'disabled');
  assert.deepEqual(saved?.authority?.hostnames, ['winikon.localhost:4311']);
  assert.equal(saved?.authority?.configRevision, 1);
});

test('rejects conflicting domains without partially creating a tenant', async () => {
  const { service } = fixture();
  await service.create(input(), actor);
  await assert.rejects(
    service.create(
      { ...input('uster'), aliases: ['winikon.localhost:4311'] },
      actor,
    ),
    /domain|host/i,
  );
  assert.equal((await service.list({ page: 1, pageSize: 20 })).total, 1);
});

test('normalizes domain case and allows the same host in a different environment', async () => {
  const { service } = fixture();
  const a = await service.create(
    { ...input(), hostname: 'APP.Example.ch' },
    actor,
  );
  assert.equal(a.hostname, 'app.example.ch');
  await service.create(
    {
      ...input('uster'),
      environment: 'production',
      hostname: 'app.example.ch',
    },
    actor,
  );
  assert.equal((await service.list({ page: 1, pageSize: 20 })).total, 2);
});

test('stale concurrent saves cannot overwrite lifecycle or domain changes', async () => {
  const { service, repository } = fixture();
  await service.create(input(), actor);
  await service.update(
    'development',
    'winikon',
    { expectedRevision: 1, status: 'active', hostname: 'club.localhost:4311' },
    actor,
  );
  await assert.rejects(
    service.update(
      'development',
      'winikon',
      { expectedRevision: 1, status: 'disabled' },
      actor,
    ),
    /changed|revision|reload/i,
  );
  const saved = await repository.read('development', 'winikon');
  assert.equal(saved?.definition.status, 'active');
  assert.equal(saved?.authority?.configRevision, 2);
  assert.equal(saved?.authority?.authorityRevision, 2);
  assert.deepEqual(saved?.authority?.hostnames, ['club.localhost:4311']);
});

test('user changes increment grant generations and revoke instead of deleting history', async () => {
  const { service, repository } = fixture();
  await service.create(input(), actor);
  const user = {
    issuer: input().identityRealm,
    subject: 'user_member',
    contactId: 23,
    permissions: ['club:teams:read'],
    status: 'active',
  };
  let view = await service.putUser(
    'development',
    'winikon',
    'user_member',
    { expectedRevision: 1, ...user },
    actor,
  );
  assert.equal(view.users[0]?.revision, 1);
  view = await service.revokeUser(
    'development',
    'winikon',
    'user_member',
    {
      expectedRevision: view.configRevision,
      expectedAuthorityRevision: view.authorityRevision,
    },
    actor,
  );
  assert.equal(view.users[0]?.status, 'revoked');
  assert.equal(view.users[0]?.revision, 2);
  assert.equal(
    (await repository.read('development', 'winikon'))?.authority
      ?.authorityRevision,
    3,
  );
  await assert.rejects(
    service.putUser(
      'development',
      'winikon',
      'user_member',
      { ...user, expectedRevision: 3, permissions: ['platform:admin'] },
      actor,
    ),
  );
});

test('credentials are encrypted with tenant binding and never returned or audited', async () => {
  const { service, repository, vault } = fixture();
  await service.create(input(), actor);
  const view = await service.putCredential(
    'development',
    'winikon',
    'smtp-primary',
    {
      expectedRevision: 1,
      label: 'SMTP password',
      value: 'sensitive-secret-value',
    },
    actor,
  );
  const raw = await repository.read('development', 'winikon');
  assert.ok(raw?.metadata.credentials[0]?.envelope);
  assert.ok(!JSON.stringify(raw).includes('sensitive-secret-value'));
  assert.ok(!JSON.stringify(view).includes('ciphertext'));
  assert.ok(!JSON.stringify(view).includes('sensitive-secret-value'));
  const envelope = raw!.metadata.credentials[0]!.envelope!;
  assert.equal(
    vault.open('development/winikon/smtp-primary', envelope),
    'sensitive-secret-value',
  );
  assert.throws(() => vault.open('development/uster/smtp-primary', envelope));
  assert.ok(
    !JSON.stringify(await service.audit('development', 'winikon')).includes(
      'sensitive-secret-value',
    ),
  );
  const revoked = await service.revokeCredential(
    'development',
    'winikon',
    'smtp-primary',
    { expectedRevision: 2 },
    actor,
  );
  assert.equal(revoked.credentials[0]?.status, 'revoked');
  assert.equal(
    (await repository.read('development', 'winikon'))?.metadata.credentials[0]
      ?.envelope,
    undefined,
  );
});

test('enabled integrations require an active credential and block its revocation', async () => {
  const { service } = fixture();
  await service.create(input(), actor);
  const connection = {
    expectedRevision: 1,
    provider: 'smtp',
    label: 'Club mail',
    accountReference: 'mailbox-1',
    capabilities: ['mail:send'],
    credentialId: 'smtp-primary',
    enabled: true,
  };
  await assert.rejects(
    service.putIntegration('development', 'winikon', 'mail', connection, actor),
    /credential/i,
  );
  await service.putCredential(
    'development',
    'winikon',
    'smtp-primary',
    { expectedRevision: 1, label: 'SMTP', value: 'password' },
    actor,
  );
  const result = await service.putIntegration(
    'development',
    'winikon',
    'mail',
    { ...connection, expectedRevision: 2 },
    actor,
  );
  assert.equal(result.integrations[0]?.enabled, true);
  await assert.rejects(
    service.revokeCredential(
      'development',
      'winikon',
      'smtp-primary',
      { expectedRevision: 3 },
      actor,
    ),
    /disable/i,
  );
});

test('rejects reserved hosts, duplicate aliases, unknown fields and inline configuration secrets', async () => {
  const { service } = fixture();
  for (const malformed of [
    { ...input(), unknown: true },
    { ...input(), hostname: 'https://club.ch' },
    { ...input(), aliases: ['winikon.localhost:4311'] },
    { ...input(), environment: 'production', hostname: 'kick-playr.ch' },
    {
      ...input(),
      secretReferences: { mongoUri: 'mongodb://private', key: 'key' },
    },
  ])
    await assert.rejects(service.create(malformed, actor));
  await service.create(input(), actor);
  await assert.rejects(
    service.update(
      'development',
      'winikon',
      { expectedRevision: 1, configuration: { smtp: { password: 'secret' } } },
      actor,
    ),
    /credential|secret/i,
  );
});

test('pagination/filtering and environment identity cannot cross tenant boundaries', async () => {
  const { service } = fixture();
  await service.create(input(), actor);
  await service.create(input('uster'), actor);
  const result = await service.list({ page: 1, pageSize: 1, search: 'uster' });
  assert.equal(result.total, 1);
  assert.equal(result.items[0]?.id, 'uster');
  await assert.rejects(service.get('production', 'uster'), /not found/i);
});

test('cannot change the issuer while retained grants would violate the runtime contract', async () => {
  const { service } = fixture();
  await service.create(input(), actor);
  await service.putUser(
    'development',
    'winikon',
    'user_member',
    {
      expectedRevision: 1,
      issuer: input().identityRealm,
      subject: 'user_member',
      contactId: 23,
      permissions: [],
      status: 'active',
    },
    actor,
  );
  await service.revokeUser(
    'development',
    'winikon',
    'user_member',
    { expectedRevision: 1, expectedAuthorityRevision: 2 },
    actor,
  );
  await assert.rejects(
    service.update(
      'development',
      'winikon',
      {
        expectedRevision: 1,
        identityRealm: 'https://other.clerk.accounts.dev',
      },
      actor,
    ),
    /grant|migration/i,
  );
});

test('wildcard grants expand to concrete club permissions without platform privileges or foreign-tenant changes', async () => {
  const { service, repository } = fixture();
  await service.create(input(), actor);
  await service.create(input('uster'), actor);
  const result = await service.putUser(
    'development',
    'winikon',
    'user_admin',
    {
      expectedRevision: 1,
      issuer: input().identityRealm,
      subject: 'user_admin',
      contactId: 23,
      status: 'active',
      permissions: ['club:*:*', 'club:settings:read'],
    },
    actor,
  );
  const permissions = result.users[0]!.permissions;
  assert.ok(permissions.includes('club:settings:write'));
  assert.ok(permissions.includes('club:actions:oauth:state'));
  assert.ok(permissions.includes('club:integration-connections:manage'));
  assert.ok(permissions.length > 10 && permissions.length <= 128);
  assert.ok(
    permissions.every((p) => p.startsWith('club:') && !p.includes('*')),
  );
  assert.equal(new Set(permissions).size, permissions.length);
  assert.equal(
    (await repository.read('development', 'uster'))?.authority?.users.length,
    0,
  );
  await assert.rejects(
    service.putUser(
      'development',
      'winikon',
      'user_admin',
      {
        expectedRevision: 2,
        issuer: input().identityRealm,
        subject: 'user_admin',
        contactId: 23,
        status: 'active',
        permissions: ['platform:*'],
      },
      actor,
    ),
  );
  await assert.rejects(
    service.putUser(
      'development',
      'winikon',
      'user_admin',
      {
        expectedRevision: 2,
        issuer: input().identityRealm,
        subject: 'user_admin',
        contactId: 23,
        status: 'active',
        permissions: ['club:*'],
      },
      actor,
    ),
  );
});

test('grant changes retain runtime configuration revision and reject stale administrator edits', async () => {
  const { service } = fixture();
  const created = await service.create(input(), actor);
  const body = {
    expectedRevision: created.configRevision,
    expectedAuthorityRevision: created.authorityRevision,
    issuer: input().identityRealm,
    subject: 'user_admin',
    contactId: 23,
    status: 'active',
    permissions: ['club:settings:read', 'club:settings:write'],
  };
  const granted = await service.putUser(
    'development',
    'winikon',
    'user_admin',
    body,
    actor,
  );
  assert.equal(granted.configRevision, created.configRevision);
  assert.equal(granted.authorityRevision, created.authorityRevision + 1);
  await assert.rejects(
    service.putUser('development', 'winikon', 'user_admin', body, actor),
    /changed|reload/i,
  );
  const revoked = await service.revokeUser(
    'development',
    'winikon',
    'user_admin',
    {
      expectedRevision: granted.configRevision,
      expectedAuthorityRevision: granted.authorityRevision,
    },
    actor,
  );
  assert.equal(revoked.configRevision, created.configRevision);
  assert.equal(revoked.users[0]?.status, 'revoked');
});

test('unscoped and platform wildcards are rejected', async () => {
  const { service } = fixture();
  await service.create(input(), actor);
  for (const permission of ['*:*:*', 'platform:*:*'])
    await assert.rejects(
      service.putUser(
        'development',
        'winikon',
        'user_admin',
        {
          expectedRevision: 1,
          issuer: input().identityRealm,
          subject: 'user_admin',
          contactId: 23,
          status: 'active',
          permissions: [permission],
        },
        actor,
      ),
    );
});

test('generic edits cannot reactivate deletion tombstones', async () => {
  const f = fixture();
  await f.service.create(input(), actor);
  f.repository.rows.get('development/winikon')!.definition.deletionId =
    'deletion-operation';
  await assert.rejects(
    f.service.update(
      'development',
      'winikon',
      { expectedRevision: 1, status: 'active' },
      actor,
    ),
    /deletion/i,
  );
  assert.equal(
    (await f.repository.read('development', 'winikon'))!.definition.status,
    'provisioning',
  );
});

test('rotation lifecycle is readable metadata and cannot be set or overridden by public patches', async () => {
  const {service,repository}=fixture();
  await service.create(input(),actor);
  await assert.rejects(service.update('development','winikon',{expectedRevision:1,status:'in-rotation'},actor));
  await repository.transaction(async tx=>{const aggregate=(await tx.read('development','winikon'))!;aggregate.definition.status='in-rotation';await tx.save(aggregate,1);});
  assert.equal((await service.get('development','winikon')).status,'in-rotation');
  assert.equal((await service.list({page:1,pageSize:20,status:'in-rotation'})).items[0]?.status,'in-rotation');
  await assert.rejects(service.update('development','winikon',{expectedRevision:1,status:'active'},actor),/rotation/i);
});

 test('v2 integration enabling admits native authority without control credential copies', async () => {
  const { repository, vault } = fixture();
  let admitted = false;
  const service = new TenantService(repository, vault, undefined, 'LOCAL_KEYVAULT', undefined,
    async (definition, integrationId, connection) => {
      assert.equal(definition.id, 'winikon');
      assert.equal(integrationId, 'bexio');
      assert.equal(connection.credentialId, 'bexio');
      admitted = true;
    });
  await service.create(input(), actor);
  const result = await service.putIntegration('development', 'winikon', 'bexio', {
    expectedRevision: 1, provider: 'bexio', label: 'Accounting', accountReference: 'account',
    capabilities: [], credentialId: 'bexio', enabled: true,
  }, actor);
  assert.equal(admitted, true);
  assert.equal(result.integrations[0]?.enabled, true);
  assert.deepEqual((await repository.read('development', 'winikon'))?.metadata.credentials, []);
});

test('native authority rejection cannot fall back to a legacy control credential', async () => {
  const { repository, vault, service: legacy } = fixture();
  await legacy.create(input(), actor);
  await legacy.putCredential('development', 'winikon', 'bexio', { expectedRevision: 1, label: 'Old', value: 'legacy-token' }, actor);
  const service = new TenantService(repository, vault, undefined, 'LOCAL_KEYVAULT', undefined,
    async () => { throw new Error('native authority unavailable'); });
  await assert.rejects(service.putIntegration('development', 'winikon', 'bexio', {
    expectedRevision: 2, provider: 'bexio', label: 'Accounting', accountReference: 'account',
    capabilities: [], credentialId: 'bexio', enabled: true,
  }, actor), /native authority unavailable/);
  const saved = await repository.read('development', 'winikon');
  assert.equal(saved?.definition.configRevision, 2);
  assert.deepEqual(saved?.metadata.integrations, []);
});

test('minimal tenant creation generates routing defaults without business configuration', async () => {
  for (const [environment, prefix] of [['development', 'workflow-local'], ['preview', 'preview'], ['production', 'prod'], ['test', 'test']]) {
    const { service, repository } = fixture();
    const result = await service.create({
      id: 'new-club', environment, hostname: 'new-club.kick-playr.ch',
      public: { name: 'New club' }, identityRealm: 'https://club.clerk.accounts.dev',
    }, actor);
    assert.deepEqual(result.aliases, []);
    assert.equal(result.public.locale, 'de-CH');
    assert.deepEqual(result.secretReferences, { mongoUri: `${prefix}:new-club:mongo`, key: `${prefix}:new-club:key` });
    assert.deepEqual(result.configuration, {});
    assert.deepEqual(result.integrations, []);
    assert.deepEqual(result.users, []);
    assert.equal((await repository.read(environment!, 'new-club'))?.authority?.status, 'disabled');
  }
});
