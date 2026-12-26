import 'reflect-metadata';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import request from 'supertest';
import type { RuntimeMongoService } from '../src/runtime-mongo.js';
import { createApp } from '../src/app.js';
import { MemoryRepository } from './memory-repository.js';
import { CredentialVault } from '../src/vault.js';

const keys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const issuer = 'https://platform.clerk.accounts.dev';
const origin = 'http://localhost:3002';
function token(overrides: Record<string, unknown> = {}) {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(
    JSON.stringify({ alg: 'RS256', typ: 'JWT', cat: 'cl_B7d4PD111AAA', kid: 'test' }),
  ).toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({
      iss: issuer,
      sub: 'user_operator',
      sid: 'sess_test',
      azp: origin,
      iat: now,
      nbf: now - 5,
      exp: now + 60,
      ...overrides,
    }),
  ).toString('base64url');
  const data = `${header}.${payload}`;
  return `${data}.${sign('RSA-SHA256', Buffer.from(data), keys.privateKey).toString('base64url')}`;
}
async function fixture(runtimeMongo?: RuntimeMongoService) {
  const repository = new MemoryRepository();
  const app = await createApp({
    repository,
    runtimeMongo,
    vault: new CredentialVault(Buffer.alloc(32, 1)),
    auth: {
      issuer,
      authorizedParties: [origin],
      adminSubjects: ['user_operator'],
      jwtKey: keys.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    },
    logger: false,
  });
  await app.init();
  return { app, repository, http: request(app.getHttpServer()) };
}

test('health is public but platform routes require a valid allowlisted Clerk session', async () => {
  const { app, http } = await fixture();
  try {
    await http.get('/healthcheck').expect(200);
    await http.get('/api/platform/tenants').expect(401);
    await http
      .get('/api/platform/tenants/development/winikon/keys')
      .expect(401);
    await http
      .get('/api/platform/tenants')
      .set('Authorization', 'Bearer invalid')
      .expect(401);
    await http
      .get('/api/platform/tenants')
      .set('Authorization', `Bearer ${token({ sub: 'user_member' })}`)
      .expect(403);
    for (const claims of [
      { iss: 'https://foreign.clerk.accounts.dev' },
      { azp: 'https://foreign.ch' },
      { exp: 1 },
      { sid: '' },
    ]) {
      await http
        .get('/api/platform/tenants')
        .set('Authorization', `Bearer ${token(claims)}`)
        .expect(401);
    }
    const result = await http
      .get('/api/platform/tenants')
      .set('Authorization', `Bearer ${token()}`)
      .expect(200);
    assert.equal(result.body.total, 0);
    assert.match(result.headers['cache-control'] ?? '', /no-store/);
  } finally {
    await app.close();
  }
});

test('HTTP management validates writes and returns a conflict for stale saves', async () => {
  const { app, http } = await fixture();
  const auth = `Bearer ${token()}`;
  const tenant = {
    id: 'winikon',
    environment: 'development',
    hostname: 'winikon.localhost:4311',
    aliases: [],
    public: { name: 'FC Winikon', locale: 'de-CH' },
    secretReferences: { mongoUri: 'local:mongo', key: 'local:key' },
    identityRealm: issuer,
  };
  try {
    await http
      .post('/api/platform/tenants')
      .set('Authorization', auth)
      .send({ ...tenant, injected: 'no' })
      .expect(400);
    await http
      .post('/api/platform/tenants')
      .set('Authorization', auth)
      .set('Content-Type', 'application/json')
      .send('{')
      .expect(400);
    await http
      .put('/api/platform/tenants/development/winikon/credentials/mail')
      .set('Authorization', auth)
      .set('Content-Type', 'application/json')
      .send('{"value":"never-expose-invalid-secret" garbage}')
      .expect(400)
      .then((response) =>
        assert.ok(!response.text.includes('never-expose-invalid-secret')),
      );
    await http
      .post('/api/platform/tenants')
      .set('Authorization', auth)
      .send(tenant)
      .expect(201);
    const keys = await http
      .get('/api/platform/tenants/development/winikon/keys')
      .set('Authorization', auth)
      .expect(200);
    assert.equal(keys.body.status, 'unbound');
    assert.deepEqual(keys.body.files, []);
    await http
      .get('/api/platform/tenants/production/winikon/keys')
      .set('Authorization', auth)
      .expect(404);
    const path = '/api/platform/tenants/development/winikon';
    await http
      .patch(path)
      .set('Authorization', auth)
      .send({ expectedRevision: 1, status: 'active' })
      .expect(200);
    await http
      .patch(path)
      .set('Authorization', auth)
      .send({ expectedRevision: 1, status: 'disabled' })
      .expect(409);
    await http
      .get('/api/platform/tenants/production/winikon')
      .set('Authorization', auth)
      .expect(404);
    await http
      .put(`${path}/credentials/mail`)
      .set('Authorization', auth)
      .send({ expectedRevision: 2, label: 'Mail', value: 'never-expose-this' })
      .expect(200)
      .then((response) =>
        assert.ok(!response.text.includes('never-expose-this')),
      );
    const audit = await http
      .get(`${path}/audit`)
      .set('Authorization', auth)
      .expect(200);
    assert.equal(audit.body[0].actor, 'user_operator');
    assert.ok(!audit.text.includes('never-expose-this'));
  } finally {
    await app.close();
  }
});

test('unexpected storage errors are sanitized without leaking provider data', async () => {
  const { app, repository, http } = await fixture();
  repository.list = async () => {
    throw new Error('mongodb://private-connection?password=secret');
  };
  try {
    const response = await http
      .get('/api/platform/tenants')
      .set('Authorization', `Bearer ${token()}`)
      .expect(500);
    assert.equal(response.body.message, 'An unexpected error occurred');
    assert.ok(!response.text.includes('private-connection'));
  } finally {
    await app.close();
  }
});

test('deletion status, soft delete, recovery and purge routes require platform admin session', async () => {
  const { app, http } = await fixture();
  try {
    for (const suffix of ['', '/recover', '/purge']) {
      const path =
        '/api/platform/tenants/development/winikon/deletion' + suffix;
      if (!suffix) await http.get(path).expect(401);
      await http.post(path).send({}).expect(401);
      await http
        .post(path)
        .set('Authorization', `Bearer ${token({ sub: 'user_member' })}`)
        .send({})
        .expect(403);
      await http
        .post(path)
        .set('Authorization', `Bearer ${token()}`)
        .send({})
        .expect(503);
    }
  } finally {
    await app.close();
  }
});

test('rotation progress is admin-only safe metadata and returns the latest status or null', async () => {
  let status:unknown={operationId:'operation',scope:{environment:'development',tenant:'club'},stage:'migrating',completed:12,total:50};
  const app=await createApp({repository:new MemoryRepository(),vault:new CredentialVault(Buffer.alloc(32,1)),auth:{issuer,authorizedParties:[origin],adminSubjects:['user_operator'],jwtKey:keys.publicKey.export({type:'spki',format:'pem'}).toString()},logger:false,keyRotationStatus:async(environment,id)=>{assert.equal(environment,'development');assert.equal(id,'club');return status;}});
  await app.init();const http=request(app.getHttpServer());
  try{
    const url='/api/platform/tenants/development/club/key-rotation';
    await http.get(url).expect(401);
    await http.get(url).set('Authorization',`Bearer ${token({sub:'user_member'})}`).expect(403);
    assert.deepEqual((await http.get(url).set('Authorization',`Bearer ${token()}`).expect(200)).body,{rotation:status});
    status=null;
    assert.deepEqual((await http.get(url).set('Authorization',`Bearer ${token()}`).expect(200)).body,{rotation:null});
  }finally{await app.close();}
});


test('saved secret endpoints admit only Explorer administrators and disable response caching', async () => {
  let mongoCalls = 0;
  const { app, http } = await fixture({ reveal: async (scope: unknown, body: unknown) => {
    mongoCalls++;
    assert.deepEqual(scope, { environment: 'development', tenantId: 'winikon' });
    assert.deepEqual(body, { expectedRevision: 'a'.repeat(64) });
    return { value: 'SAVED_MONGO_CANARY' };
  } } as unknown as RuntimeMongoService);
  const base = '/api/platform/tenants/development/winikon';
  const admin = `Bearer ${token()}`;
  try {
    await http.post('/api/platform/tenants').set('Authorization', admin).send({
      id: 'winikon', environment: 'development', hostname: 'winikon.localhost:4311',
      public: { name: 'Winikon', locale: 'de-CH' }, identityRealm: issuer,
    }).expect(201);
    await http.put(base + '/credentials/mail').set('Authorization', admin)
      .send({ expectedRevision: 1, label: 'Mail', value: 'SAVED_CREDENTIAL_CANARY' }).expect(200);
    for (const [path, body] of [
      [base + '/credentials/mail/reveal', { expectedRevision: 2 }],
      [base + '/onboarding/mongo-url/reveal', { expectedRevision: 'a'.repeat(64) }],
    ] as const) {
      await http.post(path).send(body).expect(401);
      await http.post(path).set('Authorization', `Bearer ${token({ sub: 'user_club_admin' })}`).send(body).expect(403);
      await http.post(path).set('Authorization', `Bearer ${token({ iss: 'https://club.clerk.accounts.dev' })}`).send(body).expect(401);
      await http.post(path).set('Authorization', `Bearer ${token({ exp: 1 })}`).send(body).expect(401);
      const result = await http.post(path).set('Authorization', admin).send(body).expect(201);
      assert.match(result.headers['cache-control'] ?? '', /no-store/);
      assert.equal(result.headers.pragma, 'no-cache');
      assert.ok(result.body.value.startsWith('SAVED_'));
    }
    assert.equal(mongoCalls, 1);
    const metadata = await http.get(base).set('Authorization', admin).expect(200);
    assert.ok(!JSON.stringify(metadata.body).includes('SAVED_CREDENTIAL_CANARY'));
    await http.post(base + '/credentials/mail/reveal').set('Authorization', admin).send({ expectedRevision: 1 }).expect(409);
    await http.delete(base + '/credentials/mail').set('Authorization', admin).send({ expectedRevision: 2 }).expect(200);
    await http.post(base + '/credentials/mail/reveal').set('Authorization', admin).send({ expectedRevision: 3 }).expect(404);
    await http.post(base.replace('/platform/', '/club/') + '/credentials/mail/reveal').set('Authorization', admin).send({ expectedRevision: 3 }).expect(404);
  } finally { await app.close(); }
});
