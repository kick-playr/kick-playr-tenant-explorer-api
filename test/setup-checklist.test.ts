import test from 'node:test';
import assert from 'node:assert/strict';
import { setupChecklist } from '../src/onboarding/checklist.js';
import { provisioningGuide } from '../src/onboarding/policy.js';
const guide = () => ({ ...provisioningGuide('development', 'club'), clerk: { issuer: 'https://club.example' }, emailConfigured: true, claimsVerified: false, verificationFresh: false, verification: null });
const keys = { status: 'connected', files: ['wrapping', 'index', 'control'].map(kind => ({kind, status: 'available'})) };
test('existing configuration is automatically checked without pretending it is a live connection test', () => {
  const steps = setupChecklist(guide(), { configured: true, source: 'runtime' }, { registered: true, local: keys }, keys);
  assert.deepEqual(steps.filter(s => s.completion).map(s => s.id), ['clerk', 'mongodb', 'keys', 'custody', 'email']);
  assert.ok(steps.filter(s => s.completion).every(s => s.completion!.status === 'configured'));
  assert.equal(steps.find(s => s.id === 'claims')!.completion, undefined);
});
test('draft Mongo URLs and missing keys are not checked; manual acknowledgements cannot become automatic evidence', () => {
  const steps = setupChecklist({ ...guide(), clerk: null, emailConfigured: false }, { configured: true, source: 'pending' }, { registered: true, local: { ...keys, status: 'unavailable' } }, { ...keys, status: 'unavailable' });
  assert.equal(steps.filter(s => s.completion).length, 0);
});
test('only fresh technical proof marks live checks verified; completed owner login confirms claims separately', () => {
  const steps = setupChecklist({ ...guide(), claimsVerified: true, verificationFresh: true, verification: { checks: { mongodb: 'verified', keys: 'verified', runtime: 'verified', email: 'verified' } } }, { configured: true, source: 'runtime' }, { registered: true, local: keys }, keys);
  assert.ok(steps.every(step => step.completion?.status === 'verified' || step.id === 'clerk'));
  const expired = setupChecklist({ ...guide(), verification: { checks: { mongodb: 'verified', keys: 'verified' } } }, { configured: true, source: 'runtime' }, { registered: true, local: keys }, keys);
  assert.ok(expired.filter(s => s.completion).every(s => s.completion!.status === 'configured'));
});
