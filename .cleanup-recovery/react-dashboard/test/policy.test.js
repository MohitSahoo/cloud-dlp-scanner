import test from 'node:test';
import assert from 'node:assert/strict';
import { checkPolicy, customPattern, seeds } from '../src/policy.js';
import { matches } from '../src/preview.js';

test('default policy accepts intact built-ins and rejects a changed validator', () => {
  checkPolicy(seeds);
  assert.throws(() => checkPolicy([{...seeds[0], validator: 'format'}]));
});
test('checksums reject look-alike cards and Aadhaar numbers', () => {
  assert.deepEqual(matches(seeds, '4111 1111 1111 1111'), ['Payment card · 1']);
  assert.deepEqual(matches(seeds, '4111 1111 1111 1112'), []);
  assert.deepEqual(matches(seeds, '2345 6789 0124'), ['Aadhaar · 1']);
  assert.deepEqual(matches(seeds, '2345 6789 0125'), []);
});
test('custom rule survives serialization and removal clears coverage', () => {
  const rule = {id:'custom-'+crypto.randomUUID(), name:'Employee ID', pattern:'EMP-[0-9]{6}', validator:'format'};
  const rules = JSON.parse(JSON.stringify([...seeds, rule]));
  checkPolicy(rules);
  assert.deepEqual(matches(rules, 'EMP-123456'), ['Employee ID · 1']);
  assert.deepEqual(matches(rules.filter(r => r.id !== rule.id), 'EMP-123456'), []);
});
test('rejects invalid, empty and zero-width patterns and duplicate IDs', () => {
  for (const pattern of ['[', '', '[0-9]*', '(test)+']) assert.throws(() => customPattern(pattern));
  assert.throws(() => checkPolicy([...seeds, seeds[0]]));
});
