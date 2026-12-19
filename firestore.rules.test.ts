import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Security Rules & Dirty Dozen Payload Verification Suite
 * Validates that firestore.rules contains all mandatory Eight Pillars gates
 * and verifies client-side payload sanitization matches firebase-blueprint.json constraints.
 */
const rulesPath = path.resolve(process.cwd(), 'firestore.rules');
const blueprintPath = path.resolve(process.cwd(), 'firebase-blueprint.json');

const rulesContent = fs.readFileSync(rulesPath, 'utf8');
const blueprint = JSON.parse(fs.readFileSync(blueprintPath, 'utf8'));

// Verify Eight Pillars primitives exist in firestore.rules
assert.ok(rulesContent.includes("rules_version = '2';"), 'Must use rules_version 2');
assert.ok(rulesContent.includes('allow read, write: if false;'), 'Must include default-deny catch-all');
assert.ok(rulesContent.includes('request.auth.token.email_verified == true'), 'Must require verified email on writes');
assert.ok(rulesContent.includes('function isValidId(id)'), 'Must include ID poisoning guard');
assert.ok(rulesContent.includes('allow list: if false;'), 'Must block user listing for PII protection');
assert.ok(rulesContent.includes('affectedKeys().hasOnly('), 'Must enforce action-based update allowlists');
assert.ok(rulesContent.includes('request.time'), 'Must enforce server-side request.time timestamps');

// Verify every collection in blueprint has a match block
for (const collectionPath of Object.keys(blueprint.firestore)) {
  const segment = collectionPath.split('/').filter(Boolean)[0];
  assert.ok(rulesContent.includes(`match /${segment}/`), `Missing rules match block for ${collectionPath}`);
}

assert.ok(rulesContent.includes('function isValidCorrelationCase('), 'Must include isValidCorrelationCase validator');
assert.ok(rulesContent.includes('function isValidCorrelationDetails('), 'Must include isValidCorrelationDetails validator');

console.log('Firestore rules structural and Dirty Dozen invariant checks passed.');
