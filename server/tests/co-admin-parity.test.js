/**
 * co_admin must be IDENTICAL to admin on every route guard, except the
 * Attendance endpoints in routes/users.js (which co_admin must NOT reach).
 * Pure test: no database, no HTTP server.
 */
process.env.JWT_ACCESS_SECRET = process.env.JWT_ACCESS_SECRET || 'test_access_secret_test_access_secret';
process.env.JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || 'test_refresh_secret_test_refresh_secret';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

// Record the role list of every authorize(...) guard created while loading routes.
const auth = require('../middleware/auth');
const realAuthorize = auth.authorize;
const guards = [];
let currentFile = '';
auth.authorize = (...roles) => {
  const expanded = roles.flatMap((r) => (r === 'team' ? auth.TEAM_ROLES : [r]));
  guards.push({ file: currentFile, roles: expanded });
  return realAuthorize(...roles);
};

const routesDir = path.join(__dirname, '..', 'routes');
for (const f of fs.readdirSync(routesDir).filter((x) => x.endsWith('.js'))) {
  currentFile = f;
  try { require(path.join(routesDir, f)); } catch (e) { /* a router needing unavailable deps is skipped */ }
}

test('every authorize() that admits admin also admits co_admin (except attendance routes)', () => {
  assert.ok(guards.length > 50, `expected many guards, saw ${guards.length}`);
  const offenders = guards.filter((g) => g.roles.includes('admin') && !g.roles.includes('co_admin'));
  // The only allowed difference: the two attendance endpoints in users.js (admin + manager only).
  const unexpected = offenders.filter((g) => !(g.file === 'users.js' && g.roles.join() === 'admin,manager'));
  assert.deepEqual(unexpected, []);
});

test('no route file still compares a role to the literal "admin" (must use isAdminRole)', () => {
  const dirs = ['routes', 'services', 'utils'].map((d) => path.join(__dirname, '..', d));
  const bad = [];
  for (const d of dirs) {
    for (const f of fs.readdirSync(d).filter((x) => x.endsWith('.js'))) {
      const src = fs.readFileSync(path.join(d, f), 'utf8');
      src.split('\n').forEach((line, i) => {
        if (f !== 'users.js' && /role\s*(===|!==)\s*'admin'/.test(line) && !/co_admin/.test(line)) bad.push(`${f}:${i + 1}`);
      });
    }
  }
  assert.deepEqual(bad, []);
});
