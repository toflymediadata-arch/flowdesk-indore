/**
 * co_admin role — permission rules.
 *
 * co_admin = admin everywhere EXCEPT Attendance and Revenue & Finance (accounts).
 * These tests are pure (no database, no HTTP server) so they run anywhere.
 */
process.env.JWT_ACCESS_SECRET = process.env.JWT_ACCESS_SECRET || 'test_access_secret_test_access_secret';
process.env.JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || 'test_refresh_secret_test_refresh_secret';

const test = require('node:test');
const assert = require('node:assert/strict');

const { can, attendanceUseRoles, attendanceAdminRoles, financeViewRoles, financeWriteRoles, identityAdminRoles } = require('../config/permissions');
const { authorize, isAdminRole, TEAM_ROLES, ADMIN_ROLES } = require('../middleware/auth');
const User = require('../models/User');

const ENV_KEYS = ['ATTENDANCE_ACCESS_ROLES', 'ATTENDANCE_ADMIN_ROLES', 'FINANCE_VIEW_ROLES', 'FINANCE_WRITE_ROLES', 'IDENTITY_ADMIN_ROLES'];
const withEnv = (vars, fn) => {
  const saved = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));
  Object.assign(process.env, vars);
  try { return fn(); } finally {
    for (const k of ENV_KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  }
};

// Runs an authorize(...) middleware for a role and reports the outcome.
const run = (mw, role) => {
  let status = null; let nexted = false;
  const res = { status(s) { status = s; return this; }, json() { return this; } };
  mw({ user: { role } }, res, () => { nexted = true; });
  return nexted ? 'allowed' : status;
};

test('co_admin is a valid User role with a label, and is an internal team role', () => {
  assert.ok(User.schema.path('role').enumValues.includes('co_admin'));
  assert.equal(User.roleLabel('co_admin'), 'Co-Admin');
  assert.ok(TEAM_ROLES.includes('co_admin'));
  assert.deepEqual(ADMIN_ROLES, ['admin', 'co_admin']);
  assert.equal(isAdminRole('admin'), true);
  assert.equal(isAdminRole('co_admin'), true);
  assert.equal(isAdminRole('manager'), false);
  assert.equal(isAdminRole('client'), false);
});

test('co_admin can NEVER use Attendance, Finance or identity links (defaults)', () => {
  for (const fn of ['attendanceUse', 'attendanceAdmin', 'financeView', 'financeWrite', 'identityAdmin']) {
    assert.equal(can[fn]('co_admin'), false, fn);
  }
});

test('no environment override can grant co_admin those modules', () => {
  withEnv({
    ATTENDANCE_ACCESS_ROLES: 'admin,co_admin,manager',
    ATTENDANCE_ADMIN_ROLES: 'admin,co_admin',
    FINANCE_VIEW_ROLES: 'admin,co_admin',
    FINANCE_WRITE_ROLES: 'admin,co_admin',
    IDENTITY_ADMIN_ROLES: 'admin,co_admin',
  }, () => {
    for (const fn of ['attendanceUse', 'attendanceAdmin', 'financeView', 'financeWrite', 'identityAdmin']) {
      assert.equal(can[fn]('co_admin'), false, fn);
    }
    for (const list of [attendanceUseRoles(), attendanceAdminRoles(), financeViewRoles(), financeWriteRoles(), identityAdminRoles()]) {
      assert.ok(!list.includes('co_admin'));
    }
    // ...while the configured roles still work
    assert.equal(can.attendanceAdmin('admin'), true);
    assert.equal(can.financeWrite('admin'), true);
    assert.equal(can.attendanceUse('manager'), true);
  });
});

test('existing roles keep exactly their previous module access', () => {
  assert.equal(can.attendanceUse('admin'), true);
  assert.equal(can.attendanceAdmin('admin'), true);
  assert.equal(can.financeView('admin'), true);
  assert.equal(can.financeWrite('admin'), true);
  assert.equal(can.identityAdmin('admin'), true);
  for (const r of TEAM_ROLES.filter((x) => x !== 'admin' && x !== 'co_admin')) {
    assert.equal(can.attendanceUse(r), true, r);        // every other internal role still uses attendance
    assert.equal(can.attendanceAdmin(r), false, r);
    assert.equal(can.financeView(r), false, r);
  }
  assert.equal(can.attendanceUse('client'), false);
});

test('authorize(): co_admin passes where admin passes, and "team" includes co_admin', () => {
  assert.equal(run(authorize('admin', 'co_admin'), 'co_admin'), 'allowed');
  assert.equal(run(authorize('admin', 'co_admin', 'manager', 'team'), 'co_admin'), 'allowed');
  assert.equal(run(authorize('team'), 'co_admin'), 'allowed');
  assert.equal(run(authorize('admin', 'co_admin'), 'manager'), 403);
  assert.equal(run(authorize('admin', 'co_admin'), 'client'), 403);
});

test('attendance endpoints in routes/users.js reject co_admin but still allow admin & manager', () => {
  const router = require('../routes/users');
  const find = (path) => router.stack.find((l) => l.route && l.route.path === path && l.route.methods.get);
  for (const path of ['/attendance-today', '/:id/attendance']) {
    const layer = find(path);
    assert.ok(layer, path);
    const guard = layer.route.stack[1].handle; // protect, authorize(...), handler
    assert.equal(run(guard, 'co_admin'), 403, `${path} co_admin`);
    assert.equal(run(guard, 'admin'), 'allowed', `${path} admin`);
    assert.equal(run(guard, 'manager'), 'allowed', `${path} manager`);
  }
});

test('admin-level routes in routes/users.js accept co_admin', () => {
  const router = require('../routes/users');
  const post = router.stack.find((l) => l.route && l.route.path === '/' && l.route.methods.post);
  assert.equal(run(post.route.stack[1].handle, 'co_admin'), 'allowed');
  assert.equal(run(post.route.stack[1].handle, 'manager'), 403);
});
