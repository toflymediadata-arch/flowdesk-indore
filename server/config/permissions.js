/**
 * Module permission model (backend is the source of truth; the frontend only
 * mirrors it via GET /api/modules/access).
 *
 * Defaults follow least privilege and are overridable per deployment with
 * comma-separated Flowdesk role lists:
 *
 *   ATTENDANCE_ACCESS_ROLES   who may use attendance as an employee      (default: every internal role)
 *   ATTENDANCE_ADMIN_ROLES    who may administer attendance              (default: admin)
 *   FINANCE_VIEW_ROLES        who may READ finance data                  (default: admin)
 *   FINANCE_WRITE_ROLES       who may create/edit/delete finance data    (default: admin)
 *   IDENTITY_ADMIN_ROLES      who may manage identity links              (default: admin)
 *
 * The `client` role can never be granted access to these modules.
 *
 * The `co_admin` role (admin-level in every other part of Flowdesk) is also
 * hard-excluded from Attendance, Revenue & Finance (accounts) and the identity
 * links that exist only for attendance. This exclusion is applied AFTER the env
 * lists are read, so no environment variable can grant it back.
 *
 * Variables are read at call time so tests / hot config changes behave.
 */
const { TEAM_ROLES } = require('../middleware/auth');

// Roles that can NEVER use these modules, whatever the environment says.
const NO_ATTENDANCE_ROLES = ['client', 'co_admin'];
const NO_FINANCE_ROLES = ['client', 'co_admin'];

const csv = (name, fallback, blocked = ['client']) => {
  const raw = process.env[name];
  const list = (!raw || !raw.trim())
    ? fallback
    : raw.split(',').map((s) => s.trim()).filter((r) => r && r !== 'client');
  return list.filter((r) => !blocked.includes(r));
};

const attendanceUseRoles = () => csv('ATTENDANCE_ACCESS_ROLES', TEAM_ROLES, NO_ATTENDANCE_ROLES);
const attendanceAdminRoles = () => csv('ATTENDANCE_ADMIN_ROLES', ['admin'], NO_ATTENDANCE_ROLES);
const financeWriteRoles = () => csv('FINANCE_WRITE_ROLES', ['admin'], NO_FINANCE_ROLES);
const financeViewRoles = () => Array.from(new Set([...csv('FINANCE_VIEW_ROLES', ['admin'], NO_FINANCE_ROLES), ...financeWriteRoles()]));
const identityAdminRoles = () => csv('IDENTITY_ADMIN_ROLES', ['admin'], NO_ATTENDANCE_ROLES);

const can = {
  attendanceUse: (role) => attendanceUseRoles().includes(role) || attendanceAdminRoles().includes(role),
  attendanceAdmin: (role) => attendanceAdminRoles().includes(role),
  financeView: (role) => financeViewRoles().includes(role),
  financeWrite: (role) => financeWriteRoles().includes(role),
  identityAdmin: (role) => identityAdminRoles().includes(role),
};

module.exports = { can, attendanceUseRoles, attendanceAdminRoles, financeViewRoles, financeWriteRoles, identityAdminRoles };
