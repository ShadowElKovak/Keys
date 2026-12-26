import { dbQuery } from './db.js';

export async function logAudit({ actor = null, action, details = null, ip = null }) {
  try {
    await dbQuery(
      'INSERT INTO audit_log (actor, action, details, ip_address) VALUES ($1, $2, $3::jsonb, $4)',
      [actor, action, details ? JSON.stringify(details) : null, ip],
    );
  } catch (err) {
    console.error('[audit] falha ao registrar evento:', err.message);
  }
}
