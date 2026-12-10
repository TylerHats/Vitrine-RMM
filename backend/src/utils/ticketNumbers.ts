import { db } from '../db/index.js';

/**
 * Next local ticket number for a prefix, e.g. TKT-1001, TKT-1002, ...
 * Sequential (by the highest number already used with that prefix) instead of random, so numbers
 * don't collide and read in order. Manual tickets use TKT, alert-created tickets use INC.
 */
export function nextLocalTicketNumber(prefix: 'TKT' | 'INC'): string {
  const row = db
    .prepare(
      `SELECT MAX(CAST(SUBSTR(ticket_number, ?) AS INTEGER)) AS n
         FROM psa_tickets
        WHERE ticket_number LIKE ? AND SUBSTR(ticket_number, ?) GLOB '[0-9]*'`
    )
    .get(prefix.length + 2, `${prefix}-%`, prefix.length + 2) as { n: number | null } | undefined;
  const next = Math.max(1000, Number(row?.n || 0)) + 1;
  return `${prefix}-${next}`;
}
