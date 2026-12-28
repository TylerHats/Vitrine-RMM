import fs from 'fs';
import path from 'path';
import PDFDocument from 'pdfkit';
import crypto from 'crypto';
import { db, BRANDING_DIR_PATH, APP_VERSION } from '../../db/index.js';
import { sendAlertEmailUsingStoredSettings } from '../smtp/index.js';
import { parseUtcSqlTimestampMs, formatUtcSqlTimestamp } from '../../utils/time.js';

export interface QbrScopeData {
  tenantId: string;
  tenantName: string;
  quarter: string;
  reportDate: string;
  totalDevices: number;
  onlineDevices: number;
  availabilityPct: number;
  patchCompliancePct: number;
  encryptionPct: number;
  edrPct: number;
  healthScore: number;
  cisCompliancePct: number | null;
  cisScannedDevices: number;
  quarantinedCount: number;
  remediationCount: number;
  ticketCount: number;
  warrantyExpiringCount: number;
  topEndpoints: Array<{
    hostname: string;
    os_version: string;
    status: string;
    cpu_usage: number;
    pending_reboot: number;
    missing_patches: number;
    warranty_expiration: string;
  }>;
}

export function gatherQbrScopeData(tenantId?: string | null, allowedTenants: string[] | null = null): QbrScopeData {
  let scopedIds: string[] | null = null;
  if (allowedTenants !== null) {
    if (allowedTenants.length === 0) {
      scopedIds = ['__NONE__'];
    } else if (tenantId && tenantId !== 'all') {
      if (!allowedTenants.includes(tenantId)) {
        throw new Error('Forbidden: Requested client tenant is outside your access scope.');
      }
      scopedIds = [tenantId];
    } else {
      scopedIds = allowedTenants;
    }
  } else if (tenantId && tenantId !== 'all') {
    scopedIds = [tenantId];
  }

  const activeWhere =
    scopedIds && scopedIds.length > 0
      ? `WHERE COALESCE(lifecycle_state, 'active') = 'active' AND tenant_id IN (${scopedIds.map(() => '?').join(',')})`
      : "WHERE COALESCE(lifecycle_state, 'active') = 'active'";
  const params = scopedIds && scopedIds.length > 0 ? scopedIds : [];

  const totalDevices = (db.prepare(`SELECT COUNT(*) as c FROM devices ${activeWhere}`).get(...params) as any)?.c || 0;
  const onlineDevices =
    (db.prepare(`SELECT COUNT(*) as c FROM devices ${activeWhere} AND status = 'online'`).get(...params) as any)?.c || 0;
  const encCount =
    (
      db
        .prepare(
          `SELECT COUNT(*) as c FROM devices ${activeWhere} AND (bitlocker_status LIKE 'Encrypted%' OR bitlocker_status LIKE 'LUKS%' OR bitlocker_status LIKE 'FileVault%')`
        )
        .get(...params) as any
    )?.c || 0;
  const edrCount =
    (
      db
        .prepare(
          `SELECT COUNT(*) as c FROM devices ${activeWhere} AND (LOWER(edr_status) LIKE 'active%' OR LOWER(edr_status) IN ('healthy', 'protected', 'running'))`
        )
        .get(...params) as any
    )?.c || 0;
  const quarantinedCount =
    (db.prepare(`SELECT COUNT(*) as c FROM devices ${activeWhere} AND quarantined = 1`).get(...params) as any)?.c || 0;

  const patchWhere =
    scopedIds && scopedIds.length > 0
      ? `WHERE COALESCE(d.lifecycle_state, 'active') = 'active' AND d.tenant_id IN (${scopedIds.map(() => '?').join(',')})`
      : "WHERE COALESCE(d.lifecycle_state, 'active') = 'active'";
  const installedPatches =
    (
      db
        .prepare(
          `SELECT COUNT(*) as c FROM patches p JOIN devices d ON p.device_id = d.id ${patchWhere} AND p.status = 'Installed'`
        )
        .get(...params) as any
    )?.c || 0;
  const totalPatches =
    (db.prepare(`SELECT COUNT(*) as c FROM patches p JOIN devices d ON p.device_id = d.id ${patchWhere}`).get(...params) as any)?.c || 0;

  const now = new Date();
  const quarterStartDate = new Date(Date.UTC(now.getUTCFullYear(), Math.floor(now.getUTCMonth() / 3) * 3, 1, 0, 0, 0));
  const quarterStartSql = formatUtcSqlTimestamp(quarterStartDate);

  const remediationCount =
    scopedIds && scopedIds.length > 0
      ? (
          db
            .prepare(
              `SELECT COUNT(*) as c
               FROM remediation_logs r
               JOIN devices d ON r.device_id = d.id
               WHERE COALESCE(d.lifecycle_state, 'active') = 'active'
                 AND d.tenant_id IN (${scopedIds.map(() => '?').join(',')})
                 AND datetime(r.executed_at) >= datetime(?)`
            )
            .get(...scopedIds, quarterStartSql) as any
        )?.c || 0
      : (
          db
            .prepare(
              `SELECT COUNT(*) as c
               FROM remediation_logs r
               JOIN devices d ON r.device_id = d.id
               WHERE COALESCE(d.lifecycle_state, 'active') = 'active'
                 AND datetime(r.executed_at) >= datetime(?)`
            )
            .get(quarterStartSql) as any
        )?.c || 0;

  const ticketCount =
    scopedIds && scopedIds.length > 0
      ? (
          db
            .prepare(
              `SELECT COUNT(DISTINCT p.id) as c
               FROM psa_tickets p
               LEFT JOIN devices d ON p.device_id = d.id
               LEFT JOIN tenants t ON LOWER(p.client_name) = LOWER(t.name)
               WHERE COALESCE(d.tenant_id, t.id) IN (${scopedIds.map(() => '?').join(',')})
                 AND (d.id IS NULL OR COALESCE(d.lifecycle_state, 'active') = 'active')
                 AND datetime(p.created_at) >= datetime(?)`
            )
            .get(...scopedIds, quarterStartSql) as any
        )?.c || 0
      : (
          db
            .prepare(
              `SELECT COUNT(*) as c
               FROM psa_tickets p
               LEFT JOIN devices d ON p.device_id = d.id
               WHERE (d.id IS NULL OR COALESCE(d.lifecycle_state, 'active') = 'active')
                 AND datetime(p.created_at) >= datetime(?)`
            )
            .get(quarterStartSql) as any
        )?.c || 0;

  const dActiveWhere =
    scopedIds && scopedIds.length > 0
      ? `WHERE COALESCE(d.lifecycle_state, 'active') = 'active' AND d.tenant_id IN (${scopedIds.map(() => '?').join(',')})`
      : "WHERE COALESCE(d.lifecycle_state, 'active') = 'active'";
  const devs = db
    .prepare(
      `SELECT d.id, d.hostname, d.os_version, d.status, d.cpu_usage, d.pending_reboot, d.warranty_expiration,
              (SELECT COUNT(*) FROM patches p WHERE p.device_id = d.id AND p.status != 'Installed') as missing_patches
       FROM devices d
       ${dActiveWhere}
       ORDER BY missing_patches DESC, d.pending_reboot DESC, d.cpu_usage DESC
       LIMIT 18`
    )
    .all(...params) as any[];

  const soonCutoff = new Date(Date.now() + 90 * 86400 * 1000).toISOString().slice(0, 10);
  const warrantyExpiringCount =
    (
      db
        .prepare(
          `SELECT COUNT(*) as c FROM devices ${activeWhere} AND ((warranty_status IN ('Expired', 'Expiring Soon')) OR (warranty_expiration IS NOT NULL AND warranty_expiration != '' AND warranty_expiration <= ?))`
        )
        .get(...params, soonCutoff) as any
    )?.c || 0;

  const availPct = totalDevices > 0 ? Math.round((onlineDevices / totalDevices) * 100) : 100;
  const patchPct = totalPatches > 0 ? Math.round((installedPatches / totalPatches) * 100) : 100;
  const encPct = totalDevices > 0 ? Math.round((encCount / totalDevices) * 100) : 100;
  const edrPct = totalDevices > 0 ? Math.round((edrCount / totalDevices) * 100) : 100;
  const cisRows = db
    .prepare(`SELECT cis_score_pct FROM devices ${activeWhere} AND cis_score_pct IS NOT NULL`)
    .all(...params) as Array<{ cis_score_pct: number }>;
  const cisScannedDevices = cisRows.length;
  const cisCompliancePct =
    cisScannedDevices > 0
      ? Number((cisRows.reduce((acc, r) => acc + Number(r.cis_score_pct || 0), 0) / cisScannedDevices).toFixed(1))
      : null;
  const healthScore = Math.round(availPct * 0.3 + patchPct * 0.25 + encPct * 0.25 + edrPct * 0.2);

  let tenantName = 'All Managed Clients';
  if (scopedIds && scopedIds.length === 1) {
    const t = db.prepare('SELECT name FROM tenants WHERE id = ?').get(scopedIds[0]) as { name?: string } | undefined;
    tenantName = t?.name || scopedIds[0];
  } else if (scopedIds && scopedIds.length > 1) {
    tenantName = 'Scoped Managed Clients';
  }

  const qtr = `Q${Math.floor(now.getUTCMonth() / 3) + 1} ${now.getUTCFullYear()}`;
  return {
    tenantId: tenantId || 'all',
    tenantName,
    quarter: qtr,
    reportDate: now.toISOString().slice(0, 10),
    totalDevices,
    onlineDevices,
    availabilityPct: availPct,
    patchCompliancePct: patchPct,
    encryptionPct: encPct,
    edrPct,
    healthScore,
    cisCompliancePct,
    cisScannedDevices,
    quarantinedCount,
    remediationCount,
    ticketCount,
    warrantyExpiringCount,
    topEndpoints: devs.map((d) => ({
      hostname: String(d.hostname || ''),
      os_version: String(d.os_version || '').slice(0, 32),
      status: String(d.status || 'offline'),
      cpu_usage: Number(d.cpu_usage || 0),
      pending_reboot: Number(d.pending_reboot || 0),
      missing_patches: Number(d.missing_patches || 0),
      warranty_expiration: String(d.warranty_expiration || 'Unknown')
    }))
  };
}

export async function generateQbrPdfBuffer(params: {
  tenantId?: string | null;
  allowedTenants?: string[] | null;
}): Promise<{ buffer: Buffer; data: QbrScopeData; filename: string }> {
  const data = gatherQbrScopeData(params.tenantId, params.allowedTenants ?? null);
  const settings = (db.prepare('SELECT brand_name, brand_logo_url FROM settings WHERE id = 1').get() || {}) as {
    brand_name?: string;
    brand_logo_url?: string;
  };
  const brandName = (settings.brand_name || 'Vitrine RMM').trim();

  const buffer = await new Promise<Buffer>((resolve, reject) => {
    const doc = new PDFDocument({ size: 'LETTER', margin: 46, bufferPages: true });
    const chunks: Buffer[] = [];
    doc.on('data', (c: Buffer) => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    // Header Banner
    doc.rect(0, 0, doc.page.width, 84).fill('#0f172a');
    let logoLoaded = false;
    const rawLogoUrl = String(settings.brand_logo_url || '').trim();
    let candidateLogo = path.join(BRANDING_DIR_PATH, 'logo.png');
    if (rawLogoUrl.startsWith('/branding/')) {
      const customPath = path.resolve(BRANDING_DIR_PATH, path.basename(rawLogoUrl.split('?')[0]));
      if (customPath.startsWith(path.resolve(BRANDING_DIR_PATH) + path.sep) && fs.existsSync(customPath)) {
        candidateLogo = customPath;
      }
    }
    if (rawLogoUrl.startsWith('data:image/png;base64,') || rawLogoUrl.startsWith('data:image/jpeg;base64,')) {
      try {
        const b64 = rawLogoUrl.slice(rawLogoUrl.indexOf(',') + 1);
        doc.image(Buffer.from(b64, 'base64'), 44, 18, { fit: [46, 46] });
        logoLoaded = true;
      } catch {}
    } else if (fs.existsSync(candidateLogo)) {
      try {
        doc.image(candidateLogo, 44, 18, { fit: [46, 46] });
        logoLoaded = true;
      } catch {}
    }

    const titleX = logoLoaded ? 102 : 46;
    doc.fillColor('#38bdf8').font('Helvetica-Bold').fontSize(17).text(brandName, titleX, 20);
    doc.fillColor('#f8fafc').font('Helvetica-Bold').fontSize(12).text('Quarterly Executive Business Review (QBR)', titleX, 42);
    doc
      .fillColor('#94a3b8')
      .font('Helvetica')
      .fontSize(9.5)
      .text(`${data.quarter}  |  Generated: ${data.reportDate}`, doc.page.width - 230, 32, { width: 184, align: 'right' });

    doc.y = 104;
    doc.fillColor('#0f172a').font('Helvetica-Bold').fontSize(13).text(`Client Organization Scope: ${data.tenantName}`);
    doc
      .fillColor('#475569')
      .font('Helvetica')
      .fontSize(9.5)
      .text(`Active Managed Endpoints: ${data.totalDevices} (${data.onlineDevices} currently online, ${data.quarantinedCount} isolated)`);

    doc.moveDown(0.8);

    // KPI Grid Cards
    const startY = doc.y;
    const cards = [
      { label: 'FLEET HEALTH INDEX', val: `${data.healthScore} / 100`, col: '#0284c7' },
      { label: 'AVAILABILITY', val: `${data.availabilityPct}%`, col: '#059669' },
      { label: 'PATCH COMPLIANCE', val: `${data.patchCompliancePct}%`, col: '#0284c7' },
      { label: 'DISK ENCRYPTION', val: `${data.encryptionPct}%`, col: '#059669' },
      { label: 'EDR COVERAGE', val: `${data.edrPct}%`, col: '#7c3aed' },
      { label: 'REMEDIATIONS / TICKETS', val: `${data.remediationCount} / ${data.ticketCount}`, col: '#d97706' }
    ];
    const cardW = (doc.page.width - 92 - 20) / 3;
    cards.forEach((c, i) => {
      const colIdx = i % 3;
      const rowIdx = Math.floor(i / 3);
      const x = 46 + colIdx * (cardW + 10);
      const y = startY + rowIdx * 62;
      doc.roundedRect(x, y, cardW, 54, 6).fillAndStroke('#f8fafc', '#cbd5e1');
      doc.fillColor('#64748b').font('Helvetica-Bold').fontSize(7.5).text(c.label, x + 10, y + 10, { width: cardW - 20 });
      doc.fillColor(c.col).font('Helvetica-Bold').fontSize(15).text(c.val, x + 10, y + 25, { width: cardW - 20 });
    });

    doc.y = startY + 138;
    doc.fillColor('#0f172a').font('Helvetica-Bold').fontSize(11).text('Executive Posture Summary');
    doc.moveDown(0.25);
    doc
      .fillColor('#334155')
      .font('Helvetica')
      .fontSize(9.5)
      .text(
        `During ${data.quarter}, ${data.tenantName} maintained a composite health index of ${data.healthScore}/100 across ${data.totalDevices} endpoint(s), achieving ${data.patchCompliancePct}% patch compliance, ${data.encryptionPct}% disk encryption coverage with vaulted escrow, and ${data.edrPct}% active EDR/AV protection.${data.cisCompliancePct !== null ? ` CIS Level 1 baseline posture averaged ${data.cisCompliancePct}% across ${data.cisScannedDevices} audited endpoint(s).` : ''} ${data.remediationCount} automated self-healing remediation run(s) executed and ${data.warrantyExpiringCount} asset(s) have warranty expiration within 90 days.`,
        { lineGap: 3 }
      );

    doc.moveDown(1);
    doc.fillColor('#0f172a').font('Helvetica-Bold').fontSize(11).text('Endpoint Attention & Compliance Matrix');
    doc.moveDown(0.35);

    const colX = [46, 175, 315, 370, 425, 488];
    const drawTableHeader = (y: number): number => {
      doc.rect(46, y, doc.page.width - 92, 20).fill('#e2e8f0');
      doc.fillColor('#0f172a').font('Helvetica-Bold').fontSize(8);
      doc.text('Hostname', colX[0] + 6, y + 6);
      doc.text('Operating System', colX[1], y + 6);
      doc.text('Status', colX[2], y + 6);
      doc.text('Missing Patches', colX[3], y + 6);
      doc.text('Reboot', colX[4], y + 6);
      doc.text('Warranty', colX[5], y + 6);
      return y + 22;
    };

    let rowY = drawTableHeader(doc.y);
    if (data.topEndpoints.length === 0) {
      doc.fillColor('#64748b').font('Helvetica').fontSize(9).text('No active endpoints found in this scope.', 52, rowY + 6);
    } else {
      for (const ep of data.topEndpoints) {
        if (rowY > doc.page.height - 80) {
          doc.addPage();
          rowY = drawTableHeader(50);
        }
        doc.fillColor('#1e293b').font('Helvetica-Bold').fontSize(8).text(ep.hostname.slice(0, 22), colX[0] + 6, rowY + 4);
        doc.fillColor('#475569').font('Helvetica').fontSize(8).text(ep.os_version.slice(0, 24), colX[1], rowY + 4);
        doc.fillColor(ep.status === 'online' ? '#059669' : '#64748b').text(ep.status, colX[2], rowY + 4);
        doc.fillColor(ep.missing_patches > 0 ? '#d97706' : '#059669').text(String(ep.missing_patches), colX[3], rowY + 4);
        doc.fillColor(ep.pending_reboot ? '#dc2626' : '#475569').text(ep.pending_reboot ? 'Pending' : 'OK', colX[4], rowY + 4);
        doc.fillColor('#475569').text(ep.warranty_expiration.slice(0, 12), colX[5], rowY + 4);
        rowY += 18;
        doc.moveTo(46, rowY).lineTo(doc.page.width - 46, rowY).strokeColor('#e2e8f0').lineWidth(0.5).stroke();
      }
    }

    // Add clean branding-only footer (strictly zero copyright notices)
    const range = doc.bufferedPageRange();
    for (let i = range.start; i < range.start + range.count; i++) {
      doc.switchToPage(i);
      doc
        .fillColor('#64748b')
        .font('Helvetica')
        .fontSize(8)
        .text(`${brandName} v${APP_VERSION} • Executive Security & Fleet Report • Page ${i + 1} of ${range.count}`, 46, doc.page.height - 34, {
          width: doc.page.width - 92,
          align: 'center'
        });
    }

    doc.end();
  });

  const safeSlug = data.tenantName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'fleet';
  return {
    buffer,
    data,
    filename: `vitrine-qbr-${safeSlug}-${data.reportDate}.pdf`
  };
}

export async function dispatchScheduledQbrReportsIfDue(): Promise<{ sentCount: number }> {
  const schedules = db.prepare('SELECT * FROM qbr_schedules WHERE enabled = 1').all() as any[];
  let sentCount = 0;
  const now = Date.now();
  for (const sched of schedules) {
    const parsedLastMs = sched.last_sent_at ? parseUtcSqlTimestampMs(sched.last_sent_at) : 0;
    const lastMs = Number.isNaN(parsedLastMs) ? 0 : parsedLastMs;
    const minIntervalDays = sched.frequency === 'weekly' ? 7 : sched.frequency === 'quarterly' ? 89 : 29;
    if (lastMs && now - lastMs < minIntervalDays * 86400_000) continue;
    const recipients = String(sched.recipients_csv || '')
      .split(/[;,]/)
      .map((s) => s.trim())
      .filter((s) => s.includes('@'));
    if (recipients.length === 0) continue;

    try {
      const settingsRow = (db.prepare('SELECT brand_name FROM settings WHERE id = 1').get() as { brand_name?: string } | undefined) || {};
      const brandLabel = String(settingsRow.brand_name || 'Vitrine RMM').trim() || 'Vitrine RMM';
      const { buffer, data, filename } = await generateQbrPdfBuffer({ tenantId: sched.tenant_id || 'all' });
      const res = await sendAlertEmailUsingStoredSettings({
        explicitRecipients: recipients,
        subject: `${brandLabel} QBR Report: ${data.tenantName} (${data.quarter})`,
        headline: `Executive Business Review — ${data.tenantName} (${data.quarter})`,
        bodyContent: `Attached is the Executive QBR PDF report for ${data.tenantName} (${data.quarter}).\nHealth Index: ${data.healthScore}/100\nPatch Compliance: ${data.patchCompliancePct}%\nDisk Encryption: ${data.encryptionPct}%`,
        severity: 'Info',
        attachments: [{ filename, content: buffer, contentType: 'application/pdf' }]
      });
      if (res?.dispatched) {
        db.prepare('UPDATE qbr_schedules SET last_sent_at = CURRENT_TIMESTAMP WHERE id = ?').run(sched.id);
        sentCount++;
      }
    } catch {}
  }
  return { sentCount };
}

export function upsertQbrSchedule(params: {
  id?: string | null;
  tenantId?: string | null;
  recipientsCsv: string;
  frequency?: string;
  enabled?: boolean;
}) {
  const cleanRec = String(params.recipientsCsv || '').trim();
  if (!cleanRec) throw new Error('At least one recipient email is required.');
  const freq = ['weekly', 'monthly', 'quarterly'].includes(String(params.frequency || ''))
    ? String(params.frequency)
    : 'monthly';
  const targetTenant = params.tenantId || 'all';
  const enabledFlag = params.enabled === false ? 0 : 1;

  const existingId = params.id ? String(params.id).trim() : '';
  if (existingId) {
    const existing = db.prepare('SELECT id FROM qbr_schedules WHERE id = ?').get(existingId) as { id: string } | undefined;
    if (!existing) {
      throw new Error('QBR schedule not found.');
    }
    db.prepare(`
      UPDATE qbr_schedules
      SET tenant_id = ?, recipients_csv = ?, frequency = ?, enabled = ?
      WHERE id = ?
    `).run(targetTenant, cleanRec, freq, enabledFlag, existingId);
    return db.prepare('SELECT * FROM qbr_schedules WHERE id = ?').get(existingId);
  }

  const id = `qbrs-${crypto.randomUUID().slice(0, 8)}`;
  db.prepare(`
    INSERT INTO qbr_schedules (id, tenant_id, recipients_csv, frequency, enabled)
    VALUES (?, ?, ?, ?, ?)
  `).run(id, targetTenant, cleanRec, freq, enabledFlag);
  return db.prepare('SELECT * FROM qbr_schedules WHERE id = ?').get(id);
}
