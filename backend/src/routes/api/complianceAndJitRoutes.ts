import type { FastifyInstance } from 'fastify';
import { getAllowedTenantIds } from '../../services/auth/index.js';
import { ensureDeviceTenantAccess, requireStepUpMfaIfEnforced } from './middleware.js';
import {
  dispatchCisAuditForDevice,
  dispatchCisAuditForFleet,
  getDeviceCisSummary,
  getFleetCisSummary
} from '../../services/compliance/cisBenchmarks.js';
import {
  listDeviceJitGrants,
  registerJitApprovalExecutor,
  requestJitElevation,
  revokeJitElevationGrant
} from '../../services/compliance/jitElevation.js';

export function registerComplianceAndJitRoutes(server: FastifyInstance): void {
  registerJitApprovalExecutor();

  // Fleet-wide CIS Level 1 compliance summary
  server.get('/api/compliance/cis/summary', async (request, reply) => {
    const query = (request.query || {}) as { tenant_id?: string };
    const allowedTenants = getAllowedTenantIds(request.auth?.user);
    if (allowedTenants !== null && allowedTenants.length === 0) {
      return reply.status(403).send({ error: 'Forbidden for requested tenant' });
    }
    if (query.tenant_id && query.tenant_id !== 'all' && allowedTenants !== null && !allowedTenants.includes(query.tenant_id)) {
      return reply.status(403).send({ error: 'Forbidden for requested tenant' });
    }
    return {
      success: true,
      ...getFleetCisSummary(query.tenant_id, allowedTenants)
    };
  });

  // Trigger CIS L1 scan across active fleet (or single client)
  server.post('/api/compliance/cis/scan-fleet', async (request, reply) => {
    if (!request.auth) return reply.status(401).send({ error: 'Authentication required.' });
    const body = (request.body || {}) as { tenant_id?: string };
    try {
      const result = dispatchCisAuditForFleet(request.auth.user, body.tenant_id);
      return { success: true, ...result };
    } catch (err: any) {
      return reply.status(403).send({ error: err?.message || 'Unable to trigger fleet CIS scan.' });
    }
  });

  // Per-device CIS Level 1 results
  server.get('/api/devices/:id/cis', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed) return;
    return {
      success: true,
      ...getDeviceCisSummary(id)
    };
  });

  // Trigger CIS Level 1 scan on a device
  server.post('/api/devices/:id/cis/scan', async (request, reply) => {
    if (!request.auth) return reply.status(401).send({ error: 'Authentication required.' });
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed) return;
    try {
      const res = dispatchCisAuditForDevice(id, request.auth.user.username);
      return { success: true, ...res };
    } catch (err: any) {
      return reply.status(400).send({ error: err?.message || 'Unable to dispatch CIS benchmark scan.' });
    }
  });

  // Per-device JIT Admin Elevation history & active grants
  server.get('/api/devices/:id/jit-elevation', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed) return;
    return {
      success: true,
      grants: listDeviceJitGrants(id)
    };
  });

  // Request time-boxed JIT Admin Elevation on an endpoint
  server.post('/api/devices/:id/jit-elevation', async (request, reply) => {
    if (!request.auth) return reply.status(401).send({ error: 'Authentication required.' });
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed) return;
    if (!requireStepUpMfaIfEnforced(request, reply, id)) {
      return reply;
    }

    const body = (request.body || {}) as {
      targetUsername?: string;
      durationMinutes?: number;
      reason?: string;
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };

    const res = requestJitElevation({
      deviceId: id,
      targetUsername: body.targetUsername || '',
      durationMinutes: body.durationMinutes,
      reason: body.reason || '',
      actorUser: request.auth.user,
      mfaVerified: Boolean(request.auth.mfaVerified),
      approvalRequestId: body.approvalRequestId,
      soloSuperAdminBreakGlass: body.soloSuperAdminBreakGlass
    });

    if (res.approvalRequired) {
      return reply.status(202).send({
        approvalRequired: true,
        approvalRequest: res.approvalRequest,
        message: res.message
      });
    }
    if (res.error) {
      return reply.status(res.status || 400).send({ error: res.error });
    }
    return reply.status(201).send(res);
  });

  // Revoke an active or pending JIT Admin Elevation grant immediately
  server.post('/api/devices/:id/jit-elevation/:grantId/revoke', async (request, reply) => {
    if (!request.auth) return reply.status(401).send({ error: 'Authentication required.' });
    const { id, grantId } = request.params as { id: string; grantId: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed) return;
    if (!requireStepUpMfaIfEnforced(request, reply, id)) {
      return reply;
    }

    const body = (request.body || {}) as { reason?: string };
    const res = revokeJitElevationGrant(grantId, request.auth.user.username, body.reason || 'Manual revocation', id);
    if (res.error) {
      return reply.status(res.status || 400).send({ error: res.error });
    }
    return res;
  });
}
