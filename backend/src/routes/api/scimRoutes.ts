import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { checkRateLimit } from '../../services/auth/index.js';
import { requireStepUpMfaIfEnforced } from './middleware.js';
import {
  getScimSettings,
  updateScimSettings,
  rotateScimBearerToken,
  verifyScimAuthorizationHeader,
  scimErrorPayload,
  listScimUsers,
  getScimUserById,
  createScimUser,
  updateScimUserPutOrPatch,
  deleteScimUser,
  listScimGroups,
  getScimGroupById,
  createScimGroup,
  updateScimGroupPutOrPatch,
  deleteScimGroup
} from '../../services/auth/scim.js';
import { db } from '../../db/index.js';

function resolveScimBaseUrl(req: FastifyRequest): string {
  const proto = process.env.VITRINE_TRUST_PROXY === 'true'
    ? String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() || req.protocol || 'http'
    : req.protocol || 'http';
  const host = String(req.headers.host || 'localhost:8080').trim();
  return `${proto}://${host}/scim/v2`;
}

function sendScim(reply: FastifyReply, status: number, payload?: any) {
  if (status === 204) {
    return reply.status(204).send();
  }
  return reply.status(status).header('Content-Type', 'application/scim+json; charset=utf-8').send(payload);
}

function authenticateScimRequest(req: FastifyRequest, reply: FastifyReply): boolean {
  const rate = checkRateLimit(`scim-api:${req.ip}`, 240, 60_000);
  if (!rate.allowed) {
    sendScim(reply, 429, scimErrorPayload(429, 'SCIM rate limit exceeded.'));
    return false;
  }
  if (!verifyScimAuthorizationHeader(req.headers.authorization as string | undefined)) {
    sendScim(reply, 401, scimErrorPayload(401, 'Invalid or inactive SCIM bearer token.'));
    return false;
  }
  return true;
}

export function registerScimRoutes(server: FastifyInstance): void {
  if (!server.hasContentTypeParser('application/scim+json')) {
    server.addContentTypeParser('application/scim+json', { parseAs: 'string' }, (_req, payload, done) => {
      try {
        const body = typeof payload === 'string' && payload.trim() ? JSON.parse(payload) : {};
        done(null, body);
      } catch (err: any) {
        done(err, undefined);
      }
    });
  }

  // ============================================================================
  // Super-Admin SCIM Management Routes (/api/scim/* — gated by middleware.ts)
  // ============================================================================
  server.get('/api/scim/config', async () => {
    const groups = db
      .prepare(`
        SELECT g.id, g.display_name, g.external_id, g.updated_at,
               (SELECT COUNT(*) FROM scim_group_members m WHERE m.group_id = g.id) AS member_count
        FROM scim_groups g
        ORDER BY g.display_name ASC
      `)
      .all();
    return {
      success: true,
      config: getScimSettings(),
      groups
    };
  });

  server.put('/api/scim/config', async (request, reply) => {
    if (!request.auth) return reply.status(401).send({ error: 'Authentication required.' });
    if (!(await requireStepUpMfaIfEnforced(request, reply))) return;
    const body = (request.body || {}) as {
      enabled?: boolean;
      defaultRole?: string;
      defaultTenantId?: string | null;
    };
    try {
      const config = updateScimSettings(body, request.auth.user.username);
      return { success: true, config };
    } catch (err: any) {
      return reply.status(400).send({ error: err?.message || 'Invalid SCIM configuration.' });
    }
  });

  server.post('/api/scim/token/rotate', async (request, reply) => {
    if (!request.auth) return reply.status(401).send({ error: 'Authentication required.' });
    if (!(await requireStepUpMfaIfEnforced(request, reply))) return;
    const rotated = rotateScimBearerToken(request.auth.user.username);
    return {
      success: true,
      ...rotated,
      config: getScimSettings()
    };
  });

  // ============================================================================
  // RFC 7643 / 7644 SCIM 2.0 Provisioning Endpoints (/scim/v2/*)
  // ============================================================================
  server.get('/scim/v2/ServiceProviderConfig', async (request, reply) => {
    if (!authenticateScimRequest(request, reply)) return;
    return sendScim(reply, 200, {
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig'],
      patch: { supported: true },
      bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
      filter: { supported: true, maxResults: 200 },
      changePassword: { supported: false },
      sort: { supported: false },
      etag: { supported: false },
      authenticationSchemes: [
        {
          type: 'oauthbearertoken',
          name: 'OAuth Bearer Token',
          description: 'Bearer token issued in Vitrine RMM Settings -> SSO, PSA & SMTP (SCIM 2.0 Provisioning).',
          primary: true
        }
      ]
    });
  });

  server.get('/scim/v2/ResourceTypes', async (request, reply) => {
    if (!authenticateScimRequest(request, reply)) return;
    const baseUrl = resolveScimBaseUrl(request);
    return sendScim(reply, 200, {
      schemas: ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
      totalResults: 2,
      startIndex: 1,
      itemsPerPage: 2,
      Resources: [
        {
          schemas: ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'],
          id: 'User',
          name: 'User',
          endpoint: '/Users',
          schema: 'urn:ietf:params:scim:schemas:core:2.0:User',
          meta: { location: `${baseUrl}/ResourceTypes/User`, resourceType: 'ResourceType' }
        },
        {
          schemas: ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'],
          id: 'Group',
          name: 'Group',
          endpoint: '/Groups',
          schema: 'urn:ietf:params:scim:schemas:core:2.0:Group',
          meta: { location: `${baseUrl}/ResourceTypes/Group`, resourceType: 'ResourceType' }
        }
      ]
    });
  });

  server.get('/scim/v2/Schemas', async (request, reply) => {
    if (!authenticateScimRequest(request, reply)) return;
    return sendScim(reply, 200, {
      schemas: ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
      totalResults: 2,
      startIndex: 1,
      itemsPerPage: 2,
      Resources: [
        { id: 'urn:ietf:params:scim:schemas:core:2.0:User', name: 'User', description: 'User Account' },
        { id: 'urn:ietf:params:scim:schemas:core:2.0:Group', name: 'Group', description: 'Group' }
      ]
    });
  });

  server.get('/scim/v2/Users', async (request, reply) => {
    if (!authenticateScimRequest(request, reply)) return;
    const q = (request.query || {}) as { filter?: string; startIndex?: string; count?: string };
    const result = listScimUsers({
      filter: q.filter,
      startIndex: q.startIndex ? Number(q.startIndex) : undefined,
      count: q.count ? Number(q.count) : undefined,
      baseUrl: resolveScimBaseUrl(request)
    });
    return sendScim(reply, 200, result);
  });

  server.get('/scim/v2/Users/:id', async (request, reply) => {
    if (!authenticateScimRequest(request, reply)) return;
    const params = request.params as { id: string };
    const user = getScimUserById(params.id, resolveScimBaseUrl(request));
    if (!user) return sendScim(reply, 404, scimErrorPayload(404, 'User not found.'));
    return sendScim(reply, 200, user);
  });

  server.post('/scim/v2/Users', async (request, reply) => {
    if (!authenticateScimRequest(request, reply)) return;
    const res = createScimUser(request.body, resolveScimBaseUrl(request));
    return sendScim(reply, res.status, res.payload);
  });

  server.put('/scim/v2/Users/:id', async (request, reply) => {
    if (!authenticateScimRequest(request, reply)) return;
    const params = request.params as { id: string };
    const res = updateScimUserPutOrPatch(params.id, request.body, false, resolveScimBaseUrl(request));
    return sendScim(reply, res.status, res.payload);
  });

  server.patch('/scim/v2/Users/:id', async (request, reply) => {
    if (!authenticateScimRequest(request, reply)) return;
    const params = request.params as { id: string };
    const res = updateScimUserPutOrPatch(params.id, request.body, true, resolveScimBaseUrl(request));
    return sendScim(reply, res.status, res.payload);
  });

  server.delete('/scim/v2/Users/:id', async (request, reply) => {
    if (!authenticateScimRequest(request, reply)) return;
    const params = request.params as { id: string };
    const res = deleteScimUser(params.id);
    return sendScim(reply, res.status, res.payload);
  });

  server.get('/scim/v2/Groups', async (request, reply) => {
    if (!authenticateScimRequest(request, reply)) return;
    const q = (request.query || {}) as { filter?: string; startIndex?: string; count?: string };
    const result = listScimGroups({
      filter: q.filter,
      startIndex: q.startIndex ? Number(q.startIndex) : undefined,
      count: q.count ? Number(q.count) : undefined,
      baseUrl: resolveScimBaseUrl(request)
    });
    return sendScim(reply, 200, result);
  });

  server.get('/scim/v2/Groups/:id', async (request, reply) => {
    if (!authenticateScimRequest(request, reply)) return;
    const params = request.params as { id: string };
    const group = getScimGroupById(params.id, resolveScimBaseUrl(request));
    if (!group) return sendScim(reply, 404, scimErrorPayload(404, 'Group not found.'));
    return sendScim(reply, 200, group);
  });

  server.post('/scim/v2/Groups', async (request, reply) => {
    if (!authenticateScimRequest(request, reply)) return;
    const res = createScimGroup(request.body, resolveScimBaseUrl(request));
    return sendScim(reply, res.status, res.payload);
  });

  server.put('/scim/v2/Groups/:id', async (request, reply) => {
    if (!authenticateScimRequest(request, reply)) return;
    const params = request.params as { id: string };
    const res = updateScimGroupPutOrPatch(params.id, request.body, false, resolveScimBaseUrl(request));
    return sendScim(reply, res.status, res.payload);
  });

  server.patch('/scim/v2/Groups/:id', async (request, reply) => {
    if (!authenticateScimRequest(request, reply)) return;
    const params = request.params as { id: string };
    const res = updateScimGroupPutOrPatch(params.id, request.body, true, resolveScimBaseUrl(request));
    return sendScim(reply, res.status, res.payload);
  });

  server.delete('/scim/v2/Groups/:id', async (request, reply) => {
    if (!authenticateScimRequest(request, reply)) return;
    const params = request.params as { id: string };
    const res = deleteScimGroup(params.id);
    return sendScim(reply, res.status, res.payload);
  });
}
