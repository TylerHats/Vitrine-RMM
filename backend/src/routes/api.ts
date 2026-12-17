import type { FastifyInstance } from 'fastify';
import rateLimit from '@fastify/rate-limit';
import { buildGlobalRateLimitOptions, claimRateLimitRegistration } from './api/rateLimiting.js';
import { registerParityRoutes } from './parityRoutes.js';
import { registerV3Routes } from './v3Routes.js';
import { registerGlobalAuthHook } from './api/middleware.js';
import { registerHealthAndEnrollRoutes } from './api/healthAndEnroll.js';
import { registerAuthRoutes } from './api/authRoutes.js';
import { registerSettingsAndUsersRoutes } from './api/settingsAndUsers.js';
import { registerDevicesAndRemoteRoutes } from './api/devicesAndRemote.js';
import { registerPoliciesAndPatchesRoutes } from './api/policiesAndPatches.js';
import { registerScriptsAndHealingRoutes } from './api/scriptsAndHealing.js';
import { registerIntegrationsAndInfraRoutes } from './api/integrationsAndInfra.js';
import { registerGuestAndInstallersRoutes } from './api/guestAndInstallers.js';
import { registerMeshAndBackupsRoutes } from './api/meshAndBackups.js';
import { registerApprovalRoutes } from './api/approvalsRoutes.js';
import { registerPasskeyRoutes } from './api/passkeyRoutes.js';
import { registerScimRoutes } from './api/scimRoutes.js';
import { registerComplianceAndJitRoutes } from './api/complianceAndJitRoutes.js';

export async function registerApiRoutes(server: FastifyInstance): Promise<void> {
  if (claimRateLimitRegistration(server)) {
    await server.register(rateLimit, buildGlobalRateLimitOptions());
  }

  // Attach the global auth, RBAC, MFA, module-gate, and CSRF hook directly on the root Fastify
  // instance (never wrapped inside server.register encapsulation) so parityRoutes and v3Routes
  // remain covered identically.
  registerGlobalAuthHook(server);

  registerHealthAndEnrollRoutes(server);
  registerAuthRoutes(server);
  registerSettingsAndUsersRoutes(server);
  registerDevicesAndRemoteRoutes(server);
  registerPoliciesAndPatchesRoutes(server);
  registerScriptsAndHealingRoutes(server);
  registerIntegrationsAndInfraRoutes(server);
  registerGuestAndInstallersRoutes(server);
  registerMeshAndBackupsRoutes(server);
  registerApprovalRoutes(server);
  registerPasskeyRoutes(server);
  registerScimRoutes(server);
  registerComplianceAndJitRoutes(server);

  // Register NinjaOne Feature Parity Routes & V3 Routes on the same unencapsulated instance
  await registerParityRoutes(server);
  await registerV3Routes(server);
}
