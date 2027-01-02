import { extractCredential, fingerprintCredential } from './credentials.js';
import { proxyRequest, resolveOrigin } from './origin.js';
import { matchRoute, validateProfile } from './profile.js';
import { checkRateLimit } from './rate-limit.js';
import { wasRecognized } from './recognition.js';
import { createFirstUseValidator } from './first-use.js';
import { enforceRequestContract } from './request-contract.js';
import {
  authorizeEdge,
  GATE_PATH,
  gateRedirect,
  handleBrowserGate,
  renewBrowserCookie,
} from './edge-auth.js';
import { effectiveRequestContract } from './request-contract-profile.js';

function deny(status, message) {
  return new Response(message, {
    status,
    headers: {
      'Cache-Control': 'no-store',
      'Content-Type': 'text/plain; charset=utf-8',
    },
  });
}

function rateLimitFailure(decision) {
  if (decision === 'limited') {
    return deny(429, 'Too many authentication attempts');
  }

  if (decision !== 'allowed') {
    return deny(503, 'Authentication rate limiter unavailable');
  }

  return null;
}

function isWebSocketRequest(request) {
  return request.headers.get('Upgrade')?.trim().toLowerCase() === 'websocket';
}

/**
 * A transparent gate, not an identity provider:
 *
 * 1. Allow only explicit public and auth lifecycle routes without a credential.
 * 2. For protected routes, recognize known credential fingerprints.
 * 3. Validate unknown credentials with the origin before forwarding.
 * 4. Leave all real authentication and resource authorization to the origin.
 */
export function createGateway(profileDefinition, { fetchUpstream = fetch } = {}) {
  const profile = validateProfile(structuredClone(profileDefinition));
  const validateFirstUse = createFirstUseValidator(profile, fetchUpstream);
  const contracts = new Map(
    profile.schemaVersion === 2
      ? profile.routes.map((route) => [route, effectiveRequestContract(route.request)])
      : [],
  );

  return async function handleRequest(request, environment) {
    try {
      const origin = resolveOrigin(environment, profile);
      const publicUrl = new URL(request.url);
      const hostname = publicUrl.hostname.toLowerCase();

      if (hostname !== profile.hostname) {
        return deny(421, 'Unknown hostname');
      }

      // Never return application tokens or session cookies over plaintext ingress.
      if (publicUrl.protocol !== 'https:') {
        return deny(400, 'HTTPS required');
      }

      if (
        ['X-HTTP-Method-Override', 'X-Method-Override', 'X-HTTP-Method'].some((name) =>
          request.headers.has(name),
        ) ||
        new URL(request.url).searchParams.has('_method')
      ) {
        return deny(400, 'Method overrides are unsupported');
      }

      const upgrade = request.headers.get('Upgrade');
      const isWebSocket = isWebSocketRequest(request);

      if (upgrade && !isWebSocket) {
        return deny(400, 'Unsupported protocol upgrade');
      }

      if (isWebSocket && request.method !== 'GET') {
        return deny(400, 'WebSocket upgrades require GET');
      }

      if (profile.edgeAuth) {
        // Reserve the gateway namespace and never pass gate parameters to the app.
        if (publicUrl.searchParams.has('__gate'))
          return deny(400, 'Use /__gate with a fragment ticket');
        if (publicUrl.pathname === GATE_PATH || publicUrl.pathname.startsWith(GATE_PATH + '/')) {
          if (isWebSocket) return deny(400, 'Invalid gateway upgrade');
          if (request.method === 'POST') {
            const failure = rateLimitFailure(
              await checkRateLimit(request, environment, profile, 'AUTH_FLOW_LIMITER'),
            );
            if (failure) return failure;
          }
          return handleBrowserGate(request, profile, environment);
        }
        const outer = await authorizeEdge(request, profile, environment);
        if (outer === 'unavailable') return deny(503, 'Edge authentication unavailable');
        if (outer === 'valid') {
          // Edge-authorized requests do not use application-specific parsers or validators.
          const cookie = await renewBrowserCookie(request, profile, environment);
          return proxyRequest(request, environment, origin, fetchUpstream, cookie);
        }
        if (outer === 'invalid') {
          // An invalid supplied credential never downgrades to native compatibility.
          const failure = rateLimitFailure(
            await checkRateLimit(request, environment, profile, 'AUTH_FLOW_LIMITER'),
          );
          if (failure) return failure;
          if (
            profile.edgeAuth.browser &&
            !request.headers.has('X-CF-Gateway-Key') &&
            request.method === 'GET' &&
            !isWebSocket &&
            request.headers.get('Accept')?.includes('text/html')
          )
            return gateRedirect(request);
          return deny(401, 'Invalid gateway credential');
        }
        if (
          profile.edgeAuth.browser &&
          request.method === 'GET' &&
          !isWebSocket &&
          request.headers.get('Accept')?.includes('text/html')
        )
          return gateRedirect(request);
        if (!profile.edgeAuth.native) return deny(401, 'Gateway authentication required');
      }

      const strict = profile.credentialPolicy !== undefined;
      const extracted = strict ? extractCredential(request, profile) : null;
      if (extracted?.error) return deny(401, 'Invalid or conflicting credential');

      const route = matchRoute(profile, request);
      const isPublicRoute =
        (route.access === 'public' || route.access === 'auth_flow') &&
        (!profile.edgeAuth || route.native === true);

      // Public HTML/assets must not accidentally grant public WebSocket access.
      if (isPublicRoute && !isWebSocket) {
        if (
          route.nativeCredential &&
          (extracted ?? extractCredential(request, profile))?.scheme?.id !== route.nativeCredential
        )
          return deny(401, 'Native flow credential required');
        const contract = contracts.get(route);
        if (contract) {
          const validation = await enforceRequestContract(request, contract);
          if (validation.status) return deny(validation.status, validation.message);
          request = validation.request;
        }
        if (route.rateLimit === true) {
          const decision = await checkRateLimit(request, environment, profile, 'AUTH_FLOW_LIMITER');

          const failure = rateLimitFailure(decision);
          if (failure) {
            return failure;
          }
        }

        return proxyRequest(request, environment, origin, fetchUpstream);
      }

      const credential = strict ? extracted : extractCredential(request, profile);

      if (
        !credential ||
        credential.error ||
        (profile.edgeAuth && ['cookie', 'cookie-pair'].includes(credential.scheme.type))
      ) {
        const response = deny(401, 'Authentication required');
        if (profile.credentials.some((scheme) => scheme.type === 'basic'))
          response.headers.set('WWW-Authenticate', 'Basic realm="Application"');
        return response;
      }

      const fingerprint = await fingerprintCredential(credential, profile, environment.HMAC_SECRET);

      const recognized = await wasRecognized(environment.RECOGNIZED, fingerprint);

      if (!recognized) {
        const validation = await validateFirstUse(
          credential,
          fingerprint,
          request,
          environment,
          origin,
        );

        if (validation === 'limited' || validation === 'limiter_unavailable') {
          return rateLimitFailure(validation);
        }

        if (validation === 'invalid') {
          return deny(401, 'Invalid credential');
        }

        if (validation !== 'valid') {
          return deny(503, 'Credential validator unavailable');
        }
      }

      return proxyRequest(request, environment, origin, fetchUpstream);
    } catch {
      // A Worker exception must never fall back to sending the request to origin.
      return deny(503, 'Gateway unavailable');
    }
  };
}
