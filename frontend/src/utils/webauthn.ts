/**
 * Zero-dependency browser WebAuthn / FIDO2 helpers compatible with @simplewebauthn/server v13.
 */

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    Boolean(navigator.credentials?.create) &&
    Boolean(navigator.credentials?.get)
  );
}

export function base64UrlToUint8Array(base64url: string): Uint8Array {
  const padded = base64url.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((base64url.length + 3) % 4);
  const raw = window.atob(padded);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i += 1) {
    bytes[i] = raw.charCodeAt(i);
  }
  return bytes;
}

export function bufferSourceToBase64Url(buf: ArrayBuffer | ArrayBufferView | null | undefined): string {
  if (!buf) return '';
  const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

interface ServerDescriptorJson {
  id: string;
  type: PublicKeyCredentialType;
  transports?: AuthenticatorTransport[];
}

export interface PasskeyRegistrationOptionsJson {
  rp: PublicKeyCredentialRpEntity;
  user: {
    id: string;
    name: string;
    displayName: string;
  };
  challenge: string;
  pubKeyCredParams: PublicKeyCredentialParameters[];
  timeout?: number;
  excludeCredentials?: ServerDescriptorJson[];
  authenticatorSelection?: AuthenticatorSelectionCriteria;
  attestation?: AttestationConveyancePreference;
}

export interface PasskeyAuthenticationOptionsJson {
  challenge: string;
  timeout?: number;
  rpId?: string;
  allowCredentials?: ServerDescriptorJson[];
  userVerification?: UserVerificationRequirement;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

export async function registerPasskeyInBrowser(options: PasskeyRegistrationOptionsJson): Promise<Record<string, unknown>> {
  if (!isWebAuthnSupported()) {
    throw new Error('Passkeys (WebAuthn) are not supported by this browser.');
  }

  const publicKey: PublicKeyCredentialCreationOptions = {
    rp: options.rp,
    user: {
      id: toArrayBuffer(base64UrlToUint8Array(options.user.id)),
      name: options.user.name,
      displayName: options.user.displayName
    },
    challenge: toArrayBuffer(base64UrlToUint8Array(options.challenge)),
    pubKeyCredParams: options.pubKeyCredParams,
    timeout: options.timeout,
    excludeCredentials: (options.excludeCredentials || []).map((c) => ({
      id: toArrayBuffer(base64UrlToUint8Array(c.id)),
      type: c.type || 'public-key',
      transports: c.transports
    })),
    authenticatorSelection: options.authenticatorSelection,
    attestation: options.attestation
  };

  const credential = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
  if (!credential) {
    throw new Error('Passkey registration was cancelled or timed out.');
  }

  const response = credential.response as AuthenticatorAttestationResponse;
  const transports =
    typeof response.getTransports === 'function' ? response.getTransports() : undefined;

  return {
    id: credential.id,
    rawId: bufferSourceToBase64Url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: (credential as PublicKeyCredential & { authenticatorAttachment?: string }).authenticatorAttachment ?? undefined,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: {
      clientDataJSON: bufferSourceToBase64Url(response.clientDataJSON),
      attestationObject: bufferSourceToBase64Url(response.attestationObject),
      transports
    }
  };
}

export async function authenticatePasskeyInBrowser(
  options: PasskeyAuthenticationOptionsJson
): Promise<Record<string, unknown>> {
  if (!isWebAuthnSupported()) {
    throw new Error('Passkeys (WebAuthn) are not supported by this browser.');
  }

  const publicKey: PublicKeyCredentialRequestOptions = {
    challenge: toArrayBuffer(base64UrlToUint8Array(options.challenge)),
    timeout: options.timeout,
    rpId: options.rpId,
    userVerification: options.userVerification,
    allowCredentials: options.allowCredentials?.map((c) => ({
      id: toArrayBuffer(base64UrlToUint8Array(c.id)),
      type: c.type || 'public-key',
      transports: c.transports
    }))
  };

  const credential = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
  if (!credential) {
    throw new Error('Passkey authentication was cancelled or timed out.');
  }

  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: credential.id,
    rawId: bufferSourceToBase64Url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: (credential as PublicKeyCredential & { authenticatorAttachment?: string }).authenticatorAttachment ?? undefined,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: {
      clientDataJSON: bufferSourceToBase64Url(response.clientDataJSON),
      authenticatorData: bufferSourceToBase64Url(response.authenticatorData),
      signature: bufferSourceToBase64Url(response.signature),
      userHandle: response.userHandle ? bufferSourceToBase64Url(response.userHandle) : undefined
    }
  };
}
