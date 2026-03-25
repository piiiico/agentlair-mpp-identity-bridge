/**
 * AgentLair Identity Bridge for MPP
 *
 * This module provides:
 * 1. DID creation for AgentLair agents (did:web:agentlair.dev)
 * 2. Identity signing — agents sign MPP credentials with their Ed25519 key
 * 3. Identity verification — servers resolve DIDs and verify signatures
 * 4. Credential storage bridge — agents use Vault to store payment credentials
 */

import nacl from "tweetnacl";
import { encodeBase64, decodeBase64 } from "tweetnacl-util";

// ============================================================
// 1. DID Format: did:web:agentlair.dev:agents:<agent-id>
// ============================================================

export interface AgentIdentity {
  /** The agent's DID */
  did: string;
  /** Agent's email address (identity anchor) */
  email: string;
  /** Ed25519 public key (base64) */
  publicKey: string;
  /** Ed25519 secret key (base64) — stored in Vault */
  secretKey: string;
  /** Agent metadata */
  metadata: {
    name?: string;
    createdAt: string;
    /** How many verified payments this agent has made */
    paymentCount: number;
    /** Agent's reputation score (0-100) */
    reputationScore: number;
  };
}

export function createDID(agentId: string): string {
  return `did:web:agentlair.dev:agents:${agentId}`;
}

export function parseDID(did: string): { agentId: string } | null {
  const match = did.match(/^did:web:agentlair\.dev:agents:(.+)$/);
  if (!match) return null;
  return { agentId: match[1] };
}

// ============================================================
// 2. Agent Registration — generates Ed25519 keypair
// ============================================================

export function registerAgent(
  agentId: string,
  email: string,
  name?: string
): AgentIdentity {
  const keypair = nacl.sign.keyPair();

  return {
    did: createDID(agentId),
    email,
    publicKey: encodeBase64(keypair.publicKey),
    secretKey: encodeBase64(keypair.secretKey),
    metadata: {
      name,
      createdAt: new Date().toISOString(),
      paymentCount: 0,
      reputationScore: 50, // start neutral
    },
  };
}

// ============================================================
// 3. Identity Signing — sign MPP credential payloads
// ============================================================

export interface IdentityAttestation {
  /** The agent's DID */
  did: string;
  /** Timestamp of the attestation */
  timestamp: string;
  /** The challenge ID being attested to */
  challengeId: string;
  /** Ed25519 signature of `${did}|${timestamp}|${challengeId}` */
  signature: string;
  /** Agent's email for verification */
  email: string;
}

/**
 * Creates an identity attestation that gets attached to MPP credentials.
 * The agent signs: did|timestamp|challengeId with their Ed25519 key.
 */
export function createAttestation(
  agent: AgentIdentity,
  challengeId: string
): IdentityAttestation {
  const timestamp = new Date().toISOString();
  const message = `${agent.did}|${timestamp}|${challengeId}`;
  const messageBytes = new TextEncoder().encode(message);
  const secretKey = decodeBase64(agent.secretKey);
  const signature = nacl.sign.detached(messageBytes, secretKey);

  return {
    did: agent.did,
    timestamp,
    challengeId,
    signature: encodeBase64(signature),
    email: agent.email,
  };
}

// ============================================================
// 4. Identity Verification — server-side DID resolution
// ============================================================

/**
 * Simulates resolving an AgentLair DID to get the agent's public key.
 * In production, this would be an HTTP call to:
 *   GET https://agentlair.dev/.well-known/did.json (for did:web)
 *   or GET https://agentlair.dev/v1/agents/{agentId}/identity
 */
export interface DIDResolutionResult {
  did: string;
  publicKey: string;
  email: string;
  metadata: AgentIdentity["metadata"];
  /** Whether the agent's email is verified via SPF/DKIM/DMARC */
  emailVerified: boolean;
}

// In-memory registry for the prototype (production: AgentLair API)
const agentRegistry = new Map<string, AgentIdentity>();

export function registerInRegistry(agent: AgentIdentity) {
  agentRegistry.set(agent.did, agent);
}

export async function resolveDID(
  did: string
): Promise<DIDResolutionResult | null> {
  // Production: HTTP call to AgentLair API
  // Prototype: in-memory lookup
  const agent = agentRegistry.get(did);
  if (!agent) return null;

  return {
    did: agent.did,
    publicKey: agent.publicKey,
    email: agent.email,
    metadata: agent.metadata,
    emailVerified: true, // In production, checked via SPF/DKIM/DMARC
  };
}

/**
 * Verifies an identity attestation against the resolved DID.
 * Returns the agent's identity metadata if valid, null if invalid.
 */
export async function verifyAttestation(
  attestation: IdentityAttestation
): Promise<DIDResolutionResult | null> {
  // 1. Resolve the DID
  const resolution = await resolveDID(attestation.did);
  if (!resolution) return null;

  // 2. Verify the signature
  const message = `${attestation.did}|${attestation.timestamp}|${attestation.challengeId}`;
  const messageBytes = new TextEncoder().encode(message);
  const signatureBytes = decodeBase64(attestation.signature);
  const publicKeyBytes = decodeBase64(resolution.publicKey);

  const valid = nacl.sign.detached.verify(
    messageBytes,
    signatureBytes,
    publicKeyBytes
  );

  if (!valid) return null;

  // 3. Check timestamp freshness (within 5 minutes)
  const attestationTime = new Date(attestation.timestamp).getTime();
  const now = Date.now();
  if (Math.abs(now - attestationTime) > 5 * 60 * 1000) return null;

  return resolution;
}

// ============================================================
// 5. Vault Bridge — store/retrieve payment credentials
// ============================================================

export interface VaultEntry {
  key: string;
  value: string;
  metadata: Record<string, string>;
}

/**
 * Simulates storing a payment credential in AgentLair Vault.
 * In production: PUT https://agentlair.dev/v1/vault/{key}
 * The value would be E2E encrypted with the agent's encryption key.
 */
const vaultStore = new Map<string, VaultEntry>();

export function storeInVault(
  agentDid: string,
  credentialType: "wallet-key" | "spt" | "api-key",
  credentialId: string,
  value: string
): void {
  const key = `${agentDid}:${credentialType}:${credentialId}`;
  vaultStore.set(key, {
    key,
    value,
    metadata: {
      type: credentialType,
      storedAt: new Date().toISOString(),
      agent: agentDid,
    },
  });
}

export function retrieveFromVault(
  agentDid: string,
  credentialType: string,
  credentialId: string
): string | null {
  const key = `${agentDid}:${credentialType}:${credentialId}`;
  return vaultStore.get(key)?.value ?? null;
}
