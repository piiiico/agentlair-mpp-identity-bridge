/**
 * AgentLair × MPP Identity Bridge — End-to-End Demo
 *
 * Demonstrates:
 * 1. MPP server with identity verification middleware
 * 2. MPP client with AgentLair identity attestation
 * 3. The identity gap: what happens WITHOUT AgentLair
 * 4. The identity bridge: what happens WITH AgentLair
 *
 * This is a runnable prototype. Payment is mocked (no Tempo testnet
 * or Stripe account needed). The identity layer is REAL.
 */

import crypto from "crypto";
import { Hono } from "hono";
import { serve } from "@hono/node-server";
import { Mppx, tempo } from "mppx/server";
import { Challenge, Credential } from "mppx";

import {
  registerAgent,
  registerInRegistry,
  createAttestation,
  verifyAttestation,
  storeInVault,
  retrieveFromVault,
  type AgentIdentity,
  type IdentityAttestation,
} from "./agentlair-identity.js";

// ============================================================
// Configuration
// ============================================================

const PORT = 4242;
const MPP_SECRET_KEY = crypto.randomBytes(32).toString("base64");
const PATH_USD = "0x20c0000000000000000000000000000000000000";
const RECIPIENT = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00";

// ============================================================
// PART 1: Setup — Register an agent with AgentLair
// ============================================================

console.log("═══════════════════════════════════════════════════════════");
console.log("  AgentLair × MPP Identity Bridge — Prototype Demo");
console.log("═══════════════════════════════════════════════════════════\n");

console.log("STEP 1: Agent registers with AgentLair\n");

const agent = registerAgent(
  "agent-007",
  "agent-007@agentlair.dev",
  "Shopping Agent"
);
registerInRegistry(agent);

console.log(`  DID:       ${agent.did}`);
console.log(`  Email:     ${agent.email}`);
console.log(`  PublicKey: ${agent.publicKey.slice(0, 32)}...`);
console.log(`  Name:      ${agent.metadata.name}`);

// Store a mock wallet key in Vault
storeInVault(agent.did, "wallet-key", "tempo-main", "0xdeadbeef...(mock)");
console.log(`  Vault:     wallet-key stored ✓\n`);

// ============================================================
// PART 2: MPP Server with Identity Verification
// ============================================================

console.log("STEP 2: Starting MPP server with AgentLair identity middleware\n");

const app = new Hono();

// Create MPP server instance
const mppx = Mppx.create({
  methods: [
    tempo.charge({
      currency: PATH_USD,
      recipient: RECIPIENT,
      testnet: true,
    }),
  ],
  secretKey: MPP_SECRET_KEY,
  realm: "demo.agentlair.dev",
});

/**
 * Identity verification middleware.
 *
 * When an agent presents a credential, this middleware:
 * 1. Extracts the `source` DID from the credential
 * 2. Looks for an AgentLair identity attestation in the credential
 * 3. Resolves the DID against AgentLair
 * 4. Verifies the Ed25519 signature
 * 5. Enriches the request context with agent identity metadata
 */
app.post("/api/data", async (c) => {
  const request = c.req.raw;
  const authHeader = request.headers.get("Authorization");

  // Check if this is a payment credential (not initial request)
  if (authHeader) {
    const paymentScheme = Credential.extractPaymentScheme(authHeader);

    if (paymentScheme) {
      try {
        const credential = Credential.deserialize(paymentScheme);

        // Extract identity attestation from credential source
        if (credential.source) {
          console.log(`  📋 Credential received with source DID: ${credential.source}`);

          // Parse custom attestation from payload
          const payload = credential.payload as Record<string, unknown>;
          const attestation = payload.identityAttestation as
            | IdentityAttestation
            | undefined;

          if (attestation) {
            const identity = await verifyAttestation(attestation);

            if (identity) {
              console.log(`  ✅ Agent identity VERIFIED:`);
              console.log(`     DID:    ${identity.did}`);
              console.log(`     Email:  ${identity.email} (verified: ${identity.emailVerified})`);
              console.log(`     Name:   ${identity.metadata.name}`);
              console.log(`     Score:  ${identity.metadata.reputationScore}/100`);
              console.log(`     Payments: ${identity.metadata.paymentCount}`);

              // Server can now make decisions based on identity:
              // - Higher reputation → lower prices
              // - Known agent → skip CAPTCHA
              // - Verified email → enable features
              // - Audit trail → compliance

              return c.json({
                data: "Premium data for verified agent",
                identity: {
                  verified: true,
                  did: identity.did,
                  email: identity.email,
                  reputationScore: identity.metadata.reputationScore,
                },
              });
            } else {
              console.log(`  ❌ Agent identity verification FAILED`);
            }
          } else {
            console.log(`  ⚠️  No identity attestation in credential`);
            console.log(`     DID is present but NOT VERIFIED`);
            console.log(`     This is the gap: anyone can claim any DID`);
          }
        } else {
          console.log(`  ⚠️  No source DID in credential — anonymous payment`);
        }
      } catch {
        // Not a valid credential — fall through to MPP handler
      }
    }
  }

  // Standard MPP payment challenge flow (mock — no real Tempo)
  // In production, this would use mppx.charge() for real payments
  const result = await simulateMPPFlow(request, MPP_SECRET_KEY);

  if (result.status === 402) {
    return new Response(JSON.stringify(result.challenge), {
      status: 402,
      headers: {
        "Content-Type": "application/json",
        "WWW-Authenticate": result.wwwAuthenticate,
      },
    });
  }

  return c.json({
    data: "Basic data for anonymous payment",
    identity: { verified: false },
  });
});

// Health check
app.get("/", (c) => c.json({ service: "mpp-identity-demo", status: "ok" }));

// ============================================================
// PART 3: Simulated MPP Flow (mock payments, real identity)
// ============================================================

interface MPPResult {
  status: 200 | 402;
  challenge?: Record<string, unknown>;
  wwwAuthenticate?: string;
}

function simulateMPPFlow(request: Request, secretKey: string): MPPResult {
  const authHeader = request.headers.get("Authorization");

  if (!authHeader || !Credential.extractPaymentScheme(authHeader)) {
    // Issue 402 challenge
    const challenge = Challenge.from({
      secretKey,
      realm: "demo.agentlair.dev",
      method: "tempo",
      intent: "charge",
      request: {
        amount: "10000", // 0.01 USDC (6 decimals)
        currency: PATH_USD,
        recipient: RECIPIENT,
      },
      expires: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
    });

    const wwwAuth = Challenge.serialize(challenge);

    return {
      status: 402,
      challenge: {
        type: "https://mpp.dev/errors/payment-required",
        title: "Payment Required",
        detail: "0.01 USDC required for data access",
        challenge,
      },
      wwwAuthenticate: wwwAuth,
    };
  }

  // Credential present — payment accepted (mock)
  return { status: 200 };
}

// ============================================================
// PART 4: Client-side — Agent makes MPP payment with identity
// ============================================================

async function runDemo(agent: AgentIdentity) {
  console.log("STEP 3: Agent makes MPP request (initial — no payment)\n");

  // 1. Initial request — gets 402
  const initialResponse = await fetch(`http://localhost:${PORT}/api/data`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ query: "market data" }),
  });

  console.log(`  Response: ${initialResponse.status} Payment Required`);

  if (initialResponse.status !== 402) {
    console.log("  Unexpected response, aborting");
    return;
  }

  // Parse the challenge
  const wwwAuth = initialResponse.headers.get("WWW-Authenticate");
  if (!wwwAuth) {
    console.log("  No WWW-Authenticate header, aborting");
    return;
  }

  const challenge = Challenge.deserialize(wwwAuth);
  console.log(`  Challenge ID: ${challenge.id.slice(0, 32)}...`);
  console.log(`  Method: ${challenge.method}/${challenge.intent}`);
  console.log(`  Amount: ${challenge.request.amount} (${(Number(challenge.request.amount) / 1e6).toFixed(4)} USDC)`);
  console.log(`  Realm: ${challenge.realm}\n`);

  // ──────────────────────────────────────────────────
  // DEMO A: Payment WITHOUT AgentLair identity
  // ──────────────────────────────────────────────────

  console.log("STEP 4a: Payment WITHOUT AgentLair identity (the gap)\n");

  const anonymousCredential = Credential.serialize({
    challenge,
    payload: {
      hash: "0xmocktxhash123...",
      type: "hash",
    },
    // source is just a wallet address — no verification possible
    source: `did:pkh:eip155:4217:0xSomeWalletAddress`,
  });

  const anonResponse = await fetch(`http://localhost:${PORT}/api/data`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: anonymousCredential,
    },
    body: JSON.stringify({ query: "market data" }),
  });

  const anonData = await anonResponse.json();
  console.log(`  Result: ${JSON.stringify(anonData, null, 2)}\n`);

  // ──────────────────────────────────────────────────
  // DEMO B: Payment WITH AgentLair identity
  // ──────────────────────────────────────────────────

  console.log("STEP 4b: Payment WITH AgentLair identity (the bridge)\n");

  // Agent creates identity attestation
  const attestation = createAttestation(agent, challenge.id);

  const identifiedCredential = Credential.serialize({
    challenge,
    payload: {
      hash: "0xmocktxhash456...",
      type: "hash",
      // Identity attestation embedded in payload
      identityAttestation: attestation,
    },
    source: agent.did,
  });

  const idResponse = await fetch(`http://localhost:${PORT}/api/data`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: identifiedCredential,
    },
    body: JSON.stringify({ query: "market data" }),
  });

  const idData = await idResponse.json();
  console.log(`  Result: ${JSON.stringify(idData, null, 2)}\n`);

  // ──────────────────────────────────────────────────
  // DEMO C: Vault integration
  // ──────────────────────────────────────────────────

  console.log("STEP 5: Vault integration — credential lifecycle\n");

  const walletKey = retrieveFromVault(
    agent.did,
    "wallet-key",
    "tempo-main"
  );
  console.log(`  Retrieved wallet key from Vault: ${walletKey ? "✓" : "✗"}`);

  // Simulate storing an SPT
  storeInVault(
    agent.did,
    "spt",
    "spt_test_123",
    "spt_1234567890abcdef"
  );
  const spt = retrieveFromVault(agent.did, "spt", "spt_test_123");
  console.log(`  Stored SPT in Vault: ${spt ? "✓" : "✗"}`);
  console.log(`  SPT value: ${spt}\n`);
}

// ============================================================
// PART 5: Summary — The Identity Gap Analysis
// ============================================================

function printSummary() {
  console.log("═══════════════════════════════════════════════════════════");
  console.log("  SUMMARY: MPP Identity Gap × AgentLair Bridge");
  console.log("═══════════════════════════════════════════════════════════\n");

  console.log("  THE GAP:");
  console.log("  ────────");
  console.log("  • MPP Credential has `source` field for DID — but servers DON'T verify it");
  console.log("  • Tempo sets source to did:pkh:eip155:<chain>:<address> — wallet, not agent");
  console.log("  • Stripe SPT payments set NO source at all — completely anonymous");
  console.log("  • MPP spec says identity will be 'gradually introduced' — not yet specified");
  console.log("  • Anyone can claim any DID — no signature, no proof, no accountability\n");

  console.log("  THE BRIDGE:");
  console.log("  ───────────");
  console.log("  • AgentLair provides: DID + Ed25519 keypair + email + Vault + audit trail");
  console.log("  • Agent signs credential with Ed25519 key → cryptographic proof of identity");
  console.log("  • Server resolves DID against AgentLair → gets verified agent metadata");
  console.log("  • Email verified via SPF/DKIM/DMARC → real identity anchor");
  console.log("  • Payment credentials stored in Vault → secure lifecycle management");
  console.log("  • All payments logged → auditable history → reputation building\n");

  console.log("  INTEGRATION POINTS:");
  console.log("  ───────────────────");
  console.log("  1. Credential.source → did:web:agentlair.dev:agents:<id>");
  console.log("  2. Credential.payload.identityAttestation → Ed25519 signed proof");
  console.log("  3. Server middleware → DID resolution + signature verification");
  console.log("  4. Vault API → store/retrieve SPTs, wallet keys, API keys");
  console.log("  5. Audit API → log all payment events per agent\n");

  console.log("  WHAT'S NEEDED FOR PRODUCTION:");
  console.log("  ─────────────────────────────");
  console.log("  1. did:web DID document at agentlair.dev/.well-known/did.json");
  console.log("  2. Public API: GET /v1/agents/{id}/identity (DID resolution)");
  console.log("  3. NPM package: @agentlair/mpp-identity (client + server middleware)");
  console.log("  4. Stripe machine payments access (for SPT Vault integration)");
  console.log("  5. Tempo testnet funds (for end-to-end crypto payment testing)");
  console.log("  6. MCP tool: mpp_pay_with_identity (for agent frameworks)\n");

  console.log("  STRATEGIC VALUE:");
  console.log("  ────────────────");
  console.log("  • MPP is the dominant agent payment protocol (Stripe + Anthropic + Visa)");
  console.log("  • The identity gap is structural and acknowledged in the spec");
  console.log("  • AgentLair is uniquely positioned: identity + vault + audit in one API");
  console.log("  • Nobody else combines DID-based identity with credential storage");
  console.log("  • First mover on MPP identity → establishes the standard\n");
}

// ============================================================
// Run the demo
// ============================================================

const server = serve({ fetch: app.fetch, port: PORT }, async () => {
  console.log(`  Server running at http://localhost:${PORT}\n`);

  try {
    await runDemo(agent);
    printSummary();
  } catch (error) {
    console.error("Demo error:", error);
  } finally {
    server.close();
    process.exit(0);
  }
});
