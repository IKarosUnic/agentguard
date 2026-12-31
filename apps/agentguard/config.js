// Centralized runtime configuration for AgentGuard.
// Run `node scripts/set-peer-url.mjs <https-origin> --build` after deploying apps/demo-peer.

export const APP_VERSION = "0.1.0";
export const DEMO_PEER_ORIGIN = "https://agentguard-demo-peer.netlify.app";
export const DEMO_PEER_V1_URL = `${DEMO_PEER_ORIGIN}/v1/demo_peer_booking`;
export const DEMO_PEER_V2_URL = `${DEMO_PEER_ORIGIN}/v2/demo_peer_booking`;
export const DEMO_PEER_V1_BASE = `${DEMO_PEER_ORIGIN}/v1/`;
export const DEMO_PEER_V2_BASE = `${DEMO_PEER_ORIGIN}/v2/`;
