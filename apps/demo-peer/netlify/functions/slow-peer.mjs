/**
 * Netlify Function v2: /v2/slow-peer
 *
 * Intentionally delayed public JSON endpoint so visitors and AgentGuard Shield
 * can test real-network timeouts and `unknownOutcome: true` (zero automatic retries).
 */

export default async function handler(req) {
  const url = new URL(req.url);
  const rawMs = Number(url.searchParams.get('ms') || '1500');
  const delayedMs = Number.isFinite(rawMs) ? Math.max(200, Math.min(4000, Math.round(rawMs))) : 1500;

  await new Promise((resolve) => setTimeout(resolve, delayedMs));

  return new Response(
    JSON.stringify({
      ok: true,
      delayedMs,
      note: 'Simulated slow peer for AgentGuard timeout and unknownOutcome testing.',
    }),
    {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
      },
    }
  );
}
