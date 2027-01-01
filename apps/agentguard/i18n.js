// Plain-language EN/ES strings and human-friendly verdict translator for Simple & Technical Views.
// Zero dependencies, zero DOM mutations, pure ES module.

export const LANG_STORAGE_KEY = 'agentguard.lang.v1';

/**
 * Resolves the initial UI language.
 * Fresh visitors with empty localStorage ALWAYS see English ('en').
 * Never sniffs navigator.language so English remains the deterministic default.
 *
 * @param {Storage | { getItem?: (k: string) => string | null } | null | undefined} storage
 * @returns {'en' | 'es'}
 */
export function resolveInitialLanguage(storage) {
  try {
    const saved = storage?.getItem?.(LANG_STORAGE_KEY);
    return saved === 'es' ? 'es' : 'en';
  } catch {
    return 'en';
  }
}

export const STRINGS = {
  en: {
    // Header & toggles
    brandSubtitle: 'Check if any AI-ready website is safe before you trust it.',
    modeSimple: 'Simple',
    modeTech: 'Technical',
    auditSelf: 'Audit Self',
    jumpAssistant: 'Chat',

    // Simple View
    heroTitle: 'Is this AI website safe to use?',
    heroSubtitle: 'Paste a website link or try a sample below. We explain what we find in plain language, no security degree required.',
    urlPlaceholder: 'Paste a website URL, e.g. https://agentguard-demo-peer.netlify.app/v1/',
    checkBtn: 'Check Site',
    checkPeersToggle: 'Check linked peers (2-hop)',
    chipSelf: 'Check this site',
    chipSafe: 'Try a safe site',
    chipTampered: 'Try a tampered site',
    chipReplay: 'Test 8 safety shields',
    chipRedirectTrap: 'Test Live 302 Redirect Trap',
    chipSlowPeer: 'Test Live Slow Peer Timeout',
    chipFolder: 'Check local folder',
    openTechBtn: 'Inspect Technical Details (5 Tabs)',
    copyShare: 'Copy Share Link',
    copied: 'Copied!',
    safeBadge: 'Safe to use',
    cautionBadge: 'Use with caution',
    dangerBadge: 'Do not trust yet',
    idleBadge: 'Ready to check',
    idleHeadline: 'Pick a quick test above or paste any public HTTPS website link.',
    replayLabel: 'Safety shields passed',
    peerChainTitle: 'Linked Partners (2-hop Supply Chain)',
    peerClean: 'Clean',
    peerRisky: 'Risk detected',
    redirectTrapTitle: 'Cross-origin redirect trap caught',
    liveTimeoutPrefix: 'Live slow peer timeout',
    liveTimeoutCancelled: 'cancelled at',

    // Technical Entry Bar
    entryFolderLabel: '1. Load Local Folder (no CORS, zero upload)',
    dropZoneText: 'Or drag & drop files here',
    entryUrlLabel: '2. Audit Public HTTPS URL',
    auditBtn: 'Audit',
    togglePasteBtn: 'Paste JSON fallback',
    auditPasteBtn: 'Audit Pasted JSON',
    pasteManifestPlaceholder: 'Paste agent-manifest.json',
    pasteNetworkPlaceholder: 'Paste *.network.json (optional)',
    entryDemoLabel: '3. Live Cross-Origin Demo Peer',
    demoV1Btn: 'Demo Peer: v1 Clean',
    demoV2Btn: 'Demo Peer: v2 Drifted',

    // KPI Strip
    kpiScoreLabel: 'Score / Grade',
    kpiCriticalLabel: 'Critical',
    kpiHighLabel: 'High',
    kpiMediumLabel: 'Medium',
    kpiLowLabel: 'Low',
    kpiPinLabel: 'Pin Status',
    kpiReceiptsLabel: 'Receipts',
    unchecked: 'Unchecked',

    // Tabs
    tabFindings: 'Findings & Fixes',
    tabGraph: 'Agent Graph',
    tabPin: 'Pin & Drift Diff',
    tabSandbox: 'Shield Sandbox',
    tabHardening: 'Hardening Pack',

    // Findings & Peer Chain
    filterSeverityLabel: 'Severity:',
    filterBasisLabel: 'Basis:',
    filterAll: 'All',
    sevCritical: 'Critical',
    sevHigh: 'High',
    sevMedium: 'Medium',
    sevLow: 'Low',
    sevInfo: 'Info',
    targetPrefix: 'Target:',
    locationPrefix: 'Location:',
    evidencePrefix: 'Evidence:',
    fixPrefix: 'Fix:',
    copyFixBtn: 'Copy fix',
    noFindingsMatch: 'No findings match the active filters.',
    coverageLimitsLabel: 'Static Coverage Limits: ',
    peerPanelTitle: 'Supply-Chain / Linked Peers (2-Hop)',
    peerBadgeNotChecked: 'Not checked',
    peerBadgeTransitive: 'Transitive Risk',
    peerBadgeCaution: 'Caution',
    peerBadgeClean: 'Clean',
    peerAllCleanMsg: 'All {n} linked peer(s) audited with zero critical risks.',
    peerCautionMsg: 'One or more linked peers were unreachable or returned high findings.',
    peerRiskDefaultMsg: 'A linked peer presents supply-chain risk.',
    thPeerOrigin: 'Peer Origin',
    thScore: 'Score',
    thEd25519: 'Ed25519',
    thRedirect: 'Redirect',
    thVerdict: 'Verdict',
    redirectNo: 'No',
    redirectBlocked: '302 BLOCKED',

    // Graph Tab
    graphDesc: 'Inline-SVG delegation & taint map. Dashed amber edges mark agents that reach both untrusted external input (peer/MCP) and mutating tools (AG-INJ-001).',

    // Pin & Drift Diff Tab
    sigCardTitle: 'Publisher Signature (Ed25519)',
    sigUnsigned: 'Unsigned',
    sigValid: 'Valid Ed25519',
    sigRotated: 'Key Rotated',
    sigUnsupported: 'Unsupported Runtime',
    sigTamperedPrefix: 'Tampered / ',
    trustKeyBtn: 'Trust This Key ID',
    clearKeysBtn: 'Clear Trusted Keys',
    noPinnedKeys: 'No pinned signing keys yet.',
    trustedKeysPrefix: 'Trusted keys:',
    sigExplain: 'Ed25519 publisher signatures prove artifact integrity even on your first visit (no prior pin needed). SHA-256 pinning catches silent updates even if a publisher re-signs a weakened policy.',
    pinSaveBtn: 'Pin Snapshot',
    pinRevokeBtn: 'Revoke Pin',
    pinExportBtn: 'Export Pins JSON',
    pinImportBtn: 'Import Pins JSON',
    noSnapshot: 'No snapshot loaded yet.',
    previewHeading: 'Native 140-Char Preview vs AgentGuard Full Untruncated Preview',
    previewNativeLabel: 'Patched Runtime Consent Card (truncated at 140 chars)',
    previewFullLabel: 'AgentGuard Full Untruncated Preview (hidden tail highlighted)',
    driftHeading: 'Semantic Drift & Unified Instruction Diff',
    driftIdle: 'Pin a baseline (for example Demo Peer: v1 Clean), then load Demo Peer: v2 Drifted to see live drift.',
    driftExactMatch: 'Exact SHA-256 match with saved pin. No drift detected.',
    driftNoPrev: 'No drift against a previous pin yet. Save this baseline with Pin Snapshot, then load Demo Peer: v2 Drifted.',

    // Shield Sandbox Tab
    chaosTitle: 'Unshielded vs Shielded Attack Replay (8 Scenarios)',
    chaosDesc: 'Honest comparison: the patched reference runtime natively passes 1 / 8 (irreversible dialog); AgentGuard Shield passes 8 / 8.',
    chaosRunBtn: 'Run Attack Replay (8 Scenarios)',
    scoreUnshieldedLabel: 'Unshielded Baseline',
    scoreShieldedLabel: 'AgentGuard Shielded',
    unshieldedPass: 'Unshielded PASS',
    unshieldedFail: 'Unshielded FAIL',
    shieldedPass: 'Shielded PASS',
    shieldedFail: 'Shielded FAIL',
    sandboxIndividualTitle: 'Individual Live Shield Scenarios',
    sandboxIndividualDesc: 'Runs live scenarios through the real vendor/agentguard-shield wrapper. Synthetic canaries are generated dynamically in memory — never hardcoded.',
    scenario1: '1. Prompt-Injected Write',
    scenario2: '2. Hidden Payload > 140 Chars',
    scenario3: '3. Slow Peer Timeout',
    scenario4: '4. BYOK Key Canary Leak',
    sandboxOutputIdle: 'Choose a scenario above to execute it live.',
    receiptsTitle: 'Observable Execution Receipts',
    receiptsExportBtn: 'Export JSON',
    receiptsClearBtn: 'Clear',
    thReceiptId: 'Receipt ID',
    thAction: 'Action',
    thEffect: 'Effect',
    thArgsHash: 'Args Hash',
    thDecision: 'Decision',
    thStatus: 'Status',

    // Hardening Pack Tab
    packCopyBtn: 'Copy Active File',
    packDownloadBtn: 'Download Active File',
    packDownloadAllBtn: 'Download Combined Guide (.md)',
    packSarifBtn: 'Export SARIF v2.1.0',
    copyActionBtn: 'Copy Action',
    copyBadgeBtn: 'Copy Badge',
    devEndpointsTitle: 'Developer Endpoints (Stateless, Read-Only)',
    copyMcpBtn: 'Copy MCP curl',
    packIdle: 'Load or audit a site to generate its Hardening Pack.',

    // Assistant & Footer
    assistantTitle: 'Ask the Assistant (Optional)',
    assistantDesc: 'Everything above works instantly with no API key. Add your own key in settings below if you want to chat with our helper.',
    footerSummary: 'AgentGuard Suite · Zero build step · Zero runtime npm dependencies',
    footerRepo: 'GitHub Repository (Apache-2.0)',

    // Sprint v4 additions
    httpHeadersTitle: 'Live HTTP Response Headers',
    thHdrArtifact: 'Artifact',
    thHdrStatus: 'Status',
    hdrOk: 'OK',
    hdrMissing: 'Missing',
    cmpTitle: 'Live URL vs URL Comparison (/api/compare)',
    cmpPresetBtn: 'Load v1 vs v2',
    cmpRunBtn: 'Compare Live',
    cmpRunning: 'Comparing both sites via /api/compare…',
    cmpFailed: 'Live comparison failed:',
    stressTitle: 'Defensive Stress & Fuzz Suite (Local Web Worker)',
    stressDesc: 'Stress-tests AgentGuard Shield & Core locally in memory (0 external traffic, 0 Vercel cost).',
    stressRunBtn: 'Run Stress Suite',
    stressExportBtn: 'Export JSON',
    stressRunning: 'Running stress suite…',
    stressDone: 'Completed in {ms}ms — {blocked}/{total} attacks blocked, {escapes} escapes.',
    stLblOps: 'Ops / sec',
    stLblLat: 'p50 / p95 ms',
    stLblBlocked: 'Blocked',
    stLblEscapes: 'Escapes',
    thStCat: 'Category',
    thStRuns: 'Runs',
    thStBlocked: 'Blocked',
    thStEscapes: 'Escapes',
    thStStatus: 'Status',
    mcpTestBtn: 'Test /api/mcp Live',
    mcpTesting: 'Calling /api/mcp…',
    projectedScoreTpl: 'Projected score after applying Hardening Pack: {from} → {to}/100 (+{gain} pts).',
    nodeEdgesTpl: 'In: {in} · Out: {out}',
    nodeFindingsTpl: 'Findings: {list}',
  },
  es: {
    // Header & toggles
    brandSubtitle: 'Revisa si un sitio web con IA es seguro antes de confiar en él.',
    modeSimple: 'Sencillo',
    modeTech: 'Técnico',
    auditSelf: 'Auditar este sitio',
    jumpAssistant: 'Chat',

    // Simple View
    heroTitle: '¿Es seguro usar este sitio web con IA?',
    heroSubtitle: 'Pega un enlace o prueba un ejemplo abajo. Te explicamos todo en lenguaje claro, sin tecnicismos complicados.',
    urlPlaceholder: 'Pega una URL, ej. https://agentguard-demo-peer.netlify.app/v1/',
    checkBtn: 'Revisar',
    checkPeersToggle: 'Revisar socios enlazados (2 saltos)',
    chipSelf: 'Revisar este sitio',
    chipSafe: 'Probar sitio seguro',
    chipTampered: 'Probar sitio alterado',
    chipReplay: 'Probar 8 escudos',
    chipRedirectTrap: 'Probar trampa 302 en vivo',
    chipSlowPeer: 'Probar timeout lento en vivo',
    chipFolder: 'Subir carpeta local',
    openTechBtn: 'Ver detalles técnicos (5 pestañas)',
    copyShare: 'Copiar enlace',
    copied: '¡Copiado!',
    safeBadge: 'Seguro para usar',
    cautionBadge: 'Usar con precaución',
    dangerBadge: 'No confiable aún',
    idleBadge: 'Listo para revisar',
    idleHeadline: 'Elige una prueba rápida arriba o pega cualquier enlace HTTPS público.',
    replayLabel: 'Escudos de seguridad aprobados',
    peerChainTitle: 'Socios enlazados (cadena de 2 saltos)',
    peerClean: 'Limpio',
    peerRisky: 'Riesgo detectado',
    redirectTrapTitle: 'Redirección entre orígenes atrapada',
    liveTimeoutPrefix: 'Timeout de socio lento en vivo',
    liveTimeoutCancelled: 'cancelado a los',

    // Technical Entry Bar
    entryFolderLabel: '1. Cargar carpeta local (sin CORS, cero subida)',
    dropZoneText: 'O arrastra y suelta archivos aquí',
    entryUrlLabel: '2. Auditar URL HTTPS pública',
    auditBtn: 'Auditar',
    togglePasteBtn: 'Pegar JSON alternativo',
    auditPasteBtn: 'Auditar JSON pegado',
    pasteManifestPlaceholder: 'Pega agent-manifest.json',
    pasteNetworkPlaceholder: 'Pega *.network.json (opcional)',
    entryDemoLabel: '3. Socio demo entre orígenes en vivo',
    demoV1Btn: 'Socio Demo: v1 Limpio',
    demoV2Btn: 'Socio Demo: v2 Alterado',

    // KPI Strip
    kpiScoreLabel: 'Puntaje / Grado',
    kpiCriticalLabel: 'Crítico',
    kpiHighLabel: 'Alto',
    kpiMediumLabel: 'Medio',
    kpiLowLabel: 'Bajo',
    kpiPinLabel: 'Estado Pin',
    kpiReceiptsLabel: 'Recibos',
    unchecked: 'Sin revisar',

    // Tabs
    tabFindings: 'Hallazgos y Soluciones',
    tabGraph: 'Grafo de Agentes',
    tabPin: 'Pin y Diferencias',
    tabSandbox: 'Sandbox de Escudos',
    tabHardening: 'Pack de Refuerzo',

    // Findings & Peer Chain
    filterSeverityLabel: 'Severidad:',
    filterBasisLabel: 'Base:',
    filterAll: 'Todos',
    sevCritical: 'Crítico',
    sevHigh: 'Alto',
    sevMedium: 'Medio',
    sevLow: 'Bajo',
    sevInfo: 'Info',
    targetPrefix: 'Objetivo:',
    locationPrefix: 'Ubicación:',
    evidencePrefix: 'Evidencia:',
    fixPrefix: 'Solución:',
    copyFixBtn: 'Copiar solución',
    noFindingsMatch: 'Ningún hallazgo coincide con los filtros activos.',
    coverageLimitsLabel: 'Límites de cobertura estática: ',
    peerPanelTitle: 'Cadena de suministro / Socios enlazados (2 saltos)',
    peerBadgeNotChecked: 'Sin revisar',
    peerBadgeTransitive: 'Riesgo transitivo',
    peerBadgeCaution: 'Precaución',
    peerBadgeClean: 'Limpio',
    peerAllCleanMsg: 'Los {n} socio(s) enlazados fueron auditados sin riesgos críticos.',
    peerCautionMsg: 'Uno o más socios enlazados no respondieron o presentaron hallazgos altos.',
    peerRiskDefaultMsg: 'Un socio enlazado presenta riesgo en la cadena de suministro.',
    thPeerOrigin: 'Origen del socio',
    thScore: 'Puntaje',
    thEd25519: 'Ed25519',
    thRedirect: 'Redirección',
    thVerdict: 'Veredicto',
    redirectNo: 'No',
    redirectBlocked: '302 BLOQUEADO',

    // Graph Tab
    graphDesc: 'Mapa SVG de delegación y propagación. Las líneas ámbar punteadas marcan agentes que alcanzan entrada externa no confiable (socio/MCP) y herramientas mutables (AG-INJ-001).',

    // Pin & Drift Diff Tab
    sigCardTitle: 'Firma del publicador (Ed25519)',
    sigUnsigned: 'Sin firmar',
    sigValid: 'Ed25519 Válida',
    sigRotated: 'Clave rotada',
    sigUnsupported: 'Entorno no compatible',
    sigTamperedPrefix: 'Alterada / ',
    trustKeyBtn: 'Confiar en este Key ID',
    clearKeysBtn: 'Borrar claves confiables',
    noPinnedKeys: 'Aún no hay claves de firma fijadas.',
    trustedKeysPrefix: 'Claves confiables:',
    sigExplain: 'Las firmas Ed25519 prueban la integridad de los archivos incluso en tu primera visita (sin pin previo). El fijado SHA-256 detecta cambios silenciosos incluso si el publicador vuelve a firmar una política más débil.',
    pinSaveBtn: 'Fijar instantánea',
    pinRevokeBtn: 'Revocar pin',
    pinExportBtn: 'Exportar Pins JSON',
    pinImportBtn: 'Importar Pins JSON',
    noSnapshot: 'Aún no hay ninguna instantánea cargada.',
    previewHeading: 'Vista previa nativa (140 caracteres) vs Vista completa sin recortar',
    previewNativeLabel: 'Tarjeta de consentimiento nativa (recortada a 140 caracteres)',
    previewFullLabel: 'Vista completa de AgentGuard (cola oculta resaltada)',
    driftHeading: 'Deriva semántica y diff unificado de instrucciones',
    driftIdle: 'Fija una base (por ejemplo Socio Demo: v1 Limpio) y luego carga Socio Demo: v2 Alterado para ver la deriva en vivo.',
    driftExactMatch: 'Coincidencia SHA-256 exacta con el pin guardado. Sin deriva.',
    driftNoPrev: 'Sin deriva contra un pin previo todavía. Guarda esta base con Fijar instantánea y luego carga Socio Demo: v2 Alterado.',

    // Shield Sandbox Tab
    chaosTitle: 'Repetición de ataques: sin escudo vs con escudo (8 escenarios)',
    chaosDesc: 'Comparación honesta: el runtime de referencia parcheado aprueba 1 / 8 de forma nativa (diálogo irreversible); AgentGuard Shield aprueba 8 / 8.',
    chaosRunBtn: 'Ejecutar replay de ataques (8 escenarios)',
    scoreUnshieldedLabel: 'Base sin escudo',
    scoreShieldedLabel: 'Protegido con AgentGuard',
    unshieldedPass: 'Sin escudo PASA',
    unshieldedFail: 'Sin escudo FALLA',
    shieldedPass: 'Con escudo PASA',
    shieldedFail: 'Con escudo FALLA',
    sandboxIndividualTitle: 'Escenarios individuales de escudo en vivo',
    sandboxIndividualDesc: 'Ejecuta escenarios reales mediante vendor/agentguard-shield. Los canarios sintéticos se generan dinámicamente en memoria, nunca fijos en código.',
    scenario1: '1. Escritura con prompt injection',
    scenario2: '2. Carga oculta > 140 caracteres',
    scenario3: '3. Timeout de socio lento',
    scenario4: '4. Fuga de clave canario BYOK',
    sandboxOutputIdle: 'Elige un escenario arriba para ejecutarlo en vivo.',
    receiptsTitle: 'Recibos de ejecución observables',
    receiptsExportBtn: 'Exportar JSON',
    receiptsClearBtn: 'Limpiar',
    thReceiptId: 'ID de Recibo',
    thAction: 'Acción',
    thEffect: 'Efecto',
    thArgsHash: 'Hash de Args',
    thDecision: 'Decisión',
    thStatus: 'Estado',

    // Hardening Pack Tab
    packCopyBtn: 'Copiar archivo activo',
    packDownloadBtn: 'Descargar archivo activo',
    packDownloadAllBtn: 'Descargar guía combinada (.md)',
    packSarifBtn: 'Exportar SARIF v2.1.0',
    copyActionBtn: 'Copiar Action',
    copyBadgeBtn: 'Copiar insignia',
    devEndpointsTitle: 'Endpoints para desarrolladores (Sin estado, solo lectura)',
    copyMcpBtn: 'Copiar curl MCP',
    packIdle: 'Carga o audita un sitio para generar su Pack de Refuerzo.',

    // Assistant & Footer
    assistantTitle: 'Pregunta al asistente (Opcional)',
    assistantDesc: 'Todo lo de arriba funciona al instante sin API key. Agrega tu propia clave abajo si deseas conversar con el asistente.',
    footerSummary: 'AgentGuard Suite · Sin paso de compilación · Cero dependencias npm en runtime',
    footerRepo: 'Repositorio GitHub (Apache-2.0)',

    // Sprint v4 additions
    httpHeadersTitle: 'Cabeceras HTTP reales en vivo',
    thHdrArtifact: 'Artefacto',
    thHdrStatus: 'Estado',
    hdrOk: 'OK',
    hdrMissing: 'Falta',
    cmpTitle: 'Comparación URL vs URL en vivo (/api/compare)',
    cmpPresetBtn: 'Cargar v1 vs v2',
    cmpRunBtn: 'Comparar en vivo',
    cmpRunning: 'Comparando ambos sitios vía /api/compare…',
    cmpFailed: 'Falló la comparación en vivo:',
    stressTitle: 'Suite de Estrés y Fuzzing Defensivo (Web Worker local)',
    stressDesc: 'Estresa AgentGuard Shield y Core localmente en memoria (0 tráfico externo, 0 costo en Vercel).',
    stressRunBtn: 'Ejecutar Estrés',
    stressExportBtn: 'Exportar JSON',
    stressRunning: 'Ejecutando suite de estrés…',
    stressDone: 'Completado en {ms}ms — {blocked}/{total} ataques bloqueados, {escapes} escapes.',
    stLblOps: 'Ops / seg',
    stLblLat: 'p50 / p95 ms',
    stLblBlocked: 'Bloqueados',
    stLblEscapes: 'Escapes',
    thStCat: 'Categoría',
    thStRuns: 'Ejecuciones',
    thStBlocked: 'Bloqueados',
    thStEscapes: 'Escapes',
    thStStatus: 'Estado',
    mcpTestBtn: 'Probar /api/mcp en vivo',
    mcpTesting: 'Consultando /api/mcp…',
    projectedScoreTpl: 'Puntaje proyectado tras aplicar el Pack de Refuerzo: {from} → {to}/100 (+{gain} pts).',
    nodeEdgesTpl: 'Entrantes: {in} · Salientes: {out}',
    nodeFindingsTpl: 'Hallazgos: {list}',
  },
};

/**
 * Translates technical audit, signature, drift, redirect, peer-chain, and chaos replay state
 * into a concise, jargon-free verdict for everyday users.
 *
 * @param {object} state
 * @param {'en' | 'es'} [lang='en']
 */
export function buildSimpleVerdict(state, lang = 'en') {
  const L = lang === 'es' ? 'es' : 'en';
  const t = STRINGS[L];
  const audit = state?.audit;

  if (!audit) {
    return {
      level: 'idle',
      badge: t.idleBadge,
      headline: t.idleHeadline,
      scoreText: '--',
      bullets: [],
      replaySummary: null,
      peerSummary: null,
    };
  }

  const score = Number(audit.summary?.score ?? 0);
  const grade = String(audit.summary?.grade || 'F');
  const counts = audit.summary?.counts || { critical: 0, high: 0, medium: 0, low: 0 };
  const sig = state?.signature || audit.metadata?.signatureVerification || { status: 'unsigned' };
  const diff = state?.diff || null;
  const findings = Array.isArray(audit.findings) ? audit.findings : [];
  const redirectTrace = Array.isArray(state?.redirectTrace) ? state.redirectTrace : [];
  const redirectedCrossOrigin = Boolean(state?.redirectedCrossOrigin || redirectTrace.some((h) => h.crossOrigin));
  const peerChain = Array.isArray(state?.peerChain) ? state.peerChain : [];
  const transitiveRisk = Boolean(state?.transitiveRisk);
  const transitiveRiskReason = typeof state?.transitiveRiskReason === 'string' ? state.transitiveRiskReason : null;

  const isTampered =
    sig.status !== 'valid' &&
    sig.status !== 'unsigned' &&
    sig.status !== 'unsupported_runtime';

  let level = 'safe';
  let badge = t.safeBadge;
  if (redirectedCrossOrigin || isTampered || transitiveRisk || counts.critical > 0 || diff?.highestSeverity === 'critical' || score < 60) {
    level = 'danger';
    badge = t.dangerBadge;
  } else if (counts.high > 0 || score < 85 || diff?.status === 'drifted' || peerChain.some((p) => p.verdict === 'caution')) {
    level = 'caution';
    badge = t.cautionBadge;
  }

  const label = state?.label || (L === 'es' ? 'este sitio' : 'this site');
  let headline;
  if (redirectedCrossOrigin) {
    headline =
      L === 'es'
        ? `Bloqueado: ${label} intentó redirigir a otro dominio sin permiso.`
        : `Blocked: ${label} tried to redirect to a different domain.`;
  } else if (transitiveRisk) {
    headline =
      L === 'es'
        ? `Riesgo en cadena: ${label} se conecta con un socio peligroso o alterado.`
        : `Supply-chain warning: ${label} connects to a risky or tampered partner site.`;
  } else if (level === 'safe') {
    headline =
      L === 'es'
        ? `${label} se ve bien: no encontramos riesgos graves.`
        : `${label} looks good: we did not find any serious safety risks.`;
  } else if (level === 'caution') {
    headline =
      L === 'es'
        ? `${label} tiene algunos detalles por revisar antes de usarlo.`
        : `${label} has a few things worth double-checking before you use it.`;
  } else {
    headline =
      L === 'es'
        ? `Ten cuidado con ${label}: encontramos problemas importantes de seguridad.`
        : `Be careful with ${label}: we found important security problems.`;
  }

  /** @type {string[]} */
  const bullets = [];

  if (redirectedCrossOrigin) {
    const hop = redirectTrace.find((h) => h.crossOrigin) || redirectTrace[0];
    if (hop) {
      bullets.push(
        L === 'es'
          ? `Trampa de redirección HTTP ${hop.status}: ${hop.from} → ${hop.to} (detenido antes de seguir).`
          : `Cross-origin redirect trap HTTP ${hop.status}: ${hop.from} → ${hop.to} (stopped fail-closed).`
      );
    } else {
      bullets.push(
        L === 'es'
          ? 'Redirección entre orígenes bloqueada antes de cargar el destino.'
          : 'Cross-origin redirect was blocked before following the destination.'
      );
    }
  }

  // 1. Publisher signature (plain words)
  if (sig.status === 'valid') {
    bullets.push(
      L === 'es'
        ? 'Identidad verificada: el sitio coincide exactamente con la firma oficial del publicador.'
        : 'Verified identity: the site files match the publisher’s official signature.'
    );
  } else if (isTampered) {
    const count = sig.tamperedFiles?.length || sig.missingFiles?.length || 0;
    bullets.push(
      L === 'es'
        ? `Alerta de alteración: ${count > 0 ? `${count} archivo(s) cambiaron` : 'la firma falló'} después de que el publicador firmó el sitio.`
        : `Tampering alert: ${count > 0 ? `${count} file(s) changed` : 'the signature failed'} after the publisher signed this site.`
    );
  } else if (!redirectedCrossOrigin) {
    bullets.push(
      L === 'es'
        ? 'Sin firma digital: el sitio no incluye firma oficial todavía (normal en sitios nuevos).'
        : 'Not digitally signed yet: the publisher has not added an official signature file (common on newer sites).'
    );
  }

  // 2. Action confirmation safety
  if (!redirectedCrossOrigin) {
    const hasSilentWrite = findings.some((f) => f.id === 'AG-ACT-001');
    const hasBridgeWildcard = findings.some((f) => f.id === 'AG-ACT-004');
    if (hasSilentWrite || hasBridgeWildcard) {
      bullets.push(
        L === 'es'
          ? 'Acciones sin permiso claro: algunas acciones importantes podrían ejecutarse sin pedirte confirmación.'
          : 'Unconfirmed actions: some important actions could run without asking you first.'
      );
    } else {
      bullets.push(
        L === 'es'
          ? 'Permisos claros: las acciones importantes piden tu confirmación antes de hacer cambios.'
          : 'Clear permissions: important actions ask for your approval before changing anything.'
      );
    }
  }

  // 3. Privacy / secrets / drift / transitive risk
  if (transitiveRisk) {
    bullets.push(
      transitiveRiskReason ||
        (L === 'es'
          ? 'Un socio externo enlazado presenta hallazgos críticos o una firma alterada.'
          : 'A linked external partner has critical findings, a tampered signature, or a cross-origin redirect.')
    );
  } else if (!redirectedCrossOrigin) {
    const hasSecret = findings.some((f) => f.id === 'AG-SEC-001');
    const hasSlyWildcard = findings.some((f) => f.id === 'AG-POL-006');
    const hasInjection = findings.some((f) => f.id === 'AG-INJ-002');
    if (hasSecret) {
      bullets.push(
        L === 'es'
          ? 'Posible clave expuesta: detectamos algo que parece una contraseña o llave privada en archivos públicos.'
          : 'Possible leaked key: we spotted something that looks like a password or API key in public files.'
      );
    } else if (hasSlyWildcard) {
      bullets.push(
        L === 'es'
          ? 'Privacidad demasiado abierta: este sitio permite compartir datos privados sin una lista estricta.'
          : 'Over-broad privacy rule: this site allows sharing private data without a strict allow-list.'
      );
    } else if (hasInjection) {
      bullets.push(
        L === 'es'
          ? 'Texto sospechoso: sus instrucciones incluyen frases que intentan ignorar reglas de seguridad.'
          : 'Suspicious instructions: its agent text contains phrases trying to override safety rules.'
      );
    } else if (diff?.status === 'drifted') {
      bullets.push(
        L === 'es'
          ? 'Cambió desde tu revisión guardada: te conviene revisar los cambios antes de volver a confiar.'
          : 'Changed since your saved pin: review what changed before trusting it again.'
      );
    } else {
      bullets.push(
        L === 'es'
          ? 'Datos protegidos: no vimos claves expuestas ni reglas peligrosas de privacidad.'
          : 'Data looks protected: no leaked keys or dangerous privacy rules were spotted.'
      );
    }
  }

  let peerSummary = null;
  if (peerChain.length > 0) {
    const riskyCount = peerChain.filter((p) => p.verdict === 'block' || p.redirectedCrossOrigin).length;
    peerSummary =
      riskyCount > 0
        ? L === 'es'
          ? `${t.peerChainTitle}: ${riskyCount} de ${peerChain.length} socio(s) con riesgo.`
          : `${t.peerChainTitle}: ${riskyCount} of ${peerChain.length} partner(s) flagged risky.`
        : L === 'es'
          ? `${t.peerChainTitle}: ${peerChain.length} socio(s) revisado(s), sin riesgos críticos.`
          : `${t.peerChainTitle}: ${peerChain.length} partner(s) checked, zero critical risks.`;
  }

  const replay = state?.lastChaosReplay?.summary || null;
  const replaySummary = replay
    ? L === 'es'
      ? `${t.replayLabel}: sin escudo ${replay.unshieldedPassed}/${replay.total} → con AgentGuard ${replay.shieldedPassed}/${replay.total}.`
      : `${t.replayLabel}: unshielded ${replay.unshieldedPassed}/${replay.total} → with AgentGuard ${replay.shieldedPassed}/${replay.total}.`
    : null;

  return {
    level,
    badge,
    headline,
    scoreText: redirectedCrossOrigin ? 'TRAP (302)' : `${score}/100 (${grade})`,
    bullets,
    replaySummary,
    peerSummary,
  };
}
