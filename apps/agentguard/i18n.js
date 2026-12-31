// Plain-language EN/ES strings and human-friendly verdict translator for Simple View.
// Zero dependencies, zero DOM mutations, pure ES module.

export const STRINGS = {
  en: {
    brandSubtitle: 'Check if any AI-ready website is safe before you trust it.',
    modeSimple: 'Simple',
    modeTech: 'Technical',
    jumpAssistant: 'Chat',
    heroTitle: 'Is this AI website safe to use?',
    heroSubtitle: 'Paste a website link or try a sample below. We explain what we find in plain language, no security degree required.',
    urlPlaceholder: 'Paste a website URL, e.g. https://agentguard-demo-peer.netlify.app/v1/',
    checkBtn: 'Check Site',
    chipSelf: 'Check this site',
    chipSafe: 'Try a safe site',
    chipTampered: 'Try a tampered site',
    chipReplay: 'Test 8 safety shields',
    chipFolder: 'Check local folder',
    openTechBtn: 'Inspect Technical Details (5 Tabs)',
    assistantTitle: 'Ask the Assistant (Optional)',
    assistantDesc: 'Everything above works instantly with no API key. Add your own key in settings below if you want to chat with our helper.',
    safeBadge: 'Safe to use',
    cautionBadge: 'Use with caution',
    dangerBadge: 'Do not trust yet',
    idleBadge: 'Ready to check',
    idleHeadline: 'Pick a quick test above or paste any public HTTPS website link.',
    replayLabel: 'Safety shields passed',
  },
  es: {
    brandSubtitle: 'Revisa si un sitio web con IA es seguro antes de confiar en él.',
    modeSimple: 'Sencillo',
    modeTech: 'Técnico',
    jumpAssistant: 'Chat',
    heroTitle: '¿Es seguro usar este sitio web con IA?',
    heroSubtitle: 'Pega un enlace o prueba un ejemplo abajo. Te explicamos todo en lenguaje claro, sin tecnicismos complicados.',
    urlPlaceholder: 'Pega una URL, ej. https://agentguard-demo-peer.netlify.app/v1/',
    checkBtn: 'Revisar',
    chipSelf: 'Revisar este sitio',
    chipSafe: 'Probar sitio seguro',
    chipTampered: 'Probar sitio alterado',
    chipReplay: 'Probar 8 escudos',
    chipFolder: 'Subir carpeta local',
    openTechBtn: 'Ver detalles técnicos (5 pestañas)',
    assistantTitle: 'Pregunta al asistente (Opcional)',
    assistantDesc: 'Todo lo de arriba funciona al instante sin API key. Agrega tu propia clave abajo si deseas conversar con el asistente.',
    safeBadge: 'Seguro para usar',
    cautionBadge: 'Usar con precaución',
    dangerBadge: 'No confiable aún',
    idleBadge: 'Listo para revisar',
    idleHeadline: 'Elige una prueba rápida arriba o pega cualquier enlace HTTPS público.',
    replayLabel: 'Escudos de seguridad aprobados',
  },
};

/**
 * Translates technical audit, signature, drift, and chaos replay state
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
    };
  }

  const score = Number(audit.summary?.score ?? 0);
  const grade = String(audit.summary?.grade || 'F');
  const counts = audit.summary?.counts || { critical: 0, high: 0, medium: 0, low: 0 };
  const sig = state?.signature || audit.metadata?.signatureVerification || { status: 'unsigned' };
  const diff = state?.diff || null;
  const findings = Array.isArray(audit.findings) ? audit.findings : [];

  const isTampered =
    sig.status !== 'valid' &&
    sig.status !== 'unsigned' &&
    sig.status !== 'unsupported_runtime';

  let level = 'safe';
  let badge = t.safeBadge;
  if (isTampered || counts.critical > 0 || diff?.highestSeverity === 'critical' || score < 60) {
    level = 'danger';
    badge = t.dangerBadge;
  } else if (counts.high > 0 || score < 85 || diff?.status === 'drifted') {
    level = 'caution';
    badge = t.cautionBadge;
  }

  const label = state?.label || (L === 'es' ? 'este sitio' : 'this site');
  let headline;
  if (level === 'safe') {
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
  } else {
    bullets.push(
      L === 'es'
        ? 'Sin firma digital: el sitio no incluye firma oficial todavía (normal en sitios nuevos).'
        : 'Not digitally signed yet: the publisher has not added an official signature file (common on newer sites).'
    );
  }

  // 2. Action confirmation safety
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

  // 3. Privacy / secrets / drift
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
    scoreText: `${score}/100 (${grade})`,
    bullets,
    replaySummary,
  };
}
