/**
 * FER Conecta – Worker de notificaciones push (FCM HTTP v1).
 *
 * Corre cada minuto (Cron Trigger). Busca anuncios publicados que todavía no se han
 * notificado (notificado == false), cuya fecha publicarEn ya llegó, y manda un push
 * al tema de FCM de cada audiencia ('becarios' / 'aspirantes').
 *
 * No expone ningún endpoint de envío: nadie puede disparar notificaciones desde fuera.
 * Usa una cuenta de servicio (secret GOOGLE_SERVICE_ACCOUNT), por lo que no depende
 * de las reglas de Firestore.
 */

export interface Env {
  FIREBASE_PROJECT_ID: string;
  /** Secret: el JSON completo de la cuenta de servicio de Firebase. */
  GOOGLE_SERVICE_ACCOUNT: string;
  /** Opcional: "true" para solo registrar en logs, sin enviar ni marcar nada. */
  DRY_RUN?: string;
}

interface ServiceAccount {
  client_email: string;
  private_key: string;
}

interface FsValue {
  stringValue?: string;
  booleanValue?: boolean;
  integerValue?: string;
  timestampValue?: string;
  arrayValue?: { values?: FsValue[] };
}

interface FsDoc {
  name: string;
  fields?: Record<string, FsValue>;
  updateTime: string;
}

const TEMAS_VALIDOS = ['becarios', 'aspirantes'] as const;
const SEGMENTOS = [
  'becarios_prepa', 'becarios_maestria', 'becarios_uni_publica',
  'becarios_cetys', 'becarios_udem', 'becarios_tec',
];
const MAX_CAMPANAS = 4;
const MAX_POR_CORRIDA = 7; // anuncios que se envían como máximo por ejecución
const MAX_CANDIDATOS = 200; // anuncios pendientes que se leen por ejecución
const MAX_INTENTOS = 3; // reintentos si FCM falla
const MAX_ANTIGUEDAD_MS = 48 * 60 * 60 * 1000; // no se notifica nada más viejo que esto

// ---------------------------------------------------------------------------
// Autenticación con Google (cuenta de servicio → token OAuth2)
// ---------------------------------------------------------------------------

let tokenCache: { token: string; exp: number } | null = null;

function b64url(input: string | ArrayBuffer): string {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : new Uint8Array(input);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function importPrivateKey(pem: string): Promise<CryptoKey> {
  const body = pem.replace(/-----(BEGIN|END) PRIVATE KEY-----/g, '').replace(/\s+/g, '');
  const der = Uint8Array.from(atob(body), (c) => c.charCodeAt(0));
  return crypto.subtle.importKey(
    'pkcs8',
    der,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign']
  );
}

async function getAccessToken(env: Env): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  // El token dura ~1 h; se reutiliza mientras el isolate siga vivo para ahorrar CPU.
  if (tokenCache && tokenCache.exp - 60 > now) return tokenCache.token;

  const sa = JSON.parse(env.GOOGLE_SERVICE_ACCOUNT) as ServiceAccount;
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = b64url(
    JSON.stringify({
      iss: sa.client_email,
      scope: 'https://www.googleapis.com/auth/cloud-platform',
      aud: 'https://oauth2.googleapis.com/token',
      iat: now,
      exp: now + 3600,
    })
  );
  const unsigned = `${header}.${claims}`;
  const key = await importPrivateKey(sa.private_key);
  const signature = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    key,
    new TextEncoder().encode(unsigned)
  );

  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: `${unsigned}.${b64url(signature)}`,
    }),
  });
  if (!res.ok) throw new Error(`OAuth ${res.status}: ${await res.text()}`);

  const json = (await res.json()) as { access_token: string; expires_in: number };
  tokenCache = { token: json.access_token, exp: now + json.expires_in };
  return json.access_token;
}

// ---------------------------------------------------------------------------
// Firestore (REST)
// ---------------------------------------------------------------------------

const firestoreBase = (env: Env) =>
  `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents`;

const authHeaders = (token: string) => ({
  Authorization: `Bearer ${token}`,
  'Content-Type': 'application/json',
});

async function buscarPendientes(env: Env, token: string): Promise<FsDoc[]> {
  const res = await fetch(`${firestoreBase(env)}:runQuery`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      structuredQuery: {
        from: [{ collectionId: 'anuncios' }],
        where: {
          compositeFilter: {
            op: 'AND',
            filters: [
              {
                fieldFilter: {
                  field: { fieldPath: 'notificado' },
                  op: 'EQUAL',
                  value: { booleanValue: false },
                },
              },
              {
                fieldFilter: {
                  field: { fieldPath: 'estado' },
                  op: 'EQUAL',
                  value: { stringValue: 'publicado' },
                },
              },
            ],
          },
        },
        limit: MAX_CANDIDATOS,
      },
    }),
  });
  if (!res.ok) throw new Error(`Firestore runQuery ${res.status}: ${await res.text()}`);
  const rows = (await res.json()) as { document?: FsDoc }[];
  return rows.flatMap((r) => (r.document ? [r.document] : []));
}

/**
 * Actualiza campos del anuncio. Con `updateTime` solo se aplica si el documento no
 * cambió desde que se leyó (bloqueo optimista): así dos ejecuciones simultáneas no
 * pueden notificar el mismo anuncio dos veces.
 */
async function parchear(
  env: Env,
  token: string,
  id: string,
  campos: Record<string, FsValue>,
  mascara: string[],
  updateTime?: string,
  coleccion = 'anuncios'
): Promise<boolean> {
  const params = new URLSearchParams();
  for (const m of mascara) params.append('updateMask.fieldPaths', m);
  if (updateTime) params.set('currentDocument.updateTime', updateTime);
  const res = await fetch(`${firestoreBase(env)}/${coleccion}/${id}?${params}`, {
    method: 'PATCH',
    headers: authHeaders(token),
    body: JSON.stringify({ fields: campos }),
  });
  if (!res.ok) {
    console.warn(`PATCH ${coleccion}/${id} → ${res.status}: ${await res.text()}`);
    return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// FCM HTTP v1
// ---------------------------------------------------------------------------

interface Anuncio {
  id: string;
  titulo: string;
  resumen: string;
  descripcion: string;
  prioridad: string;
  audiencias: string[];
  segmentos: string[];
  publicarEn: Date | null;
  intentos: number;
}

function lista(v?: FsValue): string[] {
  return (v?.arrayValue?.values ?? []).flatMap((x) => (x.stringValue ? [x.stringValue] : []));
}

/** Los segmentos solo afinan a quién de 'becarios' se envía; sin segmentos van todos. */
function temasDestino(audiencias: string[], segmentos: string[]): string[] {
  const temas: string[] = [];
  if (audiencias.includes('aspirantes')) temas.push('aspirantes');
  if (audiencias.includes('becarios')) {
    const elegidos = segmentos.filter((s) => SEGMENTOS.includes(s));
    temas.push(...(elegidos.length ? elegidos : ['becarios']));
  }
  return temas;
}

function leerAnuncio(d: FsDoc): Anuncio {
  const f = d.fields ?? {};
  const ts = f.publicarEn?.timestampValue;
  return {
    id: d.name.split('/').pop() as string,
    titulo: f.titulo?.stringValue ?? '',
    resumen: f.resumen?.stringValue ?? '',
    descripcion: f.descripcion?.stringValue ?? '',
    prioridad: f.prioridad?.stringValue ?? 'normal',
    audiencias: lista(f.audiencias),
    segmentos: lista(f.segmentos),
    publicarEn: ts ? new Date(ts) : null,
    intentos: Number(f.notificacionIntentos?.integerValue ?? 0),
  };
}

function recortar(texto: string, max: number): string {
  const limpio = texto.replace(/\s+/g, ' ').trim();
  return limpio.length > max ? `${limpio.slice(0, max - 1)}…` : limpio;
}

type Mensaje = Pick<Anuncio, 'id' | 'titulo' | 'resumen' | 'descripcion' | 'prioridad'>;

async function enviarPush(env: Env, token: string, a: Mensaje, temas: string[]): Promise<void> {
  // FCM admite máximo 5 temas por condición. Cada teléfono está en un solo tema de
  // detalle, así que partir en grupos no duplica avisos.
  for (let i = 0; i < temas.length; i += 5) {
    const grupo = temas.slice(i, i + 5);
    const destino =
      grupo.length === 1
        ? { topic: grupo[0] }
        : { condition: grupo.map((t) => `'${t}' in topics`).join(' || ') };

    const message = {
      ...destino,
      notification: {
        title: recortar(a.prioridad === 'urgente' ? `Urgente: ${a.titulo}` : a.titulo, 100),
        body: recortar(a.resumen || a.descripcion, 180),
      },
      // Los valores de `data` deben ser strings. La app usa anuncioId para abrir el detalle.
      data: { ...(a.id ? { anuncioId: a.id } : {}), prioridad: a.prioridad },
      android: { priority: 'HIGH' },
      apns: { payload: { aps: { sound: 'default' } } },
    };

    const res = await fetch(
      `https://fcm.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/messages:send`,
      { method: 'POST', headers: authHeaders(token), body: JSON.stringify({ message }) }
    );
    if (!res.ok) throw new Error(`FCM ${res.status}: ${await res.text()}`);
  }
}

// ---------------------------------------------------------------------------
// Campañas manuales (colección `notificaciones`)
// ---------------------------------------------------------------------------

async function procesarCampanas(env: Env, now = new Date()): Promise<void> {
  const token = await getAccessToken(env);
  const res = await fetch(`${firestoreBase(env)}:runQuery`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      structuredQuery: {
        from: [{ collectionId: 'notificaciones' }],
        where: {
          fieldFilter: {
            field: { fieldPath: 'estado' },
            op: 'IN',
            value: {
              arrayValue: {
                values: [{ stringValue: 'pendiente' }, { stringValue: 'programada' }],
              },
            },
          },
        },
        limit: 100,
      },
    }),
  });
  if (!res.ok) throw new Error(`Firestore notificaciones ${res.status}: ${await res.text()}`);
  const rows = (await res.json()) as { document?: FsDoc }[];
  let procesadas = 0;

  for (const { document: doc } of rows) {
    if (!doc) continue;
    if (procesadas >= MAX_CAMPANAS) break;
    const f = doc.fields ?? {};
    const id = doc.name.split('/').pop() as string;
    const cuando = new Date(f.programadaPara?.timestampValue ?? f.creadoEn?.timestampValue ?? 0);
    if (cuando.getTime() > now.getTime()) continue; // programada a futuro
    procesadas++;

    const temas = temasDestino(lista(f.audiencias), lista(f.segmentos));
    const vieja = now.getTime() - cuando.getTime() > MAX_ANTIGUEDAD_MS;

    if (env.DRY_RUN === 'true') {
      console.log(`[DRY_RUN] campaña ${id} → ${vieja ? 'descartar' : temas.join(', ')}`);
      continue;
    }

    const marcar = (estado: string, error: string, updateTime?: string) =>
      parchear(
        env,
        token,
        id,
        {
          estado: { stringValue: estado },
          error: { stringValue: error },
          enviadoEn: { timestampValue: now.toISOString() },
        },
        ['estado', 'error', 'enviadoEn'],
        updateTime,
        'notificaciones'
      );

    // Se reclama antes de enviar para que no salga dos veces.
    const reclamada = await marcar(
      vieja ? 'error' : 'enviada',
      vieja ? 'Descartada: tenía más de 48 h.' : '',
      doc.updateTime
    );
    if (!reclamada || vieja) continue;

    try {
      if (!temas.length) throw new Error('Sin temas válidos.');
      await enviarPush(
        env,
        token,
        {
          id: f.anuncioId?.stringValue ?? '',
          titulo: f.titulo?.stringValue ?? '',
          resumen: f.cuerpo?.stringValue ?? '',
          descripcion: '',
          prioridad: 'normal',
        },
        temas
      );
      console.log(`Campaña enviada: ${id} → ${temas.join(', ')}`);
    } catch (err) {
      await marcar('error', err instanceof Error ? err.message : String(err));
    }
  }
}

// ---------------------------------------------------------------------------
// Lógica principal
// ---------------------------------------------------------------------------

type Plan = 'esperar' | 'enviar' | 'descartar';

function planear(a: Anuncio, now: Date): Plan {
  if (!a.publicarEn) return 'descartar';
  if (a.publicarEn.getTime() > now.getTime()) return 'esperar'; // programado a futuro
  if (now.getTime() - a.publicarEn.getTime() > MAX_ANTIGUEDAD_MS) return 'descartar';
  if (!a.audiencias.some((t) => (TEMAS_VALIDOS as readonly string[]).includes(t))) return 'descartar';
  if (a.intentos >= MAX_INTENTOS) return 'descartar';
  return 'enviar';
}

export async function run(env: Env, now = new Date()): Promise<{ enviados: number; descartados: number; fallos: number }> {
  const resumen = { enviados: 0, descartados: 0, fallos: 0 };
  const token = await getAccessToken(env);
  const pendientes = await buscarPendientes(env, token);
  const dry = env.DRY_RUN === 'true';
  let procesados = 0;

  for (const doc of pendientes) {
    if (procesados >= MAX_POR_CORRIDA) break;
    const a = leerAnuncio(doc);
    const plan = planear(a, now);
    if (plan === 'esperar') continue;
    procesados++;

    if (dry) {
      console.log(`[DRY_RUN] ${a.id} "${a.titulo}" → ${plan}`);
      continue;
    }

    // 1) Reclamar: se marca como notificado ANTES de enviar. Si otra ejecución ya lo
    //    reclamó, el PATCH falla por la precondición y este anuncio se omite.
    const reclamado = await parchear(
      env,
      token,
      a.id,
      { notificado: { booleanValue: true }, notificadoEn: { timestampValue: now.toISOString() } },
      ['notificado', 'notificadoEn'],
      doc.updateTime
    );
    if (!reclamado) continue;

    if (plan === 'descartar') {
      console.log(`Descartado (sin push): ${a.id} "${a.titulo}"`);
      resumen.descartados++;
      continue;
    }

    // 2) Enviar. Si falla, se devuelve a "pendiente" para reintentar en el siguiente minuto.
    const temas = temasDestino(a.audiencias, a.segmentos);
    try {
      await enviarPush(env, token, a, temas);
      console.log(`Push enviado: ${a.id} "${a.titulo}" → ${temas.join(', ')}`);
      resumen.enviados++;
    } catch (err) {
      console.error(`Falló el push de ${a.id}:`, err instanceof Error ? err.message : err);
      resumen.fallos++;
      await parchear(
        env,
        token,
        a.id,
        {
          notificado: { booleanValue: false },
          notificacionIntentos: { integerValue: String(a.intentos + 1) },
        },
        ['notificado', 'notificadoEn', 'notificacionIntentos'] // notificadoEn sin valor = se borra
      );
    }
  }

  return resumen;
}

export default {
  async scheduled(_controller: unknown, env: Env, ctx: { waitUntil(p: Promise<unknown>): void }) {
    ctx.waitUntil(
      procesarCampanas(env).catch((err) => console.error('Error en campañas:', String(err)))
    );
    ctx.waitUntil(
      run(env).then(
        (r) => {
          if (r.enviados || r.descartados || r.fallos) console.log('Resumen:', JSON.stringify(r));
        },
        (err) => console.error('Error en la corrida:', err instanceof Error ? err.message : err)
      )
    );
  },

  // No hay endpoints públicos: el Worker solo trabaja por cron.
  async fetch(): Promise<Response> {
    return new Response('Not found', { status: 404 });
  },
};