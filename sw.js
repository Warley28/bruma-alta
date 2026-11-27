/* Bruma Alta · cofre: entrega as fotos e os vídeos das apresentações já decifrados,
   só para quem abriu a apresentação com a senha (a chave fica na sessão do navegador). */
const BASE = new URL(self.registration.scope).pathname;
const PROTEGIDO = new RegExp('^' + BASE.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '(?:(?:v2|v3|v4|mobile)/)?(?:img|video)/');
const MAGICO = [66, 82, 67, 79, 70, 82, 69, 49];   // "BRCOFRE1"
const TIPOS = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp', svg: 'image/svg+xml', mp4: 'video/mp4' };
let chave = null, chaveTexto = null;
const videos = new Map();

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('message', e => {
  const d = e.data || {};
  if (d.cofre === 'chave' && d.k) e.waitUntil(defineChave(d.k));
  if (d.cofre === 'sair') { chave = null; chaveTexto = null; videos.clear(); }
});

const bytes = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
async function defineChave(k) {
  if (k === chaveTexto) return;
  chave = await crypto.subtle.importKey('raw', bytes(k), 'AES-GCM', false, ['decrypt']);
  chaveTexto = k; videos.clear();
}
async function pedeChave() {
  const janelas = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
  for (const j of janelas) {
    const k = await new Promise(res => {
      const canal = new MessageChannel(); const t = setTimeout(() => res(null), 1500);
      canal.port1.onmessage = ev => { clearTimeout(t); res(ev.data && ev.data.k); };
      j.postMessage({ cofre: 'chave?' }, [canal.port2]);
    });
    if (k) { await defineChave(k); return true; }
  }
  return false;
}
async function decifra(url) {
  if (!chave && !(await pedeChave())) throw new Error('sem chave');
  const r = await fetch(url, { credentials: 'same-origin' });
  if (!r.ok) throw new Error('http ' + r.status);
  const b = new Uint8Array(await r.arrayBuffer());
  if (!MAGICO.every((v, i) => b[i] === v)) return b.buffer;          // arquivo comum, não cifrado
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.subarray(8, 20) }, chave, b.subarray(20));
}
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin || !PROTEGIDO.test(u.pathname)) return;
  e.respondWith((async () => {
    const url = u.origin + u.pathname;
    const ext = u.pathname.split('.').pop().toLowerCase();
    const tipo = TIPOS[ext] || 'application/octet-stream';
    try {
      let dados;
      if (ext === 'mp4') {
        if (!videos.has(url)) videos.set(url, decifra(url).catch(err => { videos.delete(url); throw err; }));
        dados = await videos.get(url);
      } else dados = await decifra(url);
      const total = dados.byteLength;
      const intervalo = e.request.headers.get('range');
      if (intervalo) {
        const m = /bytes=(\d*)-(\d*)/.exec(intervalo) || [];
        let ini = m[1] ? +m[1] : 0, fim = m[2] ? +m[2] : total - 1;
        if (!m[1] && m[2]) { ini = Math.max(0, total - +m[2]); fim = total - 1; }
        fim = Math.min(fim, total - 1);
        return new Response(dados.slice(ini, fim + 1), { status: 206, headers: {
          'Content-Type': tipo, 'Content-Range': `bytes ${ini}-${fim}/${total}`, 'Content-Length': String(fim - ini + 1), 'Accept-Ranges': 'bytes' } });
      }
      return new Response(dados, { status: 200, headers: { 'Content-Type': tipo, 'Content-Length': String(total), 'Accept-Ranges': 'bytes' } });
    } catch (err) {
      return new Response('', { status: 403, statusText: 'Acesso reservado' });
    }
  })());
});
