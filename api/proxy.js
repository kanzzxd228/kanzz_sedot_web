// API kanzzsedotweb.id — simpan di api/proxy.js

// Cuma domain ini yang boleh diambil. Tambah sesuai kebutuhan.
const BOLEH = ['jsonplaceholder.typicode.com'];
const MAKS = 4 * 1024 * 1024; // 4 MB

export default async function handler(req, res) {
  const tolak = (kode, pesan) => res.status(kode).send(pesan);

  if (req.method !== 'GET') return tolak(405, 'cuma bisa GET bre');

  // Nahan website lain numpang lewat browser (bukan pengaman mutlak)
  const site = req.headers['sec-fetch-site'];
  if (site && site !== 'same-origin') return tolak(403, 'jangan numpang API orang');

  let target;
  try {
    target = new URL(req.query.url);
  } catch {
    return tolak(400, 'url nya kosong atau ngaco');
  }
  if (target.protocol !== 'https:' || target.port || !BOLEH.includes(target.hostname)) {
    return tolak(403, 'domain ga diizinin');
  }

  try {
    const r = await fetch(target, {
      redirect: 'error',
      signal: AbortSignal.timeout(8000),
      headers: { 'User-Agent': 'kanzzsedotweb/1.0' },
    });

    // Baca bertahap, stop kalau kegedean
    const potongan = [];
    let total = 0;
    for await (const chunk of r.body ?? []) {
      total += chunk.length;
      if (total > MAKS) return tolak(413, 'file kegedean, maks 4 MB');
      potongan.push(chunk);
    }

    res.setHeader('Content-Type', r.headers.get('content-type') || 'application/octet-stream');
    // Biar HTML dari luar ga bisa jalanin script di domain kamu
    res.setHeader('Content-Security-Policy', 'sandbox');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    return res.status(r.status).send(Buffer.concat(potongan));
  } catch {
    return tolak(502, 'gagal ambil data dari tujuan');
  }
}
