const dns = require('dns').promises;
const net = require('net');

const blocked = new net.BlockList();
for (const [a, p] of [['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],['172.16.0.0',12],['192.168.0.0',16],['224.0.0.0',3]]) blocked.addSubnet(a, p, 'ipv4');

async function check(u) {
  const host = u.hostname.replace(/\.$/, '');
  // web sendiri tidak boleh disedot
  if (/^kanzzsedotwebid(-[a-z0-9-]+)?\.vercel\.app$/.test(host)) throw new Error('web ini tidak bisa disedot');
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error('protokol ditolak');
  const list = await dns.lookup(u.hostname.replace(/^\[|\]$/g, ''), { all: true });
  for (const { address, family } of list) {
    // IPv6: hanya alamat publik (2000::/3)
    if (family === 6 ? !/^[23]/.test(address) : blocked.check(address)) throw new Error('alamat ditolak');
  }
}

module.exports = async (req, res) => {
  try {
    let url = new URL(req.query.url);
    let r;
    for (let i = 0; i < 5; i++) {
      await check(url);
      r = await fetch(url, { redirect: 'manual', headers: { 'user-agent': 'Mozilla/5.0' }, signal: AbortSignal.timeout(9000) });
      const next = r.status >= 300 && r.status < 400 && r.headers.get('location');
      if (!next) break;
      url = new URL(next, url);
    }
    if (!r.ok) return res.status(r.status >= 400 ? r.status : 502).send('gagal mengambil');
    res.setHeader('content-type', r.headers.get('content-type') || 'application/octet-stream');
    res.setHeader('content-security-policy', 'sandbox');
    res.send(Buffer.from(await r.arrayBuffer()));
  } catch (e) {
    res.status(400).send('gagal: ' + e.message);
  }
};
