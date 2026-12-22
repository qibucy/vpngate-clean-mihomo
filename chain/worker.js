export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname !== '/chain') return new Response('Not Found', { status: 404 });
    if (!env.TOKEN || url.searchParams.get('token') !== env.TOKEN) return new Response('Forbidden', { status: 403 });
    if (!env.FRONT_UUID) return new Response('front not configured', { status: 503 });
    const up = await fetch(env.VPNGATE_URL, { headers: { 'User-Agent': 'mihomo' } });
    if (!up.ok) return new Response('upstream ' + up.status, { status: 502 });
    const text = await up.text();
    const splitAt = text.indexOf('\nproxy-groups:');
    let head = splitAt >= 0 ? text.slice(0, splitAt) : text;
    let tail = splitAt >= 0 ? text.slice(splitAt) : '';
    // expose front node in select group so its delay can be tested alone
    tail = tail.replace('proxies: ["VPNGate-Auto",', 'proxies: ["VPNGate-Auto", "CFNEW-FRONT",');
    // chained OpenVPN handshake (front 1.4s + TLS + auth) exceeds default 5s delay test
    tail = tail.replace('type: url-test', 'type: url-test\n    timeout: 20000');
    if (!/^proxies:\s*$/m.test(head)) return new Response('no proxies in upstream', { status: 502 });
    const first = head.match(/^(\s*)-\s+name:/m);
    const ind = first ? first[1] : '  ';
    const f = ind + '  ';
    // VPNGate SoftEther servers expect auth-user-pass vpn/vpn on top of cert;
    // legacy AES-128-CBC needs data-ciphers fallback in Mihomo
    head = head.replace(/^(\s*)-\s+name:(.*)$/gm, (m, indent, rest) => indent + '- name:' + rest +
      '\n' + indent + '  dialer-proxy: CFNEW-FRONT' +
      '\n' + indent + '  username: vpn' +
      '\n' + indent + '  password: vpn' +
      '\n' + indent + '  handshake-timeout: 30' +
      '\n' + indent + '  data-ciphers-fallback: AES-128-CBC');
    const host = env.FRONT_HOST || 'cfnew.pub.kz.ci';
    const path = env.FRONT_PATH || '/?ed=2560';
    const front = [
      ind + '- name: CFNEW-FRONT',
      f + 'type: vless',
      f + 'server: ' + host,
      f + 'port: 443',
      f + 'uuid: ' + env.FRONT_UUID,
      f + 'network: ws',
      f + 'tls: true',
      f + 'udp: true',
      f + 'servername: ' + host,
      f + 'ws-opts:',
      f + '  path: "' + path + '"',
      f + '  headers:',
      f + '    Host: ' + host,
      ''
    ].join('\n');
    head = head.replace(/^proxies:\s*$/m, 'proxies:\n' + front);
    return new Response(head + tail, { headers: {
      'Content-Type': 'text/yaml; charset=utf-8',
      'profile-update-interval': '1',
      'Cache-Control': 'no-store',
      'Content-Disposition': 'attachment; filename=chain.yaml'
    } });
  }
};
