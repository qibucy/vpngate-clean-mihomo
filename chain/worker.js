export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname !== '/chain') return new Response('Not Found', { status: 404 });
    if (!env.TOKEN || url.searchParams.get('token') !== env.TOKEN) return new Response('Forbidden', { status: 403 });
    if (!env.FRONT_UUID) return new Response('front not configured', { status: 503 });
    const up = await fetch(env.VPNGATE_URL, { headers: { 'User-Agent': 'mihomo' } });
    if (!up.ok) return new Response('upstream ' + up.status, { status: 502 });
    let text = await up.text();
    const splitAt = text.indexOf('\nproxy-groups:');
    let head = splitAt >= 0 ? text.slice(0, splitAt) : text;
    const tail = splitAt >= 0 ? text.slice(splitAt) : '';
    if (!/^proxies:\s*$/m.test(head)) return new Response('no proxies in upstream', { status: 502 });
    head = head.replace(/^(\s*)-\s+name:(.*)$/gm, (m, indent, rest) => indent + '- name:' + rest + '\n' + indent + '  dialer-proxy: CFNEW-FRONT');
    const host = env.FRONT_HOST || 'cfnew.pub.kz.ci';
    const path = env.FRONT_PATH || '/?ed=2560';
    const front = [
      '  - name: CFNEW-FRONT',
      '    type: vless',
      '    server: ' + host,
      '    port: 443',
      '    uuid: ' + env.FRONT_UUID,
      '    network: ws',
      '    tls: true',
      '    udp: true',
      '    servername: ' + host,
      '    ws-opts:',
      '      path: "' + path + '"',
      '      headers:',
      '        Host: ' + host,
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
