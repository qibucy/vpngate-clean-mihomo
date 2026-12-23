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
    // chained OpenVPN handshake (front ~1s + TLS + auth) exceeds default 5s delay
    // test; lazy so the 10 nodes do not all re-handshake through the single
    // front every interval and congest it (whole-group test timed out)
    tail = tail.replace('type: url-test', 'type: url-test\n    timeout: 15000\n    lazy: true');
    tail = tail.replace('tolerance: 120', 'tolerance: 50');
    // url-test every 300s re-handshakes OpenVPN through the single front and
    // steals bandwidth from real traffic; 600s + lazy is enough
    tail = tail.replace('interval: 300', 'interval: 600');
    // GEOIP,CN needs a geoip db download + local resolve (poisoned DNS made
    // foreign sites resolve wrong and hang); use suffix rule instead, and
    // reject QUIC (UDP/443) so YouTube falls back to TCP instead of stalling
    // on UDP-over-TCP-OpenVPN
    tail = tail.replace('  - GEOIP,CN,DIRECT\n',
      // captured global IPv6 must never exit direct (real Chengdu address
      // leaked that way) nor via the IPv4-only OpenVPN chain: reject it so
      // apps fall back to IPv4 fake-ip -> proxy. LAN/loopback v6 stays direct.
      '  - IP-CIDR6,::1/128,DIRECT,no-resolve\n' +
      '  - IP-CIDR6,fc00::/7,DIRECT,no-resolve\n' +
      '  - IP-CIDR6,fe80::/10,DIRECT,no-resolve\n' +
      '  - IP-CIDR6,::/0,REJECT,no-resolve\n' +
      '  - DOMAIN-SUFFIX,cn,DIRECT\n' +
      '  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT\n');
    // Top-level ipv6 MUST be true or TUN does not capture IPv6 at all and
    // the browser's real IPv6 goes straight out the physical NIC (upstream
    // ships ipv6: false). dns.ipv6 stays false below so no AAAA is handed
    // out; capture-then-reject above is the safety net for DoH/cache AAAA.
    // NOTE: Clash Verge GUI "IPv6" switch overrides this field, it must
    // also be ON in Settings, otherwise this fix cannot take effect.
    if (/^ipv6:\s*(true|false)\s*$/m.test(head)) {
      head = head.replace(/^ipv6:\s*(true|false)\s*$/m, 'ipv6: true');
    } else {
      head = 'ipv6: true\n' + head;
    }
    if (!/^proxies:\s*$/m.test(head)) return new Response('no proxies in upstream', { status: 502 });
    // DNS + sniffer: upstream config had no dns section at all, so the client
    // used local (poisoned) DNS. fake-ip makes apps hand the domain to
    // mihomo and the exit resolves it; domestic DoH only bootstraps names.
    const dnsBlock = [
      // TUN settings (enable itself stays under the client's GUI toggle):
      // inet6-address + auto-route make TUN capture IPv6 too, strict-route
      // blocks Windows multi-homed DNS leaks, dns-hijack forces port-53
      // into mihomo fake-ip DNS. Verge GUI-saved TUN fields override these.
      'tun:',
      '  stack: mixed',
      '  auto-route: true',
      '  auto-detect-interface: true',
      '  strict-route: true',
      '  dns-hijack:',
      '    - any:53',
      '    - tcp://any:53',
      '  inet6-address: [fdfe:dcba:9876::1/126]',
      'dns:',
      '  enable: true',
      '  listen: 127.0.0.1:1053',
      '  ipv6: false',
      '  enhanced-mode: fake-ip',
      '  fake-ip-range: 198.18.0.1/16',
      '  fake-ip-filter:',
      '    - "*.lan"',
      '    - "*.local"',
      '    - "+.msftconnecttest.com"',
      '    - "+.msftncsi.com"',
      '  default-nameserver:',
      '    - 223.5.5.5',
      '    - 119.29.29.29',
      '  proxy-server-nameserver:',
      '    - https://dns.alidns.com/dns-query',
      '    - https://doh.pub/dns-query',
      '  nameserver:',
      '    - https://dns.alidns.com/dns-query',
      '    - https://doh.pub/dns-query',
      'sniffer:',
      '  enable: true',
      '  sniff:',
      '    TLS:',
      '      ports: [443, 8443]',
      '    HTTP:',
      '      ports: [80, 8080-8880]',
      'keep-alive-interval: 15',
      ''
    ].join('\n');
    head = head.replace(/^proxies:\s*$/m, dnsBlock + 'proxies:');
    const first = head.match(/^(\s*)-\s+name:/m);
    const ind = first ? first[1] : '  ';
    const f = ind + '  ';
    // VPNGate SoftEther servers expect auth-user-pass vpn/vpn on top of cert;
    // legacy AES-128-CBC needs data-ciphers fallback in Mihomo.
    // mtu 1380 (raised from 1280 for less per-packet overhead; still below
    // the 1500 that stalled): triple encapsulation (OpenVPN/TCP inside VLESS/WS/TLS) with
    // default 1500 passed small delay-test packets but stalled real pages
    // (PMTU blackhole). remote-dns-resolve + bbr help high-latency chain.
    head = head.replace(/^(\s*)-\s+name:(.*)$/gm, (m, indent, rest) => indent + '- name:' + rest +
      '\n' + indent + '  dialer-proxy: CFNEW-FRONT' +
      '\n' + indent + '  username: vpn' +
      '\n' + indent + '  password: vpn' +
      '\n' + indent + '  handshake-timeout: 30' +
      '\n' + indent + '  mtu: 1380' +
      '\n' + indent + '  remote-dns-resolve: true' +
      '\n' + indent + '  dns: [1.1.1.1, 8.8.8.8]' +
      '\n' + indent + '  ip-stack:' +
      '\n' + indent + '    congestion-controller: bbr' +
      '\n' + indent + '  data-ciphers-fallback: AES-128-CBC');
    const host = env.FRONT_HOST || 'cfnew.pub.kz.ci';
    // FRONT_SERVER may be a preferred Cloudflare IP/domain (优选) while
    // SNI/Host stay on the real hostname; defaults to the hostname itself
    const server = env.FRONT_SERVER || host;
    const path = env.FRONT_PATH || '/?ed=2560';
    const front = [
      ind + '- name: CFNEW-FRONT',
      f + 'type: vless',
      f + 'server: ' + server,
      f + 'port: 443',
      f + 'uuid: ' + env.FRONT_UUID,
      f + 'network: ws',
      f + 'tls: true',
      f + 'udp: true',
      f + 'tfo: true',
      f + 'client-fingerprint: chrome',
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
      'profile-update-interval': '6',
      'Cache-Control': 'no-store',
      'Content-Disposition': 'attachment; filename=chain.yaml'
    } });
  }
};
