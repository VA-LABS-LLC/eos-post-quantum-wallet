// What Hermes lacks and React Native apps usually add. The app provides host: random, pq, now, log.
const host = globalThis.host
globalThis.crypto ??= {getRandomValues: (a) => (new Uint8Array(a.buffer, a.byteOffset, a.byteLength).set(host.random(a.byteLength)), a)}
globalThis.performance ??= {now: host.now}
globalThis.TextEncoder ??= class { encode(s) { return Uint8Array.from(unescape(encodeURIComponent(s)), (c) => c.charCodeAt(0)) } }
globalThis.TextDecoder ??= class { decode(b) { return decodeURIComponent(escape(Array.from(b, (x) => String.fromCharCode(x)).join(''))) } }
