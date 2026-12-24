// What WharfKit expects and React Native lacks. A real wallet has its own for these.
globalThis.TextDecoder ??= class { decode(b) { return decodeURIComponent(escape(Array.from(b, (x) => String.fromCharCode(x)).join(''))) } }
// nothing here may draw randomness in JavaScript: keys come from the native key store
globalThis.crypto ??= {}
globalThis.crypto.getRandomValues ??= () => { throw new Error('no randomness in JavaScript') }
