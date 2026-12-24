// Bundles phone/js/entry.js the way React Native does: Metro and its Babel preset.
//   RN=<a React Native project with node_modules> node phone/bundle.mjs <output.js>
// Metro and Babel are only run from there; nothing is written into that project.
import {createRequire} from 'node:module'
import {existsSync} from 'node:fs'
import {join, resolve} from 'node:path'
import {fileURLToPath} from 'node:url'

const rn = resolve(process.env.RN), root = resolve(fileURLToPath(new URL('..', import.meta.url)))
const require = createRequire(join(rn, 'package.json'))
const Metro = require('metro')
const config = await Metro.loadConfig({projectRoot: root, resetCache: true}, {
    projectRoot: root, cacheStores: [],
    watchFolders: [join(rn, 'node_modules/metro-config/node_modules/metro-runtime'), join(rn, 'node_modules/metro-runtime')].filter(existsSync),
    resolver: {emptyModulePath: join(root, 'phone/js/empty.js'), unstable_enablePackageExports: true, useWatchman: false, sourceExts: ['js', 'json'], blockList: [/phone\/out\/.*/]},
    transformer: {asyncRequireModulePath: join(root, 'phone/js/empty.js'), babelTransformerPath: join(root, 'phone/babel-transformer.cjs'), unstable_allowRequireContext: false},
    serializer: {getPolyfills: () => [], getModulesRunBeforeMainModule: () => []},
})
await Metro.runBuild(config, {entry: 'phone/js/entry.js', out: resolve(process.argv[2]), platform: 'ios', dev: false, minify: false})
process.exit(0)
