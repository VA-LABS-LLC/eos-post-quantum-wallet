// Babel with React Native's preset, taken from the project that RN names
const {createRequire} = require('node:module')
const {join, resolve} = require('node:path')
const from = createRequire(join(resolve(process.env.RN), 'package.json'))
const {parseSync, transformFromAstSync} = from('@babel/core')
const preset = from.resolve('@react-native/babel-preset')
exports.transform = ({src, filename, options}) => {
    const common = {filename, babelrc: false, configFile: false, sourceType: 'unambiguous', caller: {name: 'metro', bundler: 'metro', platform: 'ios'}, presets: [[preset, {enableBabelRuntime: false, disableStaticViewConfigsCodegen: true}]]}
    const ast = parseSync(src, {...common, code: false})
    return {ast: transformFromAstSync(ast, src, {...common, ast: true, code: false}).ast}
}
