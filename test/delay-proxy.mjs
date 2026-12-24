// TCP proxies that hold every byte back for a while, as distance does. argv: <one-way ms> <listen>:<target> ...
// Its own process, so that the test's signing does not hold the network up.
import net from 'node:net'

const [ms, ...links] = process.argv.slice(2)
for (const link of links) {
    const [listen, target] = link.split(':').map(Number)
    net.createServer((a) => {
        const b = net.connect(target, '127.0.0.1')
        for (const [from, to] of [[a, b], [b, a]]) {
            from.setNoDelay(true)
            from.on('data', (d) => setTimeout(() => to.destroyed || to.write(d), Number(ms)))
            from.on('error', () => {})
            from.on('close', () => setTimeout(() => to.destroy(), Number(ms)))
        }
    }).listen(listen, '127.0.0.1')
}
