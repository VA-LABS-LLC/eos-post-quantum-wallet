import React, {useEffect, useRef, useState} from 'react'
import {NativeModules, Pressable, ScrollView, StyleSheet, Text, View} from 'react-native'
import {createKey, deleteKey, installPqKeys, listKeys, pqTypes, signDigest} from 'react-native-pq-prototype'
import {chainId, runChecks, transfer, vector} from './checks'

installPqKeys({chain: 'spring'})
const {Report} = NativeModules // the test app's own, writes Documents/result.txt and vectors.txt
const names = {MLDSA65: 'ML-DSA-65', SLHDSA128S: 'SLH-DSA', FNDSA512: 'FN-DSA-512', FNDSA1024: 'FN-DSA-1024', MLDSA44: 'ML-DSA-44', MLDSA87: 'ML-DSA-87', MAYO1: 'MAYO-1', MAYO2: 'MAYO-2'}

export default function App() {
    const [lines, setLines] = useState([]), [keys, setKeys] = useState([]), started = useRef(false)
    const log = (s) => { Report.write('result.txt', s); setLines((l) => [...l, s]) }
    const save = (s) => Report.write('vectors.txt', s)
    const refresh = async () => setKeys(await listKeys())
    const run = (what, f) => async () => { log(`… ${what}`); try { await f() } catch (e) { log(`✗ ${what}：${e.code ?? ''} ${e.message}`) } await refresh() }
    useEffect(() => {
        if (started.current) return
        started.current = true
        runChecks(log, save).catch((e) => log(`ERROR ${e.message}\n${String(e.stack).slice(0, 800)}`)).then(refresh).then(() => log('END'))
    }, [])
    const make = (type) => run(`新建 ${names[type]}`, async () => { const k = await createKey(type); log(`已创建 ${names[type]}（${k.storage === 'enclave' ? '安全芯片' : '系统钥匙串'}）`) })
    const sign = (k) => run(`签一笔 ${names[k.type]}`, async () => {
        const tx = transfer(1), digest = tx.signingDigest(chainId), t = performance.now()
        const sig = await signDigest(k.publicKey, digest, {reason: '签一笔测试转账'})
        log(`${sig.recoverDigest(digest).equals(k.publicKey) ? '✓' : '✗'} ${names[k.type]} 已签名，含确认身份 ${(performance.now() - t).toFixed(0)} 毫秒`)
        save(vector(k.type, k.publicKey, tx, sig))
    })
    return (
        <ScrollView contentContainerStyle={s.page}>
            <Text style={s.title}>PQ 钱包插件测试 · 第 3 版</Text>
            <Text style={s.note}>只是测试：不联网，钥匙不属于任何账户。</Text>
            <Text style={s.head}>新建钥匙（签名时要确认身份）</Text>
            <View style={s.row}>{pqTypes().map((t) => <Pressable key={t} style={s.button} onPress={make(t)}><Text style={s.label}>{names[t]}</Text></Pressable>)}</View>
            {keys.map((k) => (
                <View key={String(k.publicKey)} style={s.key}>
                    <Text style={s.mono}>{names[k.type]} · {k.storage === 'enclave' ? '安全芯片' : '系统钥匙串'}{'\n'}{String(k.publicKey)}</Text>
                    <View style={s.row}>
                        <Pressable style={s.button} onPress={sign(k)}><Text style={s.label}>签一笔</Text></Pressable>
                        <Pressable style={s.button} onPress={run(`删除 ${names[k.type]}`, async () => { if (await deleteKey(k.publicKey)) log(`已删除 ${names[k.type]}`) })}><Text style={s.label}>删除</Text></Pressable>
                    </View>
                </View>
            ))}
            {<View style={[s.row, s.head]}><Pressable style={s.button} onPress={run('全部删除', async () => {
                for (const k of await listKeys()) await deleteKey(k.publicKey)
                Report.clean()
                log(`剩下 ${(await listKeys()).length} 把`)
            })}><Text style={s.label}>全部删除</Text></Pressable></View>}
            <Text style={s.head}>记录</Text>
            <Text style={s.mono} selectable>{lines.join('\n')}</Text>
        </ScrollView>
    )
}
const s = StyleSheet.create({
    page: {padding: 16, paddingTop: 70, paddingBottom: 60, backgroundColor: '#fff', minHeight: '100%'}, title: {fontSize: 22, fontWeight: '600', color: '#111'}, note: {color: '#555', marginTop: 4},
    head: {marginTop: 18, marginBottom: 6, fontWeight: '600', color: '#111'}, row: {flexDirection: 'row', flexWrap: 'wrap', gap: 8}, button: {backgroundColor: '#1d4ed8', borderRadius: 8, paddingHorizontal: 12, paddingVertical: 9},
    label: {color: '#fff'}, key: {borderTopWidth: 1, borderColor: '#ddd', paddingVertical: 10, marginTop: 10, gap: 8}, mono: {fontFamily: 'Menlo', fontSize: 11, color: '#111'},
})
