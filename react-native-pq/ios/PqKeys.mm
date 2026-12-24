// The key store and the synchronous functions. Private keys are made, kept and used here; no method returns one.
//
// Store: two Keychain items per key, for this device only, never in a backup or in iCloud; account: the public key as text.
//   INFO    {type, storage, protection, created, public key} as JSON
//   SECRET  'keychain': the private key   'enclave': the key as the Secure Enclave encrypted it (PqEnclave.swift)
// With 'userPresence' the system itself ties the secret, or the enclave's key, to Face ID, Touch ID or the passcode.
// Two items, because the system may ask for Face ID whenever a locked item is looked at, not only when its data is read.
#import "PqKeys.h"
#import <CommonCrypto/CommonDigest.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#import <jsi/jsi.h>
#import <atomic>
#import <time.h>
#import "pq_native.h"
#if __has_include("PqKeys-Swift.h")
#import "PqKeys-Swift.h"
#else
#import <PqKeys/PqKeys-Swift.h>
#endif

using namespace facebook;

static NSString* const INFO = @"pq-keys-prototype.info";
static NSString* const SECRET = @"pq-keys-prototype.secret";
static const pq_algorithm* find(const char* name) {
    for (const auto& a : pq_algorithms) if (!strcmp(a.name, name)) return &a;
    return nullptr;
}
static void wipe(void* p, size_t n) { volatile uint8_t* v = (volatile uint8_t*)p; while (n--) *v++ = 0; }
struct Secret { // bytes that do not outlive their use
    std::vector<uint8_t> b;
    explicit Secret(size_t n) : b(n) {}
    ~Secret() { wipe(b.data(), b.size()); }
};

// ---------------------------------------------------------------- synchronous: checking signatures, key text
struct Bytes : jsi::MutableBuffer {
    std::vector<uint8_t> b;
    explicit Bytes(size_t n) : b(n) {}
    size_t size() const override { return b.size(); }
    uint8_t* data() override { return b.data(); }
};
struct View { const uint8_t* data; size_t size; };
static View view(jsi::Runtime& rt, const jsi::Value& v) {
    auto o = v.asObject(rt);
    auto buffer = o.getPropertyAsObject(rt, "buffer").getArrayBuffer(rt);
    const double offset = o.getProperty(rt, "byteOffset").asNumber(), length = o.getProperty(rt, "byteLength").asNumber();
    // a plain object can claim anything here
    if (!(offset >= 0 && length >= 0 && offset + length <= double(buffer.size(rt)))) throw jsi::JSError(rt, "pq: not a Uint8Array");
    return {buffer.data(rt) + size_t(offset), size_t(length)};
}
static void arguments(jsi::Runtime& rt, size_t n, size_t expected) { if (n != expected) throw jsi::JSError(rt, "pq: wrong number of arguments"); }

static jsi::Value verify(jsi::Runtime& rt, const jsi::Value&, const jsi::Value* a, size_t n) {
    arguments(rt, n, 4);
    const pq_algorithm* g = find(a[0].asString(rt).utf8(rt).c_str());
    const View pub = view(rt, a[1]), digest = view(rt, a[2]), sig = view(rt, a[3]);
    return jsi::Value(g && pub.size == g->public_key && digest.size == 32 && sig.size == g->signature && g->verify(sig.data, sig.size, digest.data, 32, pub.data));
}
static jsi::Value encode(jsi::Runtime& rt, const jsi::Value&, const jsi::Value* a, size_t n) {
    arguments(rt, n, 2);
    const View d = view(rt, a[0]);
    std::vector<char> out(pq_base58_text_size(d.size));
    const size_t size = pq_base58_encode(out.data(), d.data, d.size, a[1].asString(rt).utf8(rt).c_str());
    if (!size) throw jsi::JSError(rt, "pq: no memory");
    return jsi::String::createFromAscii(rt, out.data(), size);
}
static jsi::Value decode(jsi::Runtime& rt, const jsi::Value&, const jsi::Value* a, size_t n) {
    arguments(rt, n, 2);
    const std::string in = a[0].asString(rt).utf8(rt);
    if (in.size() > 20000) throw jsi::JSError(rt, "Invalid Base58 length");
    auto out = std::make_shared<Bytes>(in.size() + 1);
    size_t size = 0;
    switch (pq_base58_decode(out->data(), &size, in.data(), in.size(), a[1].asString(rt).utf8(rt).c_str())) {
    case PQ_BASE58_OK: break;
    case PQ_BASE58_CHARACTER: throw jsi::JSError(rt, "Invalid Base58 character encountered");
    case PQ_BASE58_CHECKSUM: throw jsi::JSError(rt, "Checksum mismatch");
    default: throw jsi::JSError(rt, "pq: no memory");
    }
    out->b.resize(size);
    return rt.global().getPropertyAsFunction(rt, "Uint8Array").callAsConstructor(rt, jsi::ArrayBuffer(rt, out));
}

// ---------------------------------------------------------------- the key store
static NSString* text(NSString* kind, NSString* type, const uint8_t* data, size_t size) {
    std::vector<char> out(pq_base58_text_size(size));
    if (!pq_base58_encode(out.data(), data, size, type.UTF8String)) return nil;
    return [NSString stringWithFormat:@"%@_%@_%s", kind, type, out.data()];
}
// what the chain stores: SHA-256 of the public key, for SLH-DSA the 32-byte key itself
static NSString* publicText(NSString* type, NSData* full) {
    uint8_t id[CC_SHA256_DIGEST_LENGTH];
    if ([type isEqual:@"SLHDSA128S"]) memcpy(id, full.bytes, sizeof id);
    else CC_SHA256(full.bytes, (CC_LONG)full.length, id);
    return text(@"PUB", type, id, sizeof id);
}
static NSMutableDictionary* item(NSString* service, NSString* account) {
    NSMutableDictionary* q = [@{(id)kSecClass: (id)kSecClassGenericPassword, (id)kSecAttrService: service, (id)kSecAttrSynchronizable: @NO} mutableCopy];
    if (account) q[(id)kSecAttrAccount] = account;
    // nothing here may open a prompt; sign() alone puts another context in
    LAContext* silent = [LAContext new];
    silent.interactionNotAllowed = YES;
    q[(id)kSecUseAuthenticationContext] = silent;
    return q;
}
static NSDictionary* describe(NSDictionary* attributes) { // nil for an item that is not one of ours
    NSData* generic = attributes[(id)kSecValueData];
    NSDictionary* d = generic ? [NSJSONSerialization JSONObjectWithData:generic options:0 error:nil] : nil;
    if (![d isKindOfClass:NSDictionary.class]) return nil;
    for (NSString* k in @[@"type", @"storage", @"protection", @"full"]) if (![d[k] isKindOfClass:NSString.class]) return nil;
    if (!find([d[@"type"] UTF8String]) || ![d[@"created"] isKindOfClass:NSNumber.class]) return nil;
    NSMutableDictionary* m = [d mutableCopy];
    m[@"publicKey"] = attributes[(id)kSecAttrAccount];
    return m;
}
static NSDictionary* shown(NSDictionary* d) { return [d dictionaryWithValuesForKeys:@[@"publicKey", @"type", @"storage", @"protection", @"created"]]; }

static NSError* problem(NSString* code, NSString* message) { return [NSError errorWithDomain:@"PqKeys" code:0 userInfo:@{@"code": code, NSLocalizedDescriptionKey: message}]; }
static NSError* keychainProblem(OSStatus s, NSString* step) {
    switch (s) {
    case errSecItemNotFound: return problem(@"not_found", @"This phone has no such key");
    case errSecUserCanceled: return problem(@"cancelled", @"Cancelled");
    case errSecInteractionNotAllowed: return problem(@"locked", @"The phone is locked");
    case errSecAuthFailed: return problem(@"authentication", [NSString stringWithFormat:@"The Keychain refused to %@ the key: not authenticated", step]);
    default: return problem(@"keychain", [NSString stringWithFormat:@"The Keychain could not %@ the key: error %d", step, (int)s]);
    }
}
static NSError* authenticationProblem(NSError* e) {
    if ([e.domain isEqual:LAErrorDomain]) switch (e.code) {
    case LAErrorUserCancel: case LAErrorAppCancel: case LAErrorSystemCancel: return problem(@"cancelled", @"Cancelled");
    case LAErrorPasscodeNotSet: return problem(@"no_passcode", @"Set a passcode on this phone first");
    case LAErrorNotInteractive: return problem(@"locked", @"The app is not in front");
    }
    return problem(@"authentication", e.localizedDescription ?: @"Authentication failed");
}
static BOOL hasPasscode(void) { return [[LAContext new] canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:nil]; }

static NSDictionary* create(NSString* type, NSString* protection, NSError** error) {
    const pq_algorithm* g = find(type.UTF8String);
    const BOOL presence = [protection isEqual:@"userPresence"];
    if (!g) return *error = problem(@"unsupported", @"Unknown key type"), nil;
    if (!presence && ![protection isEqual:@"unlocked"]) return *error = problem(@"unsupported", @"Unknown protection"), nil;
    if (presence && !hasPasscode()) return *error = problem(@"no_passcode", @"Set a passcode on this phone first"), nil;
    const BOOL enclave = [PqEnclave supports:type];
    const CFStringRef when = presence ? kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly : kSecAttrAccessibleWhenUnlockedThisDeviceOnly;

    NSData *full, *secret;
    if (enclave) {
        const SecAccessControlCreateFlags flags = kSecAccessControlPrivateKeyUsage | (presence ? kSecAccessControlUserPresence : 0);
        id access = CFBridgingRelease(SecAccessControlCreateWithFlags(nullptr, when, flags, nullptr));
        NSArray<NSData*>* made = access ? [PqEnclave create:type access:(__bridge SecAccessControlRef)access error:error] : nil;
        if (!made) return *error = problem(@"enclave", (*error).localizedDescription ?: @"The Secure Enclave made no key"), nil;
        full = made[0]; secret = made[1];
    } else {
        std::vector<uint8_t> pk(g->public_key), sig(g->signature);
        Secret sk(g->secret_key);
        const uint8_t digest[32] = {1};
        // a key that cannot sign must not reach an account
        if (!g->keygen(pk.data(), sk.b.data()) || !g->sign(sig.data(), sig.size(), digest, 32, sk.b.data()) || !g->verify(sig.data(), sig.size(), digest, 32, pk.data()))
            return *error = problem(@"failed", @"Key generation failed"), nil;
        full = [NSData dataWithBytes:pk.data() length:pk.size()];
        secret = [NSMutableData dataWithBytes:sk.b.data() length:sk.b.size()];
    }
    if (full.length != g->public_key) return *error = problem(@"failed", @"Wrong public key size"), nil;

    NSDictionary* d = @{@"type": type, @"storage": enclave ? @"enclave" : @"keychain", @"protection": protection,
                        @"created": @((long long)NSDate.date.timeIntervalSince1970), @"full": [full base64EncodedStringWithOptions:0]};
    NSString* name = publicText(type, full);
    NSMutableDictionary* q = item(SECRET, name);
    [q removeObjectForKey:(id)kSecUseAuthenticationContext]; // adding never asks
    q[(id)kSecValueData] = secret;
    if (presence && !enclave) {
        // the enclave's blob needs no lock of its own: the enclave asks before it uses the key
        q[(id)kSecAttrAccessControl] = CFBridgingRelease(SecAccessControlCreateWithFlags(nullptr, when, kSecAccessControlUserPresence, nullptr));
    } else q[(id)kSecAttrAccessible] = (__bridge id)when;
    OSStatus s = SecItemAdd((__bridge CFDictionaryRef)q, nullptr);
    if (!enclave) wipe(((NSMutableData*)secret).mutableBytes, secret.length);
    if (s != errSecSuccess) return *error = keychainProblem(s, @"store"), nil;

    NSMutableDictionary* info = item(INFO, name);
    [info removeObjectForKey:(id)kSecUseAuthenticationContext]; // adding never asks
    info[(id)kSecValueData] = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
    info[(id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
    s = SecItemAdd((__bridge CFDictionaryRef)info, nullptr);
    if (s != errSecSuccess) {
        SecItemDelete((__bridge CFDictionaryRef)item(SECRET, name)); // nobody could find it
        return *error = keychainProblem(s, @"store"), nil;
    }
    return shown(describe(info));
}

static NSDictionary* look(NSString* publicKey, NSError** error) {
    NSMutableDictionary* q = item(INFO, publicKey);
    q[(id)kSecReturnAttributes] = q[(id)kSecReturnData] = @YES;
    CFTypeRef r = nullptr;
    const OSStatus s = SecItemCopyMatching((__bridge CFDictionaryRef)q, &r);
    if (s != errSecSuccess) return *error = keychainProblem(s, @"find"), nil;
    NSDictionary* d = describe(CFBridgingRelease(r));
    if (!d) *error = problem(@"not_found", @"This phone has no such key");
    return d;
}
static NSArray* list(NSError** error) {
    NSMutableDictionary* q = item(INFO, nil);
    q[(id)kSecReturnAttributes] = q[(id)kSecReturnData] = @YES;
    q[(id)kSecMatchLimit] = (id)kSecMatchLimitAll;
    CFTypeRef r = nullptr;
    const OSStatus s = SecItemCopyMatching((__bridge CFDictionaryRef)q, &r);
    if (s == errSecItemNotFound) return @[];
    if (s != errSecSuccess) return *error = keychainProblem(s, @"list"), nil;
    NSMutableArray* all = [NSMutableArray new];
    for (NSDictionary* a in (NSArray*)CFBridgingRelease(r)) if (NSDictionary* d = describe(a)) [all addObject:shown(d)];
    return all;
}

// Two requests at once would put two prompts over each other, and a person could not tell which one they confirm.
static std::atomic_flag signing = ATOMIC_FLAG_INIT;
struct OneAtATime {
    const bool mine = !signing.test_and_set();
    ~OneAtATime() { if (mine) signing.clear(); }
};
#if DEBUG
#define STEP(name) do { const uint64_t t = clock_gettime_nsec_np(CLOCK_UPTIME_RAW); [NSNotificationCenter.defaultCenter postNotificationName:@"PqKeysStep" object:[NSString stringWithFormat:@"   %s: %.0f ms", name, (t - last) / 1e6]]; last = t; } while (0)
#else
#define STEP(name) do {} while (0)
#endif

static NSString* sign(NSString* publicKey, NSString* hex, NSString* reason, NSError** error) {
    OneAtATime turn;
    if (!turn.mine) return *error = problem(@"busy", @"Another signature is waiting for the user"), nil;
    __unused uint64_t last = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    uint8_t digest[32];
    NSCharacterSet* other = [NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdefABCDEF"].invertedSet;
    if (hex.length != 64 || [hex rangeOfCharacterFromSet:other].location != NSNotFound) return *error = problem(@"digest", @"A digest is 32 bytes"), nil;
    for (int i = 0; i < 32; i++) digest[i] = (uint8_t)strtoul([hex substringWithRange:NSMakeRange(2 * i, 2)].UTF8String, nullptr, 16);

    NSDictionary* d = look(publicKey, error);
    if (!d) return nil;
    STEP("found");
    const pq_algorithm* g = find([d[@"type"] UTF8String]);
    NSData* full = [[NSData alloc] initWithBase64EncodedString:d[@"full"] options:0];
    if (full.length != g->public_key || ![publicText(d[@"type"], full) isEqual:publicKey]) return *error = problem(@"failed", @"The stored key is damaged"), nil;

    LAContext* context = [LAContext new];
    context.localizedReason = reason.length ? reason : @"Sign a transaction";
    const BOOL inEnclave = [d[@"storage"] isEqual:@"enclave"];
    if (inEnclave && [d[@"protection"] isEqual:@"userPresence"]) {
        // The enclave accepts a context confirmed here. A Keychain item does not: it asks by itself when it is read below,
        // and asking here too would show Face ID twice.
        __block NSError* e = nil;
        __block BOOL ok = NO;
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        [context evaluatePolicy:LAPolicyDeviceOwnerAuthentication localizedReason:context.localizedReason reply:^(BOOL success, NSError* failure) {
            ok = success; e = failure; dispatch_semaphore_signal(done);
        }];
        dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
        STEP(ok ? "confirmed" : "not confirmed");
        if (!ok) return *error = authenticationProblem(e), nil;
    }

    NSMutableDictionary* q = item(SECRET, publicKey);
    q[(id)kSecReturnData] = @YES;
    q[(id)kSecUseAuthenticationContext] = context;
    CFTypeRef r = nullptr;
    const OSStatus s = SecItemCopyMatching((__bridge CFDictionaryRef)q, &r);
    STEP(s == errSecSuccess ? "read" : "not read");
    if (s != errSecSuccess) return *error = keychainProblem(s, @"read"), nil;
    NSData* stored = CFBridgingRelease(r);

    std::vector<uint8_t> sig(g->signature);
    BOOL ok = NO;
    if (inEnclave) {
        NSData* made = [PqEnclave sign:d[@"type"] blob:stored digest:[NSData dataWithBytes:digest length:32] context:context error:error];
        if (!made) return *error = problem(@"enclave", (*error).localizedDescription ?: @"The Secure Enclave did not sign"), nil;
        if (made.length == sig.size()) { memcpy(sig.data(), made.bytes, sig.size()); ok = YES; }
    } else if (stored.length == g->secret_key) {
        ok = g->sign(sig.data(), sig.size(), digest, 32, (const uint8_t*)stored.bytes);
        wipe((void*)stored.bytes, stored.length); // our copy, nobody else reads it
    }
    // a faulty signature can reveal key material in these schemes, so none leaves unchecked
    if (!ok || !g->verify(sig.data(), sig.size(), digest, 32, (const uint8_t*)full.bytes)) return *error = problem(@"failed", @"Signing failed"), nil;
    STEP("signed");
    sig.insert(sig.begin(), (const uint8_t*)full.bytes, (const uint8_t*)full.bytes + full.length);
    return text(@"SIG", d[@"type"], sig.data(), sig.size());
}

// Some of the algorithms need more stack than the 512 KB of a dispatch queue's thread.
static void work(RCTPromiseResolveBlock resolve, RCTPromiseRejectBlock reject, id (^f)(NSError**)) {
    NSThread* t = [[NSThread alloc] initWithBlock:^{
        @autoreleasepool {
            NSError* error = nil;
            id result = f(&error);
            if (result) resolve(result);
            else reject(error.userInfo[@"code"] ?: @"failed", error.localizedDescription ?: @"Failed", error);
        }
    }];
    t.stackSize = 2 << 20;
    t.qualityOfService = NSQualityOfServiceUserInitiated;
    [t start];
}

@implementation PqKeys
RCT_EXPORT_MODULE(PqKeys)

- (void)installJSIBindingsWithRuntime:(jsi::Runtime&)rt callInvoker:(const std::shared_ptr<react::CallInvoker>&)invoker {
    jsi::Object o(rt);
    const struct { const char* name; unsigned n; jsi::HostFunctionType f; } all[] = {{"verify", 4, verify}, {"encode", 2, encode}, {"decode", 2, decode}};
    for (const auto& x : all) o.setProperty(rt, x.name, jsi::Function::createFromHostFunction(rt, jsi::PropNameID::forAscii(rt, x.name), x.n, x.f));
    rt.global().setProperty(rt, "__pqKeys", o);
}
- (std::shared_ptr<react::TurboModule>)getTurboModule:(const react::ObjCTurboModule::InitParams&)params {
    return std::make_shared<react::NativePqKeysSpecJSI>(params);
}

- (void)support:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    resolve(@{@"enclave": @([PqEnclave supports:@"MLDSA65"]), @"passcode": @(hasPasscode())});
}
- (void)create:(NSString*)type protection:(NSString*)protection resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    work(resolve, reject, ^id(NSError** e) { return create(type, protection, e); });
}
- (void)list:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    work(resolve, reject, ^id(NSError** e) { return list(e); });
}
- (void)remove:(NSString*)publicKey resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    work(resolve, reject, ^id(NSError** e) {
        BOOL found = NO;
        for (NSString* service in @[SECRET, INFO]) { // in this order: what is listed can still be deleted
            const OSStatus s = SecItemDelete((__bridge CFDictionaryRef)item(service, publicKey));
            if (s != errSecSuccess && s != errSecItemNotFound) return *e = keychainProblem(s, @"delete"), nil;
            found = found || s == errSecSuccess;
        }
        return @(found);
    });
}
- (void)sign:(NSString*)publicKey digest:(NSString*)digest reason:(NSString*)reason resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    work(resolve, reject, ^id(NSError** e) { return sign(publicKey, digest, reason, e); });
}
@end
