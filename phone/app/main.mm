// A test app: runs the bundle of phone/js inside Hermes with the native algorithms of phone/native, shows the result on
// the screen, prints it, and writes Documents/result.txt and Documents/vectors.txt. No network, no stored keys.
#import <Security/SecRandom.h>
#import <UIKit/UIKit.h>
#import <sys/utsname.h>
#include <hermes/hermes.h>
#include <jsi/jsi.h>
#include <mach/mach_time.h>
#include <vector>
#include "pq_native.h"

using namespace facebook;

static UITextView* gView;
static NSMutableString* gText;
static NSString* path(NSString* name) {
    return [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES)[0] stringByAppendingPathComponent:name];
}
static void say(NSString* line) {
    printf("%s\n", line.UTF8String); fflush(stdout);
    dispatch_async(dispatch_get_main_queue(), ^{
        [gText appendFormat:@"%@\n", line];
        gView.text = gText;
        [gText writeToFile:path(@"result.txt") atomically:YES encoding:NSUTF8StringEncoding error:nil];
    });
}

struct Buffer : jsi::MutableBuffer {
    std::vector<uint8_t> b;
    explicit Buffer(size_t n) : b(n) {}
    ~Buffer() override { volatile uint8_t* p = b.data(); for (size_t i = 0; i < b.size(); i++) p[i] = 0; }
    size_t size() const override { return b.size(); }
    uint8_t* data() override { return b.data(); }
};
static jsi::Value wrap(jsi::Runtime& rt, std::shared_ptr<Buffer> b) {
    return rt.global().getPropertyAsFunction(rt, "Uint8Array").callAsConstructor(rt, jsi::ArrayBuffer(rt, b));
}
// the bytes of a Uint8Array, with its length checked against what the C code will read
static const uint8_t* bytes(jsi::Runtime& rt, const jsi::Value& v, size_t expected) {
    auto o = v.asObject(rt);
    size_t length = o.getProperty(rt, "byteLength").asNumber(), offset = o.getProperty(rt, "byteOffset").asNumber();
    if (length != expected) throw jsi::JSError(rt, "pq: wrong length");
    return o.getPropertyAsObject(rt, "buffer").getArrayBuffer(rt).data(rt) + offset;
}

static jsi::Value pq(jsi::Runtime& rt, const jsi::Value&, const jsi::Value* a, size_t n) {
    const std::string name = a[0].asString(rt).utf8(rt), op = a[1].asString(rt).utf8(rt);
    const pq_algorithm* g = nullptr;
    for (auto& x : pq_algorithms) if (name == x.name) g = &x;
    if (!g) throw jsi::JSError(rt, "pq: unknown algorithm");
    auto fail = [&](bool ok) { if (!ok) throw jsi::JSError(rt, "pq: " + name + " " + op + " failed"); };
    if (op == "keygen") {
        auto pk = std::make_shared<Buffer>(g->public_key), sk = std::make_shared<Buffer>(g->secret_key);
        fail(g->keygen(pk->data(), sk->data()));
        return jsi::Array::createWithElements(rt, wrap(rt, pk), wrap(rt, sk));
    }
    if (op == "publicKey" && n == 3 && g->publickey) {
        auto pk = std::make_shared<Buffer>(g->public_key);
        fail(g->publickey(pk->data(), bytes(rt, a[2], g->secret_key)));
        return wrap(rt, pk);
    }
    if (op == "sign" && n == 4) {
        auto sig = std::make_shared<Buffer>(g->signature);
        fail(g->sign(sig->data(), g->signature, bytes(rt, a[3], 32), 32, bytes(rt, a[2], g->secret_key)));
        return wrap(rt, sig);
    }
    if (op == "verify" && n == 5) {
        return jsi::Value(bool(g->verify(bytes(rt, a[4], g->signature), g->signature, bytes(rt, a[3], 32), 32, bytes(rt, a[2], g->public_key))));
    }
    throw jsi::JSError(rt, "pq: unknown operation");
}

static jsi::Value text(jsi::Runtime& rt, const jsi::Value&, const jsi::Value* a, size_t n) {
    if (n != 3) throw jsi::JSError(rt, "pq: three arguments");
    const std::string op = a[0].asString(rt).utf8(rt), type = a[2].asString(rt).utf8(rt);
    if (op == "encode") {
        const size_t length = a[1].asObject(rt).getProperty(rt, "byteLength").asNumber();
        std::vector<char> out(pq_base58_text_size(length));
        const size_t size = pq_base58_encode(out.data(), bytes(rt, a[1], length), length, type.c_str());
        if (!size) throw jsi::JSError(rt, "pq: no memory");
        return jsi::String::createFromAscii(rt, out.data(), size);
    }
    const std::string in = a[1].asString(rt).utf8(rt);
    if (in.size() > 20000) throw jsi::JSError(rt, "Invalid Base58 length");
    std::vector<uint8_t> out(in.size() + 1);
    size_t size = 0;
    switch (pq_base58_decode(out.data(), &size, in.data(), in.size(), type.c_str())) {
    case PQ_BASE58_OK: break;
    case PQ_BASE58_CHARACTER: throw jsi::JSError(rt, "Invalid Base58 character encountered");
    case PQ_BASE58_CHECKSUM: throw jsi::JSError(rt, "Checksum mismatch");
    default: throw jsi::JSError(rt, "pq: no memory");
    }
    auto b = std::make_shared<Buffer>(size);
    std::copy_n(out.data(), size, b->data());
    return wrap(rt, b);
}

static void run() {
    struct utsname u; uname(&u);
    NSString* model = [NSProcessInfo.processInfo.environment objectForKey:@"SIMULATOR_MODEL_IDENTIFIER"];
    say([NSString stringWithFormat:@"%@, iOS %@", model ? [model stringByAppendingString:@" (simulator)"] : @(u.machine), UIDevice.currentDevice.systemVersion]);
    auto rt = facebook::hermes::makeHermesRuntime();
    auto fn = [&](const char* name, unsigned n, jsi::HostFunctionType f) { return jsi::Function::createFromHostFunction(*rt, jsi::PropNameID::forAscii(*rt, name), n, std::move(f)); };
    jsi::Object host(*rt);
    NSMutableString* vectors = [NSMutableString new];
    host.setProperty(*rt, "pq", fn("pq", 5, pq));
    host.setProperty(*rt, "text", fn("text", 3, text));
    host.setProperty(*rt, "now", fn("now", 0, [](jsi::Runtime&, const jsi::Value&, const jsi::Value*, size_t) { return jsi::Value(clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1e6); }));
    host.setProperty(*rt, "log", fn("log", 1, [](jsi::Runtime& r, const jsi::Value&, const jsi::Value* a, size_t) { say(@(a[0].asString(r).utf8(r).c_str())); return jsi::Value::undefined(); }));
    host.setProperty(*rt, "vector", fn("vector", 1, [vectors](jsi::Runtime& r, const jsi::Value&, const jsi::Value* a, size_t) { [vectors appendFormat:@"%s\n", a[0].asString(r).utf8(r).c_str()]; return jsi::Value::undefined(); }));
    host.setProperty(*rt, "random", fn("random", 1, [](jsi::Runtime& r, const jsi::Value&, const jsi::Value* a, size_t) {
        auto b = std::make_shared<Buffer>(size_t(a[0].asNumber()));
        if (SecRandomCopyBytes(kSecRandomDefault, b->size(), b->data()) != errSecSuccess) throw jsi::JSError(r, "no randomness");
        return wrap(r, b);
    }));
    rt->global().setProperty(*rt, "host", host);
    try {
        NSData* code = [NSData dataWithContentsOfFile:[NSBundle.mainBundle pathForResource:@"bundle" ofType:@"hbc"]];
        rt->evaluateJavaScript(std::make_shared<jsi::StringBuffer>(std::string((const char*)code.bytes, code.length)), "bundle.hbc");
    } catch (const std::exception& e) { say([NSString stringWithFormat:@"ERROR %s", e.what()]); }
    [vectors writeToFile:path(@"vectors.txt") atomically:YES encoding:NSUTF8StringEncoding error:nil];
    say(@"END");
}

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow* window;
@end
@implementation AppDelegate
- (BOOL)application:(UIApplication*)app didFinishLaunchingWithOptions:(NSDictionary*)o {
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    UIViewController* c = [UIViewController new];
    gView = [[UITextView alloc] initWithFrame:c.view.bounds];
    gView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    gView.editable = NO;
    gView.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    gText = [NSMutableString new];
    [c.view addSubview:gView];
    self.window.rootViewController = c;
    [self.window makeKeyAndVisible];
    app.idleTimerDisabled = YES;
    // a thread like React Native's JavaScript thread: 1 MB of stack, high priority
    NSThread* t = [[NSThread alloc] initWithBlock:^{ @autoreleasepool { run(); } }];
    t.stackSize = 1024 * 1024;
    t.qualityOfService = NSQualityOfServiceUserInteractive;
    [t start];
    return YES;
}
@end
int main(int argc, char** argv) { @autoreleasepool { return UIApplicationMain(argc, argv, nil, @"AppDelegate"); } }
