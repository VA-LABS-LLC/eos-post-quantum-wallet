#import <RCTDefaultReactNativeFactoryDelegate.h>
#import <RCTReactNativeFactory.h>
#import <React/RCTBridgeModule.h>
#import <ReactAppDependencyProvider/RCTAppDependencyProvider.h>
#import <Security/Security.h>
#import <UIKit/UIKit.h>

// writes what the checks say into the app's Documents and to stdout
static void append(NSString* name, NSString* line) {
    @synchronized(UIApplication.class) {
        static NSMutableSet* seen = [NSMutableSet new];
        NSString* path = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES)[0] stringByAppendingPathComponent:name.lastPathComponent];
        NSString* old = [seen containsObject:name] ? [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil] : @"";
        [seen addObject:name];
        [[NSString stringWithFormat:@"%@%@\n", old ?: @"", line] writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
        if ([name isEqual:@"result.txt"]) { printf("%s\n", line.UTF8String); fflush(stdout); }
    }
}
@interface Report : NSObject <RCTBridgeModule>
@end
@implementation Report
RCT_EXPORT_MODULE()
RCT_EXPORT_METHOD(write:(NSString*)name line:(NSString*)line) { append(name, line); }
// keys of the first version of this app, which the module no longer finds
RCT_EXPORT_METHOD(clean) {
    SecItemDelete((__bridge CFDictionaryRef)@{(id)kSecClass: (id)kSecClassGenericPassword, (id)kSecAttrService: @"pq-keys-prototype"});
}
@end

@interface AppDelegate : RCTDefaultReactNativeFactoryDelegate <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow* window;
@property(nonatomic, strong) RCTReactNativeFactory* factory;
@end
@implementation AppDelegate
- (BOOL)application:(UIApplication*)app didFinishLaunchingWithOptions:(NSDictionary*)options {
    self.dependencyProvider = [RCTAppDependencyProvider new];
    self.factory = [[RCTReactNativeFactory alloc] initWithDelegate:self];
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    [self.factory startReactNativeWithModuleName:@"PQWallet" inWindow:self.window launchOptions:options];
    app.idleTimerDisabled = YES;
    // how long each step of a signature took, from debug builds of the module
    [NSNotificationCenter.defaultCenter addObserverForName:@"PqKeysStep" object:nil queue:nil usingBlock:^(NSNotification* n) { append(@"steps.txt", n.object); }];
    return YES;
}
- (NSURL*)sourceURLForBridge:(RCTBridge*)bridge { return self.bundleURL; }
- (NSURL*)bundleURL { return [NSBundle.mainBundle URLForResource:@"main" withExtension:@"jsbundle"]; }
@end
int main(int argc, char* argv[]) { @autoreleasepool { return UIApplicationMain(argc, argv, nil, @"AppDelegate"); } }
