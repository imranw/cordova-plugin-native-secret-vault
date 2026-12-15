#import <Cordova/CDVPlugin.h>

@interface NativeSecretVault : CDVPlugin
- (void)generate:(CDVInvokedUrlCommand *)command;
- (void)set:(CDVInvokedUrlCommand *)command;
- (void)get:(CDVInvokedUrlCommand *)command;
- (void)exists:(CDVInvokedUrlCommand *)command;
@end
