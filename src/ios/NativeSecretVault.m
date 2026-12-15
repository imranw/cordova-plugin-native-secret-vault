#import "NativeSecretVault.h"
#import <Security/Security.h>
#import <dispatch/dispatch.h>

static dispatch_queue_t ESSQueue(void) {
    static dispatch_queue_t queue;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ queue = dispatch_queue_create("nativevault.cordova.securestorage.v1", DISPATCH_QUEUE_SERIAL); });
    return queue;
}

static BOOL ESSValidAlias(id value) {
    if (![value isKindOfClass:[NSString class]]) return NO;
    NSString *alias = value;
    if (alias.length < 1 || alias.length > 128) return NO;
    for (NSUInteger i = 0; i < alias.length; ++i) {
        unichar c = [alias characterAtIndex:i];
        BOOL alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (!alnum && (i == 0 || (c != '.' && c != '_' && c != '-'))) return NO;
    }
    return YES;
}

static BOOL ESSValidValue(id value) {
    if (![value isKindOfClass:[NSString class]]) return NO;
    NSString *secret = value;
    if (secret.length < 1 || secret.length > 4096) return NO;
    for (NSUInteger i = 0; i < secret.length; ++i) {
        unichar c = [secret characterAtIndex:i];
        if (c < 0x21 || c > 0x7e) return NO;
    }
    return YES;
}

static NSString *ESSError(OSStatus status) {
    switch (status) {
        case errSecItemNotFound: return @"NOT_FOUND";
        case errSecDuplicateItem: return @"ALREADY_EXISTS";
        case errSecInteractionNotAllowed:
        case errSecNotAvailable:
        case errSecAuthFailed: return @"UNAVAILABLE";
        case errSecDecode: return @"INTEGRITY_ERROR";
        default: return @"STORAGE_ERROR";
    }
}

static NSMutableDictionary *ESSQuery(NSString *alias) {
    // Use the application's default Keychain access group; no shared group or iCloud sync.
    NSString *bundle = [[NSBundle mainBundle] bundleIdentifier];
    if (bundle.length == 0) return nil;
    return [@{ (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
               (__bridge id)kSecAttrService: [bundle stringByAppendingString:@".nativevault.securestorage.v1"],
               (__bridge id)kSecAttrAccount: alias,
               (__bridge id)kSecAttrSynchronizable: @NO } mutableCopy];
}

static NSString *ESSRead(NSString *alias, NSString **error) {
    NSMutableDictionary *query = ESSQuery(alias);
    if (!query) { *error = @"STORAGE_ERROR"; return nil; }
    query[(__bridge id)kSecReturnData] = @YES;
    query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
    CFTypeRef item = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &item);
    id result = CFBridgingRelease(item);
    if (status != errSecSuccess) { *error = ESSError(status); return nil; }
    if (![result isKindOfClass:[NSData class]]) { *error = @"INTEGRITY_ERROR"; return nil; }
    NSData *data = result;
    if (data.length < 1 || data.length > 4096) { *error = @"INTEGRITY_ERROR"; return nil; }
    NSString *value = [[NSString alloc] initWithData:data encoding:NSASCIIStringEncoding];
    if (!ESSValidValue(value)) { *error = @"INTEGRITY_ERROR"; return nil; }
    return value;
}

static NSString *ESSRandom(void) {
    unsigned char raw[32];
    char hex[64];
    static const char digits[] = "0123456789abcdef";
    OSStatus status = SecRandomCopyBytes(kSecRandomDefault, sizeof(raw), raw);
    NSString *secret = nil;
    if (status == errSecSuccess) {
        for (NSUInteger i = 0; i < sizeof(raw); ++i) {
            hex[2*i] = digits[raw[i] >> 4];
            hex[2*i+1] = digits[raw[i] & 15];
        }
        secret = [[NSString alloc] initWithBytes:hex length:sizeof(hex) encoding:NSASCIIStringEncoding];
    }
    // Best effort for stack buffers only; Objective-C strings and bridge buffers are not zeroisable.
    volatile unsigned char *p = raw;
    for (NSUInteger i = 0; i < sizeof(raw); ++i) p[i] = 0;
    volatile char *q = hex;
    for (NSUInteger i = 0; i < sizeof(hex); ++i) q[i] = 0;
    return secret;
}

static NSString *ESSCreate(NSString *alias, NSString *value) {
    NSMutableDictionary *query = ESSQuery(alias);
    if (!query) return @"STORAGE_ERROR";
    query[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
    query[(__bridge id)kSecValueData] = [value dataUsingEncoding:NSASCIIStringEncoding];
    // Atomic create only. Duplicate items are not updated or deleted.
    OSStatus status = SecItemAdd((__bridge CFDictionaryRef)query, NULL);
    if (status != errSecSuccess) return ESSError(status);
    NSString *error = nil;
    NSString *actual = ESSRead(alias, &error);
    if (error) return error;
    if (![actual isEqualToString:value]) return @"INTEGRITY_ERROR";
    return nil;
}

@interface NativeSecretVault ()
- (void)perform:(NSString *)action command:(CDVInvokedUrlCommand *)command;
@end

@implementation NativeSecretVault
- (void)generate:(CDVInvokedUrlCommand *)command { [self perform:@"generate" command:command]; }
- (void)set:(CDVInvokedUrlCommand *)command { [self perform:@"set" command:command]; }
- (void)get:(CDVInvokedUrlCommand *)command { [self perform:@"get" command:command]; }
- (void)exists:(CDVInvokedUrlCommand *)command { [self perform:@"exists" command:command]; }

- (void)perform:(NSString *)action command:(CDVInvokedUrlCommand *)command {
    dispatch_async(ESSQueue(), ^{
        @autoreleasepool {
            NSString *error = nil;
            CDVPluginResult *result = nil;
            BOOL isSet = [action isEqualToString:@"set"];
            NSArray *args = command.arguments;
            if (args.count != (isSet ? 2 : 1) || !ESSValidAlias(args[0]) || (isSet && !ESSValidValue(args[1]))) {
                error = @"INVALID_ARGUMENT";
            } else {
                NSString *alias = args[0];
                BOOL isGet = [action isEqualToString:@"get"];
                BOOL isExists = [action isEqualToString:@"exists"];
                if (isGet || isExists) {
                    NSString *value = ESSRead(alias, &error);
                    if (isExists && [error isEqualToString:@"NOT_FOUND"]) {
                        error = nil;
                        result = [CDVPluginResult resultWithStatus:CDVCommandStatus_OK messageAsBool:NO];
                    } else if (!error) {
                        result = isGet ? [CDVPluginResult resultWithStatus:CDVCommandStatus_OK messageAsString:value]
                                       : [CDVPluginResult resultWithStatus:CDVCommandStatus_OK messageAsBool:YES];
                    }
                } else {
                    NSString *value = isSet ? args[1] : ESSRandom();
                    if (!value) error = @"STORAGE_ERROR";
                    else error = ESSCreate(alias, value);
                    if (!error) {
                        result = isSet ? [CDVPluginResult resultWithStatus:CDVCommandStatus_OK messageAsBool:YES]
                                       : [CDVPluginResult resultWithStatus:CDVCommandStatus_OK messageAsString:value];
                    }
                }
            }
            if (error || !result) {
                result = [CDVPluginResult resultWithStatus:CDVCommandStatus_ERROR
                                      messageAsDictionary:@{@"code": error ?: @"STORAGE_ERROR"}];
            }
            [self.commandDelegate sendPluginResult:result callbackId:command.callbackId];
        }
    });
}
@end
