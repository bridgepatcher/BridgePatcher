/*
    ------------------------------------------------
    BridgePatcher Privileged Helper Tool
    ------------------------------------------------
    On-demand root LaunchDaemon exposing a privileged
    XPC Mach service for running allowlisted commands
    as root.
    ------------------------------------------------
    Release builds authenticate every connecting XPC
    peer using the kernel-delivered audit_token_t
    (kSecGuestAttributeAudit): the peer must have the
    app's identifier, be signed with the exact leaf
    certificate this helper is signed with, and use
    the hardened runtime (see "Caller pinning").
    ------------------------------------------------
*/

#if !__has_feature(objc_arc)
#error "Compile with -fobjc-arc (use make)"
#endif

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <CommonCrypto/CommonDigest.h>
#include <bsm/libbsm.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <xpc/xpc.h>

// Exported by libxpc / libSystem.B.dylib since macOS 10.7, not in public headers.
extern void xpc_connection_get_audit_token(xpc_connection_t connection, audit_token_t *token);

#define UTILITY_VERSION "3.0.0"

#ifndef BRIDGEPATCHER_XPC_SERVICE_NAME
#define BRIDGEPATCHER_XPC_SERVICE_NAME "com.bridgepatcher.privileged-helper"
#endif

#define BRIDGEPATCHER_PHT_ERROR_MISSING_ARGUMENTS           160
#define BRIDGEPATCHER_PHT_ERROR_SET_UID_MISSING             161
#define BRIDGEPATCHER_PHT_ERROR_SET_UID_FAILED              162
#define BRIDGEPATCHER_PHT_ERROR_SELF_PATH_MISSING           163
#define BRIDGEPATCHER_PHT_ERROR_PARENT_PATH_MISSING         164
#define BRIDGEPATCHER_PHT_ERROR_SIGNING_INFORMATION_MISSING 165
#define BRIDGEPATCHER_PHT_ERROR_INVALID_TEAM_ID             166
#define BRIDGEPATCHER_PHT_ERROR_INVALID_CERTIFICATES        167
#define BRIDGEPATCHER_PHT_ERROR_COMMAND_MISSING             168
#define BRIDGEPATCHER_PHT_ERROR_COMMAND_FAILED              169
#define BRIDGEPATCHER_PHT_ERROR_CATCH_ALL                   170
#define BRIDGEPATCHER_PHT_ERROR_COMMAND_NOT_ALLOWED         171
#define BRIDGEPATCHER_PHT_ERROR_CALLER_NOT_HARDENED         172

#define BRIDGEPATCHER_MAX_ARGS           4096
#define BRIDGEPATCHER_MAX_STDIN_BYTES    (1024 * 1024)
#define BRIDGEPATCHER_MAX_CAPTURE_BYTES  (64 * 1024 * 1024)
#define BRIDGEPATCHER_MAX_TIMEOUT_SEC    86400.0
#define BRIDGEPATCHER_IDLE_TIMEOUT_SEC   15
#define BRIDGEPATCHER_MAX_CONCURRENCY    16

/*
    Caller pinning (release builds)
    ------------------------------------------------
    A connecting XPC peer is accepted only if its kernel-delivered audit_token_t
    resolves via SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit) to a
    running process satisfying:

        identifier "<BRIDGEPATCHER_CLIENT_IDENTIFIER>"

    whose signature validates dynamically (running process) and strictly on disk,
    whose leaf certificate matches this helper's own validated leaf certificate
    (see isPinnedLeafCertificate()), and which uses the hardened runtime.

    Using audit_token_t binds caller identity to the kernel's (pid, pidversion)
    at Mach message send time, eliminating the PID-reuse and execve() caller-swap
    race inherent in setuid-root getppid() validation.

    The requirement deliberately has no "certificate leaf = H\"...\"" clause:
    that hash is always SHA-1. Instead the helper checks the exact DER bytes,
    the SHA-256, and - if built with CERT_SHA256=... - the hard-coded SHA-256.
*/
#ifndef BRIDGEPATCHER_CLIENT_IDENTIFIER
#define BRIDGEPATCHER_CLIENT_IDENTIFIER "com.bridgepatcher.bridgepatcher"
#endif

#ifdef BRIDGEPATCHER_PINNED_LEAF_SHA1
#error "The SHA-1 pin was replaced by BRIDGEPATCHER_PINNED_LEAF_SHA256 (make CERT_SHA256=<64 hex chars>)"
#endif
#ifdef BRIDGEPATCHER_PINNED_LEAF_SHA256
_Static_assert(sizeof(BRIDGEPATCHER_PINNED_LEAF_SHA256) == CC_SHA256_DIGEST_LENGTH * 2 + 1,
               "BRIDGEPATCHER_PINNED_LEAF_SHA256 must be the 64 hex characters of a SHA-256");
#endif

// kSecCodeSignatureRuntime (SDK 10.14+); the literal keeps older SDKs building.
#define BRIDGEPATCHER_CS_RUNTIME_FLAG 0x10000

static dispatch_queue_t gLifecycleQueue = nil;
static dispatch_source_t gIdleTimer = nil;
static dispatch_source_t gBinaryWatcher = nil;
static dispatch_source_t gSigtermSource = nil;
static xpc_connection_t gListener = nil;
static int64_t gActiveRequests = 0;
static BOOL gBinaryReplaced = NO;
static BOOL gShutdownRequested = NO;

static NSString *getProcessPath(void) {
    uint32_t size = 0;
    _NSGetExecutablePath(NULL, &size);
    if (size == 0) {
        return nil;
    }
    char *raw = malloc(size);
    if (raw == NULL) {
        return nil;
    }
    if (_NSGetExecutablePath(raw, &size) != 0) {
        free(raw);
        return nil;
    }
    char resolved[PATH_MAX];
    NSString *result = nil;
    if (realpath(raw, resolved) != NULL) {
        result = [NSString stringWithUTF8String:resolved];
    }
    free(raw);
    return result;
}

#ifndef DEBUG
static NSData *leafCertificateData(NSDictionary *signingInformation) {
    NSArray *certificates = signingInformation[(__bridge NSString *)kSecCodeInfoCertificates];
    if (certificates.count == 0) {
        return nil;
    }
    SecCertificateRef leaf = (__bridge SecCertificateRef)certificates[0];
    CFDataRef der = SecCertificateCopyData(leaf);
    if (der == NULL) {
        return nil;
    }
    return CFBridgingRelease(der);
}

static NSString *hexString(const unsigned char *bytes, size_t length) {
    NSMutableString *hex = [NSMutableString stringWithCapacity:length * 2];
    for (size_t i = 0; i < length; i++) {
        [hex appendFormat:@"%02X", bytes[i]];
    }
    return hex;
}

static NSString *certificateSHA256(NSData *der) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(der.bytes, (CC_LONG)der.length, digest);
    return hexString(digest, CC_SHA256_DIGEST_LENGTH);
}

#ifdef BRIDGEPATCHER_PINNED_LEAF_SHA256
static BOOL matchesBuiltInPin(NSData *leaf) {
    return leaf != nil &&
           [certificateSHA256(leaf) caseInsensitiveCompare:@BRIDGEPATCHER_PINNED_LEAF_SHA256] == NSOrderedSame;
}
#endif

static BOOL isPinnedLeafCertificate(NSData *leaf, NSData *pinnedLeaf) {
    if (leaf.length == 0 || pinnedLeaf.length == 0) {
        return NO;
    }
    if (![leaf isEqualToData:pinnedLeaf]) {
        return NO;
    }
    NSString *leafSHA256 = certificateSHA256(leaf);
    if (leafSHA256.length != CC_SHA256_DIGEST_LENGTH * 2 ||
        ![leafSHA256 isEqualToString:certificateSHA256(pinnedLeaf)]) {
        return NO;
    }
#ifdef BRIDGEPATCHER_PINNED_LEAF_SHA256
    if (!matchesBuiltInPin(leaf)) {
        return NO;
    }
#endif
    return YES;
}

static NSData *validatedSelfLeafCertificate(NSString *processPath) {
    SecStaticCodeRef selfCode = NULL;
    if (SecStaticCodeCreateWithPath((__bridge CFURLRef)[NSURL fileURLWithPath:processPath],
                                    kSecCSDefaultFlags, &selfCode) != errSecSuccess) {
        return nil;
    }

    NSData *leaf = nil;
    CFDictionaryRef info = NULL;
    if (SecStaticCodeCheckValidity(selfCode, kSecCSStrictValidate | kSecCSCheckAllArchitectures, NULL) == errSecSuccess &&
        SecCodeCopySigningInformation(selfCode, kSecCSSigningInformation, &info) == errSecSuccess) {
        leaf = leafCertificateData((__bridge NSDictionary *)info);
    }
    if (info != NULL) CFRelease(info);
    CFRelease(selfCode);

#ifdef BRIDGEPATCHER_PINNED_LEAF_SHA256
    if (!matchesBuiltInPin(leaf)) {
        return nil;
    }
#endif
    return leaf;
}

static int validatePeerAuditToken(audit_token_t token, NSData *pinnedLeaf) {
    if (pinnedLeaf == nil) {
        return BRIDGEPATCHER_PHT_ERROR_SIGNING_INFORMATION_MISSING;
    }

    pid_t peerPid = audit_token_to_pid(token);
    if (peerPid <= 1) {
        return BRIDGEPATCHER_PHT_ERROR_PARENT_PATH_MISSING;
    }

    NSString *requirementString = [NSString stringWithFormat:
        @"identifier \"%s\"", BRIDGEPATCHER_CLIENT_IDENTIFIER];

    SecRequirementRef requirement = NULL;
    SecCodeRef        guest       = NULL;
    SecStaticCodeRef  guestStatic = NULL;
    CFDictionaryRef   guestInfo   = NULL;
    NSData           *auditData   = nil;
    NSDictionary     *attributes  = nil;
    NSData           *callerLeaf  = nil;
    NSNumber         *flags       = nil;
    int result = BRIDGEPATCHER_PHT_ERROR_INVALID_CERTIFICATES;

    if (SecRequirementCreateWithString((__bridge CFStringRef)requirementString,
                                       kSecCSDefaultFlags, &requirement) != errSecSuccess) {
        goto out;
    }

    auditData = [NSData dataWithBytes:&token length:sizeof(audit_token_t)];
    attributes = @{ (__bridge NSString *)kSecGuestAttributeAudit: auditData };
    if (SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attributes,
                                       kSecCSDefaultFlags, &guest) != errSecSuccess) {
        goto out;
    }

    // Running peer: dynamic validity + requirement (bound to kernel audit_token_t)
    if (SecCodeCheckValidity(guest, kSecCSDefaultFlags, requirement) != errSecSuccess) {
        goto out;
    }

    // Same code on disk: strict validation + requirement
    if (SecCodeCopyStaticCode(guest, kSecCSDefaultFlags, &guestStatic) != errSecSuccess ||
        SecStaticCodeCheckValidity(guestStatic, kSecCSStrictValidate | kSecCSCheckAllArchitectures, requirement) != errSecSuccess) {
        goto out;
    }

    if (SecCodeCopySigningInformation(guestStatic, kSecCSSigningInformation, &guestInfo) != errSecSuccess) {
        goto out;
    }

    callerLeaf = leafCertificateData((__bridge NSDictionary *)guestInfo);
    if (!isPinnedLeafCertificate(callerLeaf, pinnedLeaf)) {
        goto out;
    }

    // Hardened runtime: blocks DYLD injection and unprivileged debugger attachment.
    flags = ((__bridge NSDictionary *)guestInfo)[(__bridge NSString *)kSecCodeInfoFlags];
    if (flags == nil || (flags.unsignedIntValue & BRIDGEPATCHER_CS_RUNTIME_FLAG) == 0) {
        result = BRIDGEPATCHER_PHT_ERROR_CALLER_NOT_HARDENED;
        goto out;
    }

    result = 0;

out:
    if (guestInfo   != NULL) CFRelease(guestInfo);
    if (guestStatic != NULL) CFRelease(guestStatic);
    if (guest       != NULL) CFRelease(guest);
    if (requirement != NULL) CFRelease(requirement);
    return result;
}
#endif /* !DEBUG */

static BOOL isAppleSignedBinary(NSString *path) {
    SecStaticCodeRef code = NULL;
    SecRequirementRef requirement = NULL;
    BOOL valid = NO;

    if (SecStaticCodeCreateWithPath((__bridge CFURLRef)[NSURL fileURLWithPath:path],
                                    kSecCSDefaultFlags, &code) != errSecSuccess) {
        goto out;
    }
    if (SecRequirementCreateWithString(CFSTR("anchor apple"),
                                       kSecCSDefaultFlags, &requirement) != errSecSuccess) {
        goto out;
    }
    if (SecStaticCodeCheckValidity(code, kSecCSStrictValidate, requirement) == errSecSuccess) {
        valid = YES;
    }

out:
    if (requirement != NULL) CFRelease(requirement);
    if (code != NULL) CFRelease(code);
    return valid;
}

#ifndef DEBUG
static BOOL isRSRRepair(NSString *command) {
    return [[command lastPathComponent] isEqualToString:@"RSRRepair"];
}

static BOOL isPinnedSignedBinary(NSString *path, NSData *pinnedLeaf) {
    if (pinnedLeaf == nil) {
        return NO;
    }
    SecStaticCodeRef code = NULL;
    CFDictionaryRef info = NULL;
    BOOL valid = NO;

    if (SecStaticCodeCreateWithPath((__bridge CFURLRef)[NSURL fileURLWithPath:path],
                                    kSecCSDefaultFlags, &code) != errSecSuccess) {
        goto out;
    }
    if (SecStaticCodeCheckValidity(code, kSecCSStrictValidate, NULL) != errSecSuccess) {
        goto out;
    }
    if (SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info) != errSecSuccess) {
        goto out;
    }
    valid = isPinnedLeafCertificate(leafCertificateData((__bridge NSDictionary *)info), pinnedLeaf);

out:
    if (info != NULL) CFRelease(info);
    if (code != NULL) CFRelease(code);
    return valid;
}

static BOOL copyFileDescriptor(int source, int destination) {
    char buffer[65536];
    for (;;) {
        ssize_t bytesRead = read(source, buffer, sizeof(buffer));
        if (bytesRead == 0) {
            return YES;
        }
        if (bytesRead < 0) {
            if (errno == EINTR) continue;
            return NO;
        }
        ssize_t offset = 0;
        while (offset < bytesRead) {
            ssize_t written = write(destination, buffer + offset, (size_t)(bytesRead - offset));
            if (written < 0) {
                if (errno == EINTR) continue;
                return NO;
            }
            offset += written;
        }
    }
}

static void removeStagedBinary(NSString *copyPath, NSString *stagingDirectory) {
    if (copyPath != nil) {
        unlink(copyPath.fileSystemRepresentation);
    }
    if (stagingDirectory != nil) {
        rmdir(stagingDirectory.fileSystemRepresentation);
    }
}

static NSString *stagePinnedSignedBinary(NSString *path, NSData *pinnedLeaf, NSString **stagingDirectory) {
    *stagingDirectory = nil;

    char directoryTemplate[] = "/private/var/tmp/bridgepatcher-helper.XXXXXX";
    if (mkdtemp(directoryTemplate) == NULL) {
        return nil;
    }
    NSString *directory = [NSString stringWithUTF8String:directoryTemplate];
    NSString *copyPath = [directory stringByAppendingPathComponent:[path lastPathComponent]];

    BOOL copied = NO;
    struct stat st;
    int source = open(path.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (source >= 0 && fstat(source, &st) == 0 && S_ISREG(st.st_mode)) {
        int destination = open(copyPath.fileSystemRepresentation,
                               O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0700);
        if (destination >= 0) {
            copied = fchmod(destination, 0700) == 0 && copyFileDescriptor(source, destination);
            if (close(destination) != 0) {
                copied = NO;
            }
        }
    }
    if (source >= 0) {
        close(source);
    }

    if (!copied || !isPinnedSignedBinary(copyPath, pinnedLeaf)) {
        removeStagedBinary(copyPath, directory);
        return nil;
    }
    *stagingDirectory = directory;
    return copyPath;
}
#endif /* !DEBUG */

/*
    Command allowlist (enforced in BOTH release and DEBUG builds)
    ------------------------------------------------
    Every command is resolved with realpath() and must match one of the
    SIP-protected system binaries the app actually needs, or a strictly
    signature-verified helper binary (RSRRepair pinned to our leaf cert,
    or Apple-signed createinstallmedia). Keep in sync with run_as_root()
    call sites in the Python app.
*/
static NSSet<NSString *> *allowedCommands(void) {
    static NSSet *set = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        set = [NSSet setWithArray:@[
            @"/bin/chmod",
            @"/bin/cp",
            @"/bin/launchctl",
            @"/bin/ls",
            @"/bin/mkdir",
            @"/bin/mv",
            @"/bin/rm",
            @"/bin/rmdir",
            @"/sbin/mount",
            @"/sbin/umount",
            @"/usr/bin/bsdtar", // /usr/bin/tar resolves here via realpath() on macOS
            @"/usr/bin/chflags",
            @"/usr/bin/codesign",
            @"/usr/bin/defaults",
            @"/usr/bin/hdiutil",
            @"/usr/bin/killall",
            @"/usr/bin/kmutil",
            @"/usr/bin/mdutil",
            @"/usr/bin/rsync",
            @"/usr/bin/tar",
            @"/usr/bin/touch",
            @"/usr/bin/xar",
            @"/usr/bin/xattr",
            @"/usr/sbin/bless",
            @"/usr/sbin/chown",
            @"/usr/sbin/diskutil",
            @"/usr/sbin/installer",
            @"/usr/sbin/kcditto",
            @"/usr/sbin/kextcache",
        ]];
    });
    return set;
}

#ifdef DEBUG
static NSSet<NSString *> *debugForbiddenCommands(void) {
    static NSSet *set = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        set = [NSSet setWithArray:@[
            @"/usr/sbin/installer",
        ]];
    });
    return set;
}
#endif

static NSString *resolveCommandPath(const char *rawPath) {
    if (rawPath == NULL || rawPath[0] != '/') {
        return nil;
    }
    char resolved[PATH_MAX];
    if (realpath(rawPath, resolved) == NULL) {
        return nil;
    }
    struct stat st;
    if (stat(resolved, &st) != 0 || !S_ISREG(st.st_mode)) {
        return nil;
    }
    return [NSString stringWithUTF8String:resolved];
}

static BOOL isCommandAllowed(NSString *command, NSArray<NSString *> *arguments, NSData *pinnedLeaf) {
    (void)arguments;

    if ([allowedCommands() containsObject:command]) {
        #ifdef DEBUG
        if ([debugForbiddenCommands() containsObject:command]) {
            return NO;
        }
        #endif
        return YES;
    }

    if ([[command lastPathComponent] isEqualToString:@"createinstallmedia"] &&
        isAppleSignedBinary(command)) {
        return YES;
    }

    #ifndef DEBUG
    if (isRSRRepair(command) && isPinnedSignedBinary(command, pinnedLeaf)) {
        return YES;
    }
    #else
    (void)pinnedLeaf;
    #endif

    return NO;
}

static NSData *drainFileDescriptor(int fd, size_t maxBytes) {
    NSMutableData *collected = [NSMutableData data];
    uint8_t buffer[65536];
    for (;;) {
        ssize_t n = read(fd, buffer, sizeof(buffer));
        if (n == 0) {
            break;
        }
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (collected.length < maxBytes) {
            size_t remaining = maxBytes - collected.length;
            size_t toAppend = (size_t)n < remaining ? (size_t)n : remaining;
            [collected appendBytes:buffer length:toAppend];
        }
    }
    return collected;
}

static void writeAllToFileDescriptor(int fd, const uint8_t *bytes, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        ssize_t written = write(fd, bytes + offset, length - offset);
        if (written < 0) {
            if (errno == EINTR) continue;
            break;
        }
        offset += (size_t)written;
    }
}

static void armIdleTimerLocked(void) {
    if (gIdleTimer != nil) {
        dispatch_source_cancel(gIdleTimer);
        gIdleTimer = nil;
    }
    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, gLifecycleQueue);
    dispatch_source_set_timer(timer,
                              dispatch_time(DISPATCH_TIME_NOW, (int64_t)BRIDGEPATCHER_IDLE_TIMEOUT_SEC * NSEC_PER_SEC),
                              DISPATCH_TIME_FOREVER,
                              (uint64_t)NSEC_PER_SEC);
    dispatch_source_set_event_handler(timer, ^{
        if (gActiveRequests == 0) {
            exit(0);
        }
    });
    gIdleTimer = timer;
    dispatch_resume(timer);
}

static void requestStarted(void) {
    dispatch_sync(gLifecycleQueue, ^{
        gActiveRequests++;
        if (gIdleTimer != nil) {
            dispatch_source_cancel(gIdleTimer);
            gIdleTimer = nil;
        }
    });
}

static void requestFinished(void) {
    dispatch_async(gLifecycleQueue, ^{
        if (gActiveRequests > 0) {
            gActiveRequests--;
        }
        if (gActiveRequests == 0) {
            if (gBinaryReplaced || gShutdownRequested) {
                if (gListener != nil) {
                    xpc_connection_cancel(gListener);
                }
                exit(0);
            }
            armIdleTimerLocked();
        }
    });
}

static void sendHelperErrorReply(xpc_connection_t peer, xpc_object_t request, int64_t errorCode, const char *message) {
    xpc_object_t reply = xpc_dictionary_create_reply(request);
    if (reply == NULL) {
        return;
    }
    xpc_dictionary_set_int64(reply, "helper_error", errorCode);
    xpc_dictionary_set_int64(reply, "exit_code", errorCode);
    xpc_dictionary_set_int64(reply, "termination_signal", 0);
    xpc_dictionary_set_bool(reply, "timed_out", false);
    if (message != NULL) {
        xpc_dictionary_set_string(reply, "error_message", message);
    }
    xpc_connection_send_message(peer, reply);
}

static void executeRequest(xpc_connection_t peer, xpc_object_t request, NSData *pinnedLeaf) {
    @autoreleasepool {
        // Parse command
        const char *rawCommand = xpc_dictionary_get_string(request, "command");
        if (rawCommand == NULL || rawCommand[0] == '\0') {
            sendHelperErrorReply(peer, request, BRIDGEPATCHER_PHT_ERROR_MISSING_ARGUMENTS, "Missing command");
            return;
        }

        NSString *command = resolveCommandPath(rawCommand);
        if (command == nil) {
            sendHelperErrorReply(peer, request, BRIDGEPATCHER_PHT_ERROR_COMMAND_MISSING, "Command not found");
            return;
        }

        // Parse arguments array
        NSMutableArray<NSString *> *arguments = [NSMutableArray array];
        xpc_object_t xpcArgs = xpc_dictionary_get_value(request, "arguments");
        if (xpcArgs != NULL) {
            if (xpc_get_type(xpcArgs) != XPC_TYPE_ARRAY) {
                sendHelperErrorReply(peer, request, BRIDGEPATCHER_PHT_ERROR_MISSING_ARGUMENTS, "Invalid arguments field");
                return;
            }
            size_t count = xpc_array_get_count(xpcArgs);
            if (count > BRIDGEPATCHER_MAX_ARGS) {
                sendHelperErrorReply(peer, request, BRIDGEPATCHER_PHT_ERROR_COMMAND_NOT_ALLOWED, "Too many arguments");
                return;
            }
            for (size_t i = 0; i < count; i++) {
                const char *argStr = xpc_array_get_string(xpcArgs, i);
                if (argStr == NULL) {
                    sendHelperErrorReply(peer, request, BRIDGEPATCHER_PHT_ERROR_COMMAND_NOT_ALLOWED, "Non-string argument");
                    return;
                }
                NSString *arg = [NSString stringWithUTF8String:argStr];
                if (arg == nil) {
                    sendHelperErrorReply(peer, request, BRIDGEPATCHER_PHT_ERROR_COMMAND_NOT_ALLOWED, "Invalid UTF-8 argument");
                    return;
                }
                [arguments addObject:arg];
            }
        }

        if (!isCommandAllowed(command, arguments, pinnedLeaf)) {
            sendHelperErrorReply(peer, request, BRIDGEPATCHER_PHT_ERROR_COMMAND_NOT_ALLOWED, "Command not allowed");
            return;
        }

        // Optional stdin payload
        NSData *stdinData = nil;
        size_t stdinLength = 0;
        const void *stdinBytes = xpc_dictionary_get_data(request, "stdin", &stdinLength);
        if (stdinBytes != NULL && stdinLength > 0) {
            if (stdinLength > BRIDGEPATCHER_MAX_STDIN_BYTES) {
                sendHelperErrorReply(peer, request, BRIDGEPATCHER_PHT_ERROR_COMMAND_NOT_ALLOWED, "stdin payload too large");
                return;
            }
            stdinData = [NSData dataWithBytes:stdinBytes length:stdinLength];
        }

        // Optional flags
        BOOL mergeStderr = xpc_dictionary_get_bool(request, "merge_stderr");
        BOOL captureStdout = YES;
        if (xpc_dictionary_get_value(request, "capture_stdout") != NULL) {
            captureStdout = xpc_dictionary_get_bool(request, "capture_stdout");
        }
        BOOL captureStderr = !mergeStderr;
        if (!mergeStderr && xpc_dictionary_get_value(request, "capture_stderr") != NULL) {
            captureStderr = xpc_dictionary_get_bool(request, "capture_stderr");
        }
        double timeoutSeconds = xpc_dictionary_get_double(request, "timeout");
        if (!(timeoutSeconds > 0.0)) {
            timeoutSeconds = 0.0;
        } else if (timeoutSeconds > BRIDGEPATCHER_MAX_TIMEOUT_SEC) {
            timeoutSeconds = BRIDGEPATCHER_MAX_TIMEOUT_SEC;
        }

        NSString *launchPath = command;
        #ifndef DEBUG
        NSString *stagingDirectory = nil;
        if (isRSRRepair(command)) {
            launchPath = stagePinnedSignedBinary(command, pinnedLeaf, &stagingDirectory);
            if (launchPath == nil) {
                sendHelperErrorReply(peer, request, BRIDGEPATCHER_PHT_ERROR_COMMAND_NOT_ALLOWED, "Failed to verify staged binary");
                return;
            }
        }
        #endif

        NSPipe *stdinPipe = (stdinData != nil) ? [NSPipe pipe] : nil;
        NSPipe *stdoutPipe = (captureStdout || mergeStderr) ? [NSPipe pipe] : nil;
        NSPipe *stderrPipe = (!mergeStderr && captureStderr) ? [NSPipe pipe] : nil;

        NSTask *task = [[NSTask alloc] init];
        [task setExecutableURL:[NSURL fileURLWithPath:launchPath]];
        [task setArguments:arguments];
        // Do not inherit any caller environment into a root child process.
        [task setEnvironment:@{
            @"PATH": @"/usr/bin:/bin:/usr/sbin:/sbin",
        }];
        [task setStandardInput:(stdinPipe != nil ? (id)stdinPipe : (id)[NSFileHandle fileHandleWithNullDevice])];
        [task setStandardOutput:(stdoutPipe != nil ? (id)stdoutPipe : (id)[NSFileHandle fileHandleWithNullDevice])];
        if (mergeStderr) {
            [task setStandardError:(stdoutPipe != nil ? (id)stdoutPipe : (id)[NSFileHandle fileHandleWithNullDevice])];
        } else {
            [task setStandardError:(stderrPipe != nil ? (id)stderrPipe : (id)[NSFileHandle fileHandleWithNullDevice])];
        }

        NSError *launchError = nil;
        BOOL launched = NO;
        @try {
            launched = [task launchAndReturnError:&launchError];
        } @catch (NSException *exception) {
            launched = NO;
            launchError = [NSError errorWithDomain:@"BridgePatcherHelper"
                                              code:BRIDGEPATCHER_PHT_ERROR_COMMAND_FAILED
                                          userInfo:@{ NSLocalizedDescriptionKey: exception.reason ?: @"Exception launching task" }];
        }

        if (!launched) {
            #ifndef DEBUG
            if (stagingDirectory != nil) {
                removeStagedBinary(launchPath, stagingDirectory);
            }
            #endif
            const char *msg = launchError.localizedDescription.UTF8String;
            sendHelperErrorReply(peer, request, BRIDGEPATCHER_PHT_ERROR_COMMAND_FAILED, msg ? msg : "Failed to launch command");
            return;
        }

        // Close our copies of the child pipe ends so EOF is detected cleanly.
        if (stdoutPipe != nil) {
            [stdoutPipe.fileHandleForWriting closeFile];
        }
        if (stderrPipe != nil) {
            [stderrPipe.fileHandleForWriting closeFile];
        }
        if (stdinPipe != nil) {
            [stdinPipe.fileHandleForReading closeFile];
        }

        dispatch_queue_t ioQueue = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
        dispatch_group_t ioGroup = dispatch_group_create();

        if (stdinPipe != nil && stdinData != nil) {
            dispatch_group_async(ioGroup, ioQueue, ^{
                int wfd = stdinPipe.fileHandleForWriting.fileDescriptor;
                if (wfd >= 0) {
                    writeAllToFileDescriptor(wfd, stdinData.bytes, stdinData.length);
                }
                @try {
                    [stdinPipe.fileHandleForWriting closeFile];
                } @catch (NSException *ignored) {
                    (void)ignored;
                }
            });
        }

        __block NSData *stdoutData = nil;
        if (stdoutPipe != nil) {
            dispatch_group_async(ioGroup, ioQueue, ^{
                int rfd = stdoutPipe.fileHandleForReading.fileDescriptor;
                if (rfd >= 0) {
                    stdoutData = drainFileDescriptor(rfd, BRIDGEPATCHER_MAX_CAPTURE_BYTES);
                }
                @try {
                    [stdoutPipe.fileHandleForReading closeFile];
                } @catch (NSException *ignored) {
                    (void)ignored;
                }
            });
        }

        __block NSData *stderrData = nil;
        if (stderrPipe != nil) {
            dispatch_group_async(ioGroup, ioQueue, ^{
                int rfd = stderrPipe.fileHandleForReading.fileDescriptor;
                if (rfd >= 0) {
                    stderrData = drainFileDescriptor(rfd, BRIDGEPATCHER_MAX_CAPTURE_BYTES);
                }
                @try {
                    [stderrPipe.fileHandleForReading closeFile];
                } @catch (NSException *ignored) {
                    (void)ignored;
                }
            });
        }

        // Guard child PID termination against reaping so SIGTERM/SIGKILL never targets a reused PID.
        dispatch_queue_t pidLock = dispatch_queue_create("com.bridgepatcher.helper.pidlock", DISPATCH_QUEUE_SERIAL);
        __block BOOL taskExited = NO;
        __block BOOL timedOut = NO;
        pid_t childPid = [task processIdentifier];

        dispatch_source_t timeoutTimer = nil;
        if (timeoutSeconds > 0.0) {
            timeoutTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, pidLock);
            uint64_t timeoutNs = (uint64_t)(timeoutSeconds * (double)NSEC_PER_SEC);
            dispatch_source_set_timer(timeoutTimer,
                                      dispatch_time(DISPATCH_TIME_NOW, (int64_t)timeoutNs),
                                      DISPATCH_TIME_FOREVER,
                                      (uint64_t)(100 * NSEC_PER_MSEC));
            dispatch_source_set_event_handler(timeoutTimer, ^{
                if (taskExited || childPid <= 0) {
                    return;
                }
                timedOut = YES;
                kill(childPid, SIGTERM);
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), pidLock, ^{
                    if (!taskExited && childPid > 0) {
                        kill(childPid, SIGKILL);
                    }
                });
            });
            dispatch_resume(timeoutTimer);
        }

        [task waitUntilExit];
        dispatch_sync(pidLock, ^{
            taskExited = YES;
            if (timeoutTimer != nil) {
                dispatch_source_cancel(timeoutTimer);
            }
        });

        dispatch_group_wait(ioGroup, DISPATCH_TIME_FOREVER);

        #ifndef DEBUG
        if (stagingDirectory != nil) {
            removeStagedBinary(launchPath, stagingDirectory);
        }
        #endif

        xpc_object_t reply = xpc_dictionary_create_reply(request);
        if (reply != NULL) {
            xpc_dictionary_set_int64(reply, "helper_error", 0);
            if ([task terminationReason] == NSTaskTerminationReasonUncaughtSignal) {
                xpc_dictionary_set_int64(reply, "exit_code", 0);
                xpc_dictionary_set_int64(reply, "termination_signal", [task terminationStatus]);
            } else {
                xpc_dictionary_set_int64(reply, "exit_code", [task terminationStatus]);
                xpc_dictionary_set_int64(reply, "termination_signal", 0);
            }
            xpc_dictionary_set_bool(reply, "timed_out", timedOut);
            if (captureStdout && stdoutData != nil && stdoutData.length > 0) {
                xpc_dictionary_set_data(reply, "stdout", stdoutData.bytes, stdoutData.length);
            }
            if (captureStderr && stderrData != nil && stderrData.length > 0) {
                xpc_dictionary_set_data(reply, "stderr", stderrData.bytes, stderrData.length);
            }
            xpc_connection_send_message(peer, reply);
        }
    }
}

#ifndef BRIDGEPATCHER_XPC_TEST_MODE
static void stripStaleSetuidBit(NSString *processPath) {
    if (processPath == nil) {
        return;
    }
    int fd = open(processPath.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
        (st.st_mode & (S_ISUID | S_ISGID | S_IWGRP | S_IWOTH)) != 0) {
        (void)fchmod(fd, 0755);
    }
    close(fd);
}
#endif

static void setupBinaryReplacementWatcher(NSString *processPath) {
    if (processPath == nil) {
        return;
    }
    int fd = open(processPath.fileSystemRepresentation, O_EVTONLY | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_VNODE,
                                                      (uintptr_t)fd,
                                                      DISPATCH_VNODE_DELETE | DISPATCH_VNODE_RENAME,
                                                      gLifecycleQueue);
    dispatch_source_set_event_handler(source, ^{
        gBinaryReplaced = YES;
        if (gActiveRequests == 0) {
            if (gListener != nil) {
                xpc_connection_cancel(gListener);
            }
            exit(0);
        }
    });
    dispatch_source_set_cancel_handler(source, ^{
        close(fd);
    });
    gBinaryWatcher = source;
    dispatch_resume(source);
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc == 2 && (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-v") == 0)) {
            printf("%s\n", UTILITY_VERSION);
            return 0;
        }
        if (argc > 1) {
            // Direct CLI execution is not supported; requests arrive over XPC.
            return BRIDGEPATCHER_PHT_ERROR_MISSING_ARGUMENTS;
        }

        // Ignore SIGPIPE so a child closing stdin early cannot kill the daemon.
        signal(SIGPIPE, SIG_IGN);

        #ifndef BRIDGEPATCHER_XPC_TEST_MODE
        if (getuid() != 0 || geteuid() != 0) {
            return BRIDGEPATCHER_PHT_ERROR_SET_UID_FAILED;
        }
        #endif

        NSString *processPath = getProcessPath();
        if (processPath == nil) {
            return BRIDGEPATCHER_PHT_ERROR_SELF_PATH_MISSING;
        }

        #ifndef BRIDGEPATCHER_XPC_TEST_MODE
        // Heal any stale setuid bit re-applied by a beta 12/13 in-app updater
        // whose post-install cleanup invoked setuid repair on the new XPC binary.
        stripStaleSetuidBit(processPath);
        #endif

        NSData *pinnedLeaf = nil;
        #ifndef DEBUG
        // Validate our own signature once at startup. If invalid (e.g. unsigned
        // binary installed by mistake), stay up long enough to report error 165
        // to clients instead of crashing in a launchd respawn loop.
        pinnedLeaf = validatedSelfLeafCertificate(processPath);
        #endif

        gLifecycleQueue = dispatch_queue_create("com.bridgepatcher.helper.lifecycle", DISPATCH_QUEUE_SERIAL);
        dispatch_queue_t listenerQueue = dispatch_queue_create("com.bridgepatcher.helper.listener", DISPATCH_QUEUE_SERIAL);
        dispatch_queue_t workerQueue = dispatch_queue_create("com.bridgepatcher.helper.workers", DISPATCH_QUEUE_CONCURRENT);
        dispatch_semaphore_t concurrencyLimit = dispatch_semaphore_create(BRIDGEPATCHER_MAX_CONCURRENCY);

        // Clean shutdown on SIGTERM once active requests finish.
        signal(SIGTERM, SIG_IGN);
        gSigtermSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0, gLifecycleQueue);
        dispatch_source_set_event_handler(gSigtermSource, ^{
            gShutdownRequested = YES;
            if (gListener != nil) {
                xpc_connection_cancel(gListener);
            }
            if (gActiveRequests == 0) {
                exit(0);
            }
        });
        dispatch_resume(gSigtermSource);

        setupBinaryReplacementWatcher(processPath);

        xpc_connection_t listener = xpc_connection_create_mach_service(
            BRIDGEPATCHER_XPC_SERVICE_NAME,
            listenerQueue,
            XPC_CONNECTION_MACH_SERVICE_LISTENER
        );
        if (listener == NULL) {
            return BRIDGEPATCHER_PHT_ERROR_CATCH_ALL;
        }
        gListener = listener;

        xpc_connection_set_event_handler(listener, ^(xpc_object_t event) {
            if (xpc_get_type(event) != XPC_TYPE_CONNECTION) {
                return;
            }
            xpc_connection_t peer = (xpc_connection_t)event;
            xpc_connection_set_target_queue(peer, listenerQueue);
            xpc_connection_set_event_handler(peer, ^(xpc_object_t message) {
                if (xpc_get_type(message) != XPC_TYPE_DICTIONARY) {
                    return;
                }

                // Extract the kernel-delivered audit_token_t for this peer.
                audit_token_t token;
                memset(&token, 0, sizeof(token));
                xpc_connection_get_audit_token(peer, &token);

                #ifdef DEBUG
                if (audit_token_to_pid(token) <= 1) {
                    sendHelperErrorReply(peer, message, BRIDGEPATCHER_PHT_ERROR_PARENT_PATH_MISSING, "Invalid peer audit token");
                    xpc_connection_send_barrier(peer, ^{
                        xpc_connection_cancel(peer);
                    });
                    return;
                }
                #else
                int callerStatus = validatePeerAuditToken(token, pinnedLeaf);
                if (callerStatus != 0) {
                    sendHelperErrorReply(peer, message, callerStatus, "Caller validation failed");
                    xpc_connection_send_barrier(peer, ^{
                        xpc_connection_cancel(peer);
                    });
                    return;
                }
                #endif

                requestStarted();
                dispatch_async(workerQueue, ^{
                    dispatch_semaphore_wait(concurrencyLimit, DISPATCH_TIME_FOREVER);
                    executeRequest(peer, message, pinnedLeaf);
                    dispatch_semaphore_signal(concurrencyLimit);
                    // Wait for libxpc to hand the reply to the kernel before
                    // allowing idle/update exit.
                    xpc_connection_send_barrier(peer, ^{
                        requestFinished();
                    });
                });
            });
            xpc_connection_resume(peer);
        });

        dispatch_sync(gLifecycleQueue, ^{
            armIdleTimerLocked();
        });

        xpc_connection_resume(listener);
        dispatch_main();
    }
    return BRIDGEPATCHER_PHT_ERROR_CATCH_ALL;
}
