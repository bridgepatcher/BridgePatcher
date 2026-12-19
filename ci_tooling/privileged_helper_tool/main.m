/*
    ------------------------------------------------
    BridgePatcher Privileged Helper Tool
    ------------------------------------------------
    Designed as an alternative to an XPC service,
    this tool is used to run commands as root.
    ------------------------------------------------
    Release builds only accept a caller with the
    app's identifier, signed with the exact leaf
    certificate this helper is signed with, using
    the hardened runtime (see "Caller pinning").
    ------------------------------------------------
*/

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <CommonCrypto/CommonDigest.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#define UTILITY_VERSION "2.0.1"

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

/*
    Caller pinning (release builds)
    ------------------------------------------------
    A caller is accepted only if it satisfies the code requirement

        identifier "<BRIDGEPATCHER_CLIENT_IDENTIFIER>"

    and its signature validates (dynamically for the running process, strictly
    for the code on disk), the leaf certificate of that validated signature is
    ours (see isPinnedLeafCertificate()), and it uses the hardened runtime.

    The pin is the leaf certificate of THIS helper's own, validated signature, so
    the helper only trusts apps signed with the exact certificate it was signed
    with - nothing that merely has a matching bundle ID or a look-alike chain.
    The requirement deliberately has no "certificate leaf = H\"...\"" clause:
    that hash is always SHA-1 (Security's requirement interpreter hashes the
    certificate with SHA-1 for it), and the code requirement language has no
    other way to bind one exact certificate. So the helper compares the
    certificate itself, with independent checks that each refuse on their own:
    the exact DER bytes, the SHA-256 and, if built in, the hard-coded SHA-256.
    A mistake in one of them (for example in the hashing) is still caught by
    the others. No check depends on SHA-1.
    Build with -DBRIDGEPATCHER_PINNED_LEAF_SHA256=\"<64 hex chars>\" (make CERT_SHA256=...)
    to additionally hard-code the expected SHA-256; the helper then also refuses
    to run if its own signature does not carry that certificate.

    Before this change the helper only compared the certificate arrays returned
    by SecCodeCopySigningInformation() without ever validating either signature.
    Those certificates are public, and an unvalidated signature blob can be
    grafted onto any binary, so a modified copy of the app passed the check.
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


NSDictionary *getSigningInformationFromPath(NSString *path) {
    SecStaticCodeRef codeRef;
    OSStatus status = SecStaticCodeCreateWithPath((__bridge CFURLRef)[NSURL fileURLWithPath:path], kSecCSDefaultFlags, &codeRef);
    if (status != errSecSuccess) {
        return nil;
    }

    CFDictionaryRef codeDict = NULL;
    status = SecCodeCopySigningInformation(codeRef, kSecCSSigningInformation, &codeDict);
    if (status != errSecSuccess) {
        return nil;
    }

    return (__bridge NSDictionary *)codeDict;
}

NSString *getParentProcessPath() {
    char pathbuf[PROC_PIDPATHINFO_MAXSIZE];
    if (proc_pidpath(getppid(), pathbuf, sizeof(pathbuf)) <= 0) {
        return nil;
    }
    NSString *path = [NSString stringWithUTF8String:pathbuf];
    return path;
}

NSString *getProcessPath() {
    NSString *path = [[NSBundle mainBundle] executablePath];
    return path;
}

BOOL isSBitSet(NSString *path) {
    NSFileManager *fileManager = [NSFileManager defaultManager];
    NSDictionary *attributes = [fileManager attributesOfItemAtPath:path error:nil];
    if (attributes == nil) {
        return NO;
    }
    return (attributes.filePosixPermissions & S_ISUID) != 0;
}

#ifndef DEBUG
/*
    DER encoding of the leaf certificate in signing information from
    SecCodeCopySigningInformation(). Only meaningful once that signature was
    validated. nil = no certificate.
*/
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

// SHA-256 of a certificate: what the helper pins and compares
static NSString *certificateSHA256(NSData *der) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(der.bytes, (CC_LONG)der.length, digest);
    return hexString(digest, CC_SHA256_DIGEST_LENGTH);
}

#ifdef BRIDGEPATCHER_PINNED_LEAF_SHA256
// The certificate is the one hard-coded at build time (make CERT_SHA256=...)
static BOOL matchesBuiltInPin(NSData *leaf) {
    return leaf != nil &&
           [certificateSHA256(leaf) caseInsensitiveCompare:@BRIDGEPATCHER_PINNED_LEAF_SHA256] == NSOrderedSame;
}
#endif

/*
    Is the caller's leaf certificate (DER) exactly our own? Independent checks,
    each of which refuses on its own, so one being wrong doesn't let a foreign
    certificate through:
      1. the DER bytes are identical (no hashing involved),
      2. the SHA-256 values are well-formed and equal,
      3. with a built-in pin, the caller's certificate matches it as well.
*/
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

/*
    Validate this helper's own signature and return its leaf certificate (DER) -
    the pin every caller is checked against. nil = refuse.
*/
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

/*
    Validate the process that launched us. Uses the running process (by pid),
    not just a path on disk, so a binary swapped after launch or a process whose
    code pages were invalidated is rejected as well.
*/
static int validateCaller(NSData *pinnedLeaf) {
    pid_t parentPid = getppid();
    if (parentPid <= 1) {
        return BRIDGEPATCHER_PHT_ERROR_PARENT_PATH_MISSING;
    }

    // Identifier only: the certificate is checked below, once the signature it
    // belongs to has been validated.
    NSString *requirementString = [NSString stringWithFormat:
        @"identifier \"%s\"", BRIDGEPATCHER_CLIENT_IDENTIFIER];

    SecRequirementRef requirement = NULL;
    SecCodeRef        guest       = NULL;
    SecStaticCodeRef  guestStatic = NULL;
    CFDictionaryRef   guestInfo   = NULL;
    NSDictionary     *attributes  = nil;
    NSData           *callerLeaf  = nil;
    NSNumber         *flags       = nil;
    int result = BRIDGEPATCHER_PHT_ERROR_INVALID_CERTIFICATES;

    if (SecRequirementCreateWithString((__bridge CFStringRef)requirementString,
                                       kSecCSDefaultFlags, &requirement) != errSecSuccess) {
        goto out;
    }

    attributes = @{ (__bridge NSString *)kSecGuestAttributePid: @(parentPid) };
    if (SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attributes,
                                       kSecCSDefaultFlags, &guest) != errSecSuccess) {
        goto out;
    }

    // Running process: dynamic validity + requirement (also checks the bundle's resources)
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

    // The certificate the validated signature was made with must be ours.
    // Without a certificate (unsigned or ad-hoc signed) the caller is refused.
    callerLeaf = leafCertificateData((__bridge NSDictionary *)guestInfo);
    if (!isPinnedLeafCertificate(callerLeaf, pinnedLeaf)) {
        goto out;
    }

    // Hardened runtime: without it, DYLD_INSERT_LIBRARIES or a debugger attached
    // by the same user could make the genuine, validly signed app call us.
    flags = ((__bridge NSDictionary *)guestInfo)[(__bridge NSString *)kSecCodeInfoFlags];
    if (flags == nil || (flags.unsignedIntValue & BRIDGEPATCHER_CS_RUNTIME_FLAG) == 0) {
        result = BRIDGEPATCHER_PHT_ERROR_CALLER_NOT_HARDENED;
        goto out;
    }

    // We were reparented (caller exited) while validating - the pid is no longer our caller.
    if (getppid() != parentPid) {
        result = BRIDGEPATCHER_PHT_ERROR_PARENT_PATH_MISSING;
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
// RSRRepair ships in payloads.dmg, so its path is not fixed - only its name is.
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

/*
    Copy a payload tool into a new directory only root can write to, verify the
    copy and return its path - only the copy is run. nil = refuse.

    The tool itself sits in payloads.dmg, which the app mounts with a shadow file
    in the user's temporary directory: any process of that user can replace it
    between the signature check and the launch. The copy can't be replaced.
*/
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
            // The caller's umask must not decide the mode of what root runs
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
#endif

/*
    Command allowlist (enforced in BOTH release and DEBUG builds)
    ------------------------------------------------
    Every command is resolved with realpath() and must match one of the
    SIP-protected system binaries the app actually needs, or a strictly
    signature-verified helper binary (RSRRepair pinned to our leaf cert,
    or Apple-signed createinstallmedia). RSRRepair is run from a verified copy
    (see stagePinnedSignedBinary()). The build signs it with the app's
    certificate (ci_tooling/build_modules/disk_images.py).

    Note: In release builds, this acts as defense-in-depth alongside caller
    validation. Fully eliminating setuid getppid()/execve() caller-swap
    races requires migrating to an SMAppService/SMJobBless XPC LaunchDaemon
    that authenticates callers with audit_token_t (kSecGuestAttributeAudit).

    Keep this list in sync with the run_as_root() call sites in the Python app.
    A rejected command returns BRIDGEPATCHER_PHT_ERROR_COMMAND_NOT_ALLOWED.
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
/*
    Commands refused outright in DEBUG builds, where the caller certificate
    is not checked.
*/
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
#endif /* DEBUG */

NSString *resolveCommandPath(const char *rawPath) {
    // Only absolute paths - never rely on PATH lookup.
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

BOOL isCommandAllowed(NSString *command, NSArray<NSString *> *arguments, NSData *pinnedLeaf) {
    (void)arguments;

    if ([allowedCommands() containsObject:command]) {
        #ifdef DEBUG
        if ([debugForbiddenCommands() containsObject:command]) {
            return NO;
        }
        #endif
        return YES;
    }

    // Apple's createinstallmedia lives inside an Install macOS *.app bundle.
    // Accept only a genuine Apple-signed createinstallmedia binary.
    if ([[command lastPathComponent] isEqualToString:@"createinstallmedia"] &&
        isAppleSignedBinary(command)) {
        return YES;
    }

    // RSRRepair ships in payloads.dmg. Accept only if strictly valid and signed
    // with this helper's pinned leaf certificate.
    #ifndef DEBUG
    if (isRSRRepair(command) && isPinnedSignedBinary(command, pinnedLeaf)) {
        return YES;
    }
    #else
    (void)pinnedLeaf;
    #endif

    return NO;
}


int main(int argc, const char * argv[]) {
    @autoreleasepool {
        // We simply return if no arguments are passed
        if (argc < 2) {
            return BRIDGEPATCHER_PHT_ERROR_MISSING_ARGUMENTS;
        }

        if (argc == 2 && (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-v") == 0)) {
            printf("%s\n", UTILITY_VERSION);
            return 0;
        }

        // Verify whether we can run as root
        NSString *processPath = getProcessPath();
        if (processPath == nil) {
            return BRIDGEPATCHER_PHT_ERROR_SELF_PATH_MISSING;
        }

        if (!isSBitSet(processPath)) {
            return BRIDGEPATCHER_PHT_ERROR_SET_UID_MISSING;
        }

        setuid(0);
        if (getuid() != 0) {
            return BRIDGEPATCHER_PHT_ERROR_SET_UID_FAILED;
        }

        NSData *pinnedLeaf = nil;

        #ifdef DEBUG
        // Certificate check is skipped in debug mode, so any local process can
        // talk to this helper. The command allowlist below limits the damage.
        // DO NOT USE IN PRODUCTION - prefer a self-signed release build.
        NSString *parentProcessPath = getParentProcessPath();
        if (parentProcessPath == nil) {
            return BRIDGEPATCHER_PHT_ERROR_PARENT_PATH_MISSING;
        }
        NSDictionary *processSigningInformation = getSigningInformationFromPath(processPath);
        if (processSigningInformation == nil || getSigningInformationFromPath(parentProcessPath) == nil) {
            return BRIDGEPATCHER_PHT_ERROR_SIGNING_INFORMATION_MISSING;
        }
        #else
        // Pin to our own (validated) leaf certificate, then require the caller
        // to match it - see "Caller pinning" at the top of this file.
        pinnedLeaf = validatedSelfLeafCertificate(processPath);
        if (pinnedLeaf == nil) {
            return BRIDGEPATCHER_PHT_ERROR_SIGNING_INFORMATION_MISSING;
        }
        int callerStatus = validateCaller(pinnedLeaf);
        if (callerStatus != 0) {
            return callerStatus;
        }
        #endif

        NSString *command = resolveCommandPath(argv[1]);
        if (command == nil) {
            return BRIDGEPATCHER_PHT_ERROR_COMMAND_MISSING;
        }

        NSMutableArray<NSString *> *arguments = [NSMutableArray array];
        for (int i = 2; i < argc; i++) {
            NSString *argument = [NSString stringWithUTF8String:argv[i]];
            if (argument == nil) {
                // Not valid UTF-8 - refuse instead of silently dropping/crashing
                return BRIDGEPATCHER_PHT_ERROR_COMMAND_NOT_ALLOWED;
            }
            [arguments addObject:argument];
        }

        if (!isCommandAllowed(command, arguments, pinnedLeaf)) {
            return BRIDGEPATCHER_PHT_ERROR_COMMAND_NOT_ALLOWED;
        }

        NSString *launchPath = command;
        #ifndef DEBUG
        NSString *stagingDirectory = nil;
        if (isRSRRepair(command)) {
            launchPath = stagePinnedSignedBinary(command, pinnedLeaf, &stagingDirectory);
            if (launchPath == nil) {
                return BRIDGEPATCHER_PHT_ERROR_COMMAND_NOT_ALLOWED;
            }
        }
        #endif

        NSTask *task = [[NSTask alloc] init];
        [task setLaunchPath:launchPath];
        [task setArguments:arguments];
        // Do not inherit the caller's environment into a root process
        // (DYLD_*, PATH, BASH_ENV, TMPDIR, ... are all attacker-controlled).
        [task setEnvironment:@{
            @"PATH": @"/usr/bin:/bin:/usr/sbin:/sbin",
        }];
        [task launch];
        [task waitUntilExit];
        #ifndef DEBUG
        if (stagingDirectory != nil) {
            removeStagedBinary(launchPath, stagingDirectory);
        }
        #endif
        return [task terminationStatus];
    }
    return BRIDGEPATCHER_PHT_ERROR_CATCH_ALL; // Should never reach here
}