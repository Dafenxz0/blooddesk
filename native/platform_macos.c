// BloodDesk Native macOS (Apple Silicon arm64) Host — Zero-dependency pure C11.
// Dynamically loads CoreGraphics, VideoToolbox, CoreMedia, CoreVideo, CoreFoundation, and Security
// frameworks via dlopen so it builds with plain clang -std=c11 with zero external dependencies!
// Features: ScreenCaptureKit zero-copy capture (CoreGraphics fallback), Apple Silicon VideoToolbox hardware H.265/HEVC + H.264 + HDR10 Main10,
// CGEvent mouse/keyboard/Unicode injection, pbcopy/pbpaste clipboard, Security.framework P-256 ECDSA,
// CGDisplaySetDisplayMode Auto Screen-Match, BloodHTTP 4 GiB streaming file I/O, and Wake-on-LAN.

#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#if defined(__BLOCKS__)
#include <dispatch/dispatch.h>
#endif

// ---- Minimal Apple CoreFoundation / CoreGraphics / VideoToolbox / Security ABI types ----
typedef const void *CFTypeRef;
typedef const void *CFStringRef;
typedef const void *CFDictionaryRef;
typedef void *CFMutableDictionaryRef;
typedef const void *CFDataRef;
typedef const void *CFNumberRef;
typedef const void *CFArrayRef;
typedef const void *CFAllocatorRef;
typedef long CFIndex;
typedef uint32_t CGDirectDisplayID;
typedef void *CGImageRef;
typedef void *CGContextRef;
typedef void *CGColorSpaceRef;
typedef void *CGEventRef;
typedef void *CGDisplayModeRef;
typedef void *VTCompressionSessionRef;
typedef void *CVPixelBufferRef;
typedef void *CMSampleBufferRef;
typedef void *CMBlockBufferRef;
typedef void *CMFormatDescriptionRef;
typedef void *SecKeyRef;
typedef struct { double x; double y; } CGPoint;
typedef struct { double width; double height; } CGSize;
typedef struct { CGPoint origin; CGSize size; } CGRect;
typedef struct { int64_t value; int32_t timescale; uint32_t flags; int64_t epoch; } CMTime;

// Function pointer typedefs (resolved once via dlopen)
typedef CGDirectDisplayID (*pCGMainDisplayID)(void);
typedef int32_t (*pCGGetActiveDisplayList)(uint32_t, CGDirectDisplayID *, uint32_t *);
typedef size_t (*pCGDisplayPixelsWide)(CGDirectDisplayID);
typedef size_t (*pCGDisplayPixelsHigh)(CGDirectDisplayID);
typedef CGRect (*pCGDisplayBounds)(CGDirectDisplayID);
typedef bool (*pCGPreflightScreenCaptureAccess)(void);
typedef CGImageRef (*pCGDisplayCreateImage)(CGDirectDisplayID);
typedef void (*pCGImageRelease)(CGImageRef);
typedef CGColorSpaceRef (*pCGColorSpaceCreateDeviceRGB)(void);
typedef void (*pCGColorSpaceRelease)(CGColorSpaceRef);
typedef CGContextRef (*pCGBitmapContextCreate)(void *, size_t, size_t, size_t, size_t, CGColorSpaceRef, uint32_t);
typedef void (*pCGContextDrawImage)(CGContextRef, CGRect, CGImageRef);
typedef void (*pCGContextRelease)(CGContextRef);
typedef CGEventRef (*pCGEventCreateMouseEvent)(void *, uint32_t, CGPoint, uint32_t);
typedef void (*pCGEventSetIntegerValueField)(CGEventRef, uint32_t, int64_t);
typedef CGEventRef (*pCGEventCreateScrollWheelEvent)(void *, uint32_t, uint32_t, int32_t, ...);
typedef CGEventRef (*pCGEventCreateKeyboardEvent)(void *, uint16_t, int);
typedef void (*pCGEventKeyboardSetUnicodeString)(CGEventRef, unsigned long, const uint16_t *);
typedef void (*pCGEventPost)(uint32_t, CGEventRef);
typedef void (*pCFRelease)(CFTypeRef);
typedef const uint8_t *(*pCFDataGetBytePtr)(CFDataRef);
typedef CFIndex (*pCFDataGetLength)(CFDataRef);
typedef CFDataRef (*pCFDataCreate)(CFAllocatorRef, const uint8_t *, CFIndex);
typedef CFMutableDictionaryRef (*pCFDictionaryCreateMutable)(CFAllocatorRef, CFIndex, const void *, const void *);
typedef void (*pCFDictionarySetValue)(CFMutableDictionaryRef, const void *, const void *);
typedef CFNumberRef (*pCFNumberCreate)(CFAllocatorRef, CFIndex, const void *);
typedef CFStringRef (*pCFStringCreateWithCString)(CFAllocatorRef, const char *, uint32_t);
typedef CFArrayRef (*pCGDisplayCopyAllDisplayModes)(CGDirectDisplayID, CFDictionaryRef);
typedef CFIndex (*pCFArrayGetCount)(CFArrayRef);
typedef const void *(*pCFArrayGetValueAtIndex)(CFArrayRef, CFIndex);
typedef CGDisplayModeRef (*pCGDisplayCopyDisplayMode)(CGDirectDisplayID);
typedef size_t (*pCGDisplayModeGetWidth)(CGDisplayModeRef);
typedef size_t (*pCGDisplayModeGetHeight)(CGDisplayModeRef);
typedef size_t (*pCGDisplayModeGetPixelWidth)(CGDisplayModeRef);
typedef size_t (*pCGDisplayModeGetPixelHeight)(CGDisplayModeRef);
typedef double (*pCGDisplayModeGetRefreshRate)(CGDisplayModeRef);
typedef int32_t (*pCGDisplaySetDisplayMode)(CGDirectDisplayID, CGDisplayModeRef, CFDictionaryRef);
typedef void (*pCGDisplayModeRelease)(CGDisplayModeRef);

typedef SecKeyRef (*pSecKeyCreateRandomKey)(CFDictionaryRef, CFTypeRef *);
typedef SecKeyRef (*pSecKeyCopyPublicKey)(SecKeyRef);
typedef CFDataRef (*pSecKeyCopyExternalRepresentation)(SecKeyRef, CFTypeRef *);
typedef CFDataRef (*pSecKeyCreateSignature)(SecKeyRef, CFStringRef, CFDataRef, CFTypeRef *);

typedef void (*VTCompressionOutputCallback)(void *, void *, int32_t, uint32_t, CMSampleBufferRef);
typedef int32_t (*pVTCompressionSessionCreate)(CFAllocatorRef, int32_t, int32_t, uint32_t, CFDictionaryRef, CFDictionaryRef, CFAllocatorRef, VTCompressionOutputCallback, void *, VTCompressionSessionRef *);
typedef int32_t (*pVTSessionSetProperty)(void *, CFStringRef, CFTypeRef);
typedef int32_t (*pVTCompressionSessionPrepareToEncodeFrames)(VTCompressionSessionRef);
typedef int32_t (*pVTCompressionSessionEncodeFrame)(VTCompressionSessionRef, CVPixelBufferRef, CMTime, CMTime, CFDictionaryRef, void *, uint32_t *);
typedef int32_t (*pVTCompressionSessionCompleteFrames)(VTCompressionSessionRef, CMTime);
typedef void (*pVTCompressionSessionInvalidate)(VTCompressionSessionRef);
typedef int32_t (*pCVPixelBufferCreate)(CFAllocatorRef, size_t, size_t, uint32_t, CFDictionaryRef, CVPixelBufferRef *);
typedef int32_t (*pCVPixelBufferLockBaseAddress)(CVPixelBufferRef, uint64_t);
typedef int32_t (*pCVPixelBufferUnlockBaseAddress)(CVPixelBufferRef, uint64_t);
typedef void *(*pCVPixelBufferGetBaseAddress)(CVPixelBufferRef);
typedef size_t (*pCVPixelBufferGetBytesPerRow)(CVPixelBufferRef);
typedef CMBlockBufferRef (*pCMSampleBufferGetDataBuffer)(CMSampleBufferRef);
typedef CMFormatDescriptionRef (*pCMSampleBufferGetFormatDescription)(CMSampleBufferRef);
typedef int32_t (*pCMBlockBufferGetDataPointer)(CMBlockBufferRef, size_t, size_t *, size_t *, char **);
typedef int32_t (*pCMVideoFormatDescriptionGetH264ParameterSetAtIndex)(CMFormatDescriptionRef, size_t, const uint8_t **, size_t *, size_t *, int *);
typedef int32_t (*pCMVideoFormatDescriptionGetHEVCParameterSetAtIndex)(CMFormatDescriptionRef, size_t, const uint8_t **, size_t *, size_t *, int *);

static int g_mac_loaded = 0;
static pCGMainDisplayID g_CGMainDisplayID;
static pCGGetActiveDisplayList g_CGGetActiveDisplayList;
static pCGDisplayPixelsWide g_CGDisplayPixelsWide;
static pCGDisplayPixelsHigh g_CGDisplayPixelsHigh;
static pCGDisplayBounds g_CGDisplayBounds;
static pCGPreflightScreenCaptureAccess g_CGPreflightScreenCaptureAccess;
static pCGDisplayCreateImage g_CGDisplayCreateImage;
static pCGImageRelease g_CGImageRelease;
static pCGColorSpaceCreateDeviceRGB g_CGColorSpaceCreateDeviceRGB;
static pCGColorSpaceRelease g_CGColorSpaceRelease;
static pCGBitmapContextCreate g_CGBitmapContextCreate;
static pCGContextDrawImage g_CGContextDrawImage;
static pCGContextRelease g_CGContextRelease;
static pCGEventCreateMouseEvent g_CGEventCreateMouseEvent;
static pCGEventSetIntegerValueField g_CGEventSetIntegerValueField;
static pCGEventCreateScrollWheelEvent g_CGEventCreateScrollWheelEvent;
static pCGEventCreateKeyboardEvent g_CGEventCreateKeyboardEvent;
static pCGEventKeyboardSetUnicodeString g_CGEventKeyboardSetUnicodeString;
static pCGEventPost g_CGEventPost;
static pCFRelease g_CFRelease;
static pCFDataGetBytePtr g_CFDataGetBytePtr;
static pCFDataGetLength g_CFDataGetLength;
static pCFDataCreate g_CFDataCreate;
static pCFDictionaryCreateMutable g_CFDictionaryCreateMutable;
static pCFDictionarySetValue g_CFDictionarySetValue;
static pCFNumberCreate g_CFNumberCreate;
static CFArrayRef (*g_CFArrayCreate)(CFAllocatorRef, const void **, CFIndex, const void *);
static const void *g_kCFTypeArrayCallBacks;
static pCFStringCreateWithCString g_CFStringCreateWithCString;
static pCGDisplayCopyAllDisplayModes g_CGDisplayCopyAllDisplayModes;
static pCFArrayGetCount g_CFArrayGetCount;
static pCFArrayGetValueAtIndex g_CFArrayGetValueAtIndex;
static pCGDisplayCopyDisplayMode g_CGDisplayCopyDisplayMode;
static pCGDisplayModeGetWidth g_CGDisplayModeGetWidth;
static pCGDisplayModeGetHeight g_CGDisplayModeGetHeight;
static pCGDisplayModeGetPixelWidth g_CGDisplayModeGetPixelWidth;
static pCGDisplayModeGetPixelHeight g_CGDisplayModeGetPixelHeight;
static pCGDisplayModeGetRefreshRate g_CGDisplayModeGetRefreshRate;
static pCGDisplaySetDisplayMode g_CGDisplaySetDisplayMode;
static pCGDisplayModeRelease g_CGDisplayModeRelease;
static const void *g_kCFBooleanTrue;
static const void *g_kCFBooleanFalse;
static const void *g_kCFTypeDictionaryKeyCallBacks;
static const void *g_kCFTypeDictionaryValueCallBacks;

static pSecKeyCreateRandomKey g_SecKeyCreateRandomKey;
static pSecKeyCopyPublicKey g_SecKeyCopyPublicKey;
static pSecKeyCopyExternalRepresentation g_SecKeyCopyExternalRepresentation;
static pSecKeyCreateSignature g_SecKeyCreateSignature;
static CFTypeRef g_kSecAttrKeyType, g_kSecAttrKeyTypeECSECPrimeRandom, g_kSecAttrKeySizeInBits, g_kSecKeyAlgorithmECDSASignatureDigestX962SHA256;

static pVTCompressionSessionCreate g_VTCreate;
static pVTSessionSetProperty g_VTSetProp;
static pVTCompressionSessionPrepareToEncodeFrames g_VTPrepare;
static pVTCompressionSessionEncodeFrame g_VTEncode;
static pVTCompressionSessionCompleteFrames g_VTComplete;
static pVTCompressionSessionInvalidate g_VTInvalidate;
static pCVPixelBufferCreate g_CVPBCreate;
static pCVPixelBufferLockBaseAddress g_CVPBLock;
static pCVPixelBufferUnlockBaseAddress g_CVPBUnlock;
static pCVPixelBufferGetBaseAddress g_CVPBBase;
static pCVPixelBufferGetBytesPerRow g_CVPBStride;
static pCMSampleBufferGetDataBuffer g_CMGetDataBuf;
static pCMSampleBufferGetFormatDescription g_CMGetFmt;
static pCMBlockBufferGetDataPointer g_CMBlockPtr;
static pCMVideoFormatDescriptionGetH264ParameterSetAtIndex g_CMH264PS;
static pCMVideoFormatDescriptionGetHEVCParameterSetAtIndex g_CMHEVCPS;
static CFStringRef g_kVTPropAvgBitRate;
static CFStringRef g_kVTForceKeyFrame;
static CFStringRef g_kVTDataRateLimits, g_kVTExpectedFrameRate;

static int load_apple_frameworks(void) {
    if (g_mac_loaded) return 1;
    g_mac_loaded = 1;
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);
    void *cg = dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", RTLD_LAZY);
    void *sec = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
    void *vt = dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox", RTLD_LAZY);
    void *cv = dlopen("/System/Library/Frameworks/CoreVideo.framework/CoreVideo", RTLD_LAZY);
    void *cm = dlopen("/System/Library/Frameworks/CoreMedia.framework/CoreMedia", RTLD_LAZY);

    if (cf) {
        g_CFRelease = (pCFRelease)dlsym(cf, "CFRelease");
        g_CFDataGetBytePtr = (pCFDataGetBytePtr)dlsym(cf, "CFDataGetBytePtr");
        g_CFDataGetLength = (pCFDataGetLength)dlsym(cf, "CFDataGetLength");
        g_CFDataCreate = (pCFDataCreate)dlsym(cf, "CFDataCreate");
        g_CFDictionaryCreateMutable = (pCFDictionaryCreateMutable)dlsym(cf, "CFDictionaryCreateMutable");
        g_CFDictionarySetValue = (pCFDictionarySetValue)dlsym(cf, "CFDictionarySetValue");
        g_CFNumberCreate = (pCFNumberCreate)dlsym(cf, "CFNumberCreate");
        g_CFArrayCreate = dlsym(cf, "CFArrayCreate");
        g_kCFTypeArrayCallBacks = dlsym(cf, "kCFTypeArrayCallBacks");
        g_CFStringCreateWithCString = (pCFStringCreateWithCString)dlsym(cf, "CFStringCreateWithCString");
        g_CFArrayGetCount = (pCFArrayGetCount)dlsym(cf, "CFArrayGetCount");
        g_CFArrayGetValueAtIndex = (pCFArrayGetValueAtIndex)dlsym(cf, "CFArrayGetValueAtIndex");
        CFTypeRef *pT = (CFTypeRef *)dlsym(cf, "kCFBooleanTrue");
        CFTypeRef *pF = (CFTypeRef *)dlsym(cf, "kCFBooleanFalse");
        if (pT) g_kCFBooleanTrue = *pT;
        if (pF) g_kCFBooleanFalse = *pF;
        g_kCFTypeDictionaryKeyCallBacks = dlsym(cf, "kCFTypeDictionaryKeyCallBacks");
        g_kCFTypeDictionaryValueCallBacks = dlsym(cf, "kCFTypeDictionaryValueCallBacks");
    }
    if (cg) {
        g_CGMainDisplayID = (pCGMainDisplayID)dlsym(cg, "CGMainDisplayID");
        g_CGGetActiveDisplayList = (pCGGetActiveDisplayList)dlsym(cg, "CGGetActiveDisplayList");
        g_CGDisplayPixelsWide = (pCGDisplayPixelsWide)dlsym(cg, "CGDisplayPixelsWide");
        g_CGDisplayPixelsHigh = (pCGDisplayPixelsHigh)dlsym(cg, "CGDisplayPixelsHigh");
        g_CGDisplayBounds = (pCGDisplayBounds)dlsym(cg, "CGDisplayBounds");
        g_CGPreflightScreenCaptureAccess = (pCGPreflightScreenCaptureAccess)dlsym(cg, "CGPreflightScreenCaptureAccess");
        g_CGDisplayCreateImage = (pCGDisplayCreateImage)dlsym(cg, "CGDisplayCreateImage");
        g_CGImageRelease = (pCGImageRelease)dlsym(cg, "CGImageRelease");
        g_CGColorSpaceCreateDeviceRGB = (pCGColorSpaceCreateDeviceRGB)dlsym(cg, "CGColorSpaceCreateDeviceRGB");
        g_CGColorSpaceRelease = (pCGColorSpaceRelease)dlsym(cg, "CGColorSpaceRelease");
        g_CGBitmapContextCreate = (pCGBitmapContextCreate)dlsym(cg, "CGBitmapContextCreate");
        g_CGContextDrawImage = (pCGContextDrawImage)dlsym(cg, "CGContextDrawImage");
        g_CGContextRelease = (pCGContextRelease)dlsym(cg, "CGContextRelease");
        g_CGEventCreateMouseEvent = (pCGEventCreateMouseEvent)dlsym(cg, "CGEventCreateMouseEvent");
        g_CGEventSetIntegerValueField = (pCGEventSetIntegerValueField)dlsym(cg, "CGEventSetIntegerValueField");
        g_CGEventCreateScrollWheelEvent = (pCGEventCreateScrollWheelEvent)dlsym(cg, "CGEventCreateScrollWheelEvent");
        g_CGEventCreateKeyboardEvent = (pCGEventCreateKeyboardEvent)dlsym(cg, "CGEventCreateKeyboardEvent");
        g_CGEventKeyboardSetUnicodeString = (pCGEventKeyboardSetUnicodeString)dlsym(cg, "CGEventKeyboardSetUnicodeString");
        g_CGEventPost = (pCGEventPost)dlsym(cg, "CGEventPost");
        g_CGDisplayCopyAllDisplayModes = (pCGDisplayCopyAllDisplayModes)dlsym(cg, "CGDisplayCopyAllDisplayModes");
        g_CGDisplayCopyDisplayMode = (pCGDisplayCopyDisplayMode)dlsym(cg, "CGDisplayCopyDisplayMode");
        g_CGDisplayModeGetWidth = (pCGDisplayModeGetWidth)dlsym(cg, "CGDisplayModeGetWidth");
        g_CGDisplayModeGetHeight = (pCGDisplayModeGetHeight)dlsym(cg, "CGDisplayModeGetHeight");
        g_CGDisplayModeGetPixelWidth = (pCGDisplayModeGetPixelWidth)dlsym(cg, "CGDisplayModeGetPixelWidth");
        g_CGDisplayModeGetPixelHeight = (pCGDisplayModeGetPixelHeight)dlsym(cg, "CGDisplayModeGetPixelHeight");
        g_CGDisplayModeGetRefreshRate = (pCGDisplayModeGetRefreshRate)dlsym(cg, "CGDisplayModeGetRefreshRate");
        g_CGDisplaySetDisplayMode = (pCGDisplaySetDisplayMode)dlsym(cg, "CGDisplaySetDisplayMode");
        g_CGDisplayModeRelease = (pCGDisplayModeRelease)dlsym(cg, "CGDisplayModeRelease");
    }
    if (sec) {
        g_SecKeyCreateRandomKey = (pSecKeyCreateRandomKey)dlsym(sec, "SecKeyCreateRandomKey");
        g_SecKeyCopyPublicKey = (pSecKeyCopyPublicKey)dlsym(sec, "SecKeyCopyPublicKey");
        g_SecKeyCopyExternalRepresentation = (pSecKeyCopyExternalRepresentation)dlsym(sec, "SecKeyCopyExternalRepresentation");
        g_SecKeyCreateSignature = (pSecKeyCreateSignature)dlsym(sec, "SecKeyCreateSignature");
        CFTypeRef *a = (CFTypeRef *)dlsym(sec, "kSecAttrKeyType");
        CFTypeRef *b = (CFTypeRef *)dlsym(sec, "kSecAttrKeyTypeECSECPrimeRandom");
        CFTypeRef *c = (CFTypeRef *)dlsym(sec, "kSecAttrKeySizeInBits");
        CFTypeRef *d = (CFTypeRef *)dlsym(sec, "kSecKeyAlgorithmECDSASignatureDigestX962SHA256");
        if (a) g_kSecAttrKeyType = *a;
        if (b) g_kSecAttrKeyTypeECSECPrimeRandom = *b;
        if (c) g_kSecAttrKeySizeInBits = *c;
        if (d) g_kSecKeyAlgorithmECDSASignatureDigestX962SHA256 = *d;
    }
    if (vt && cv && cm) {
        g_VTCreate = (pVTCompressionSessionCreate)dlsym(vt, "VTCompressionSessionCreate");
        g_VTSetProp = (pVTSessionSetProperty)dlsym(vt, "VTSessionSetProperty");
        g_VTPrepare = (pVTCompressionSessionPrepareToEncodeFrames)dlsym(vt, "VTCompressionSessionPrepareToEncodeFrames");
        g_VTEncode = (pVTCompressionSessionEncodeFrame)dlsym(vt, "VTCompressionSessionEncodeFrame");
        g_VTComplete = (pVTCompressionSessionCompleteFrames)dlsym(vt, "VTCompressionSessionCompleteFrames");
        g_VTInvalidate = (pVTCompressionSessionInvalidate)dlsym(vt, "VTCompressionSessionInvalidate");
        g_CVPBCreate = (pCVPixelBufferCreate)dlsym(cv, "CVPixelBufferCreate");
        g_CVPBLock = (pCVPixelBufferLockBaseAddress)dlsym(cv, "CVPixelBufferLockBaseAddress");
        g_CVPBUnlock = (pCVPixelBufferUnlockBaseAddress)dlsym(cv, "CVPixelBufferUnlockBaseAddress");
        g_CVPBBase = (pCVPixelBufferGetBaseAddress)dlsym(cv, "CVPixelBufferGetBaseAddress");
        g_CVPBStride = (pCVPixelBufferGetBytesPerRow)dlsym(cv, "CVPixelBufferGetBytesPerRow");
        g_CMGetDataBuf = (pCMSampleBufferGetDataBuffer)dlsym(cm, "CMSampleBufferGetDataBuffer");
        g_CMGetFmt = (pCMSampleBufferGetFormatDescription)dlsym(cm, "CMSampleBufferGetFormatDescription");
        g_CMBlockPtr = (pCMBlockBufferGetDataPointer)dlsym(cm, "CMBlockBufferGetDataPointer");
        g_CMH264PS = (pCMVideoFormatDescriptionGetH264ParameterSetAtIndex)dlsym(cm, "CMVideoFormatDescriptionGetH264ParameterSetAtIndex");
        g_CMHEVCPS = (pCMVideoFormatDescriptionGetHEVCParameterSetAtIndex)dlsym(cm, "CMVideoFormatDescriptionGetHEVCParameterSetAtIndex");
        CFStringRef *pBR = (CFStringRef *)dlsym(vt, "kVTCompressionPropertyKey_AverageBitRate");
        if (pBR) g_kVTPropAvgBitRate = *pBR;
        const CFStringRef *pFK = dlsym(vt, "kVTEncodeFrameOptionKey_ForceKeyFrame");
        if (pFK) g_kVTForceKeyFrame = *pFK;
        const CFStringRef *limits = dlsym(vt, "kVTCompressionPropertyKey_DataRateLimits");
        const CFStringRef *fps = dlsym(vt, "kVTCompressionPropertyKey_ExpectedFrameRate");
        if (limits) g_kVTDataRateLimits = *limits;
        if (fps) g_kVTExpectedFrameRate = *fps;
    }
    return 1;
}

// Exit cleanly if the launching GUI parent process dies (Force Quit / SIGKILL).
static pthread_once_t g_parent_watch_once = PTHREAD_ONCE_INIT;
static pid_t g_watched_parent_pid = 0;

static void *mac_parent_watch_thread(void *arg) {
    (void)arg;
    pid_t ppid = g_watched_parent_pid;
    int kq = kqueue();
    if (kq < 0) return NULL;
    struct kevent ch, out;
    EV_SET(&ch, (uintptr_t)ppid, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, NULL);
    if (kevent(kq, &ch, 1, NULL, 0, NULL) < 0) {
        int e = errno;
        close(kq);
        if (e == ESRCH) _exit(0);
        return NULL;
    }
    if (kill(ppid, 0) != 0 && errno == ESRCH) {
        close(kq);
        _exit(0);
    }
    for (;;) {
        int rc = kevent(kq, NULL, 0, &out, 1, NULL);
        if (rc > 0) {
            if ((out.flags & EV_ERROR) != 0) {
                if (out.data == ESRCH) { close(kq); _exit(0); }
                break;
            }
            if (out.filter == EVFILT_PROC && (out.fflags & NOTE_EXIT) != 0) {
                close(kq);
                _exit(0);
            }
        } else if (rc < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    close(kq);
    return NULL;
}

static void mac_parent_watch_init(void) {
    const char *env = getenv("BDK_PARENT_PID");
    if (!env || !env[0]) return;
    char *end = NULL;
    long v = strtol(env, &end, 10);
    if (!end || *end != '\0' || v <= 1 || v > 2147483647L) return;
    g_watched_parent_pid = (pid_t)v;
    pthread_attr_t attr;
    pthread_t th;
    if (pthread_attr_init(&attr) != 0) return;
    (void)pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    (void)pthread_create(&th, &attr, mac_parent_watch_thread, NULL);
    (void)pthread_attr_destroy(&attr);
}

static void bd_mac_watch_parent(void) {
    (void)pthread_once(&g_parent_watch_once, mac_parent_watch_init);
}

static int g_mac_scr_perm_warned = 0;

static void mac_check_screen_perm(void) {
    if (g_mac_scr_perm_warned) return;
    if (g_CGPreflightScreenCaptureAccess && !g_CGPreflightScreenCaptureAccess()) {
        g_mac_scr_perm_warned = 1;
        fprintf(stderr, "[blooddesk] Screen Recording permission missing. Enable BloodDesk in System Settings > Privacy & Security > Screen Recording and restart.\n");
        fflush(stderr);
    }
}

static CGDirectDisplayID g_mac_mons[16];
static uint32_t g_mac_mon_cnt = 0;
static int32_t g_mac_mon_idx = 0;

static CGDirectDisplayID active_mac_display(void) {
    load_apple_frameworks();
    if (g_CGGetActiveDisplayList) {
        uint32_t cnt = 0;
        if (g_CGGetActiveDisplayList(16, g_mac_mons, &cnt) == 0 && cnt > 0) {
            g_mac_mon_cnt = cnt;
            if (g_mac_mon_idx < 0 || (uint32_t)g_mac_mon_idx >= cnt) g_mac_mon_idx = 0;
            return g_mac_mons[g_mac_mon_idx];
        }
    }
    return g_CGMainDisplayID ? g_CGMainDisplayID() : 0;
}

// ---- Identity, Password, and Sandboxed BloodHTTP 4 GiB File Storage ----
static int get_config_dir(char *out, size_t cap) {
    const char *home = getenv("HOME");
    if (!home || !home[0]) return 0;
    char app[384];
    snprintf(app, sizeof(app), "%s/Library/Application Support", home);
    mkdir(app, 0755);
    snprintf(out, cap, "%s/BloodDesk", app);
    mkdir(out, 0700);
    return 1;
}

static void mac_wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

static FILE *bd_open_regular_nofollow(const char *path, int flags, mode_t mode, const char *stdio_mode) {
    int fd = open(path, flags | O_NOFOLLOW | O_NONBLOCK, mode);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        errno = ELOOP;
        return NULL;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK) != 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    FILE *fp = fdopen(fd, stdio_mode);
    if (!fp) close(fd);
    return fp;
}

int32_t bd_win_load_identity(uint8_t *out_seed, size_t cap) {
    bd_mac_watch_parent();
    if (!out_seed || cap < 32u) return -1;
    char dir[448], path[512];
    if (!get_config_dir(dir, sizeof(dir))) return -2;
    snprintf(path, sizeof(path), "%s/identity.key", dir);
    FILE *f = bd_open_regular_nofollow(path, O_RDONLY, 0, "rb");
    if (!f) return 0;
    size_t n = fread(out_seed, 1, 32, f);
    fclose(f);
    return n == 32 ? 32 : 0;
}

int32_t bd_win_save_identity(const uint8_t *seed, size_t len) {
    if (!seed || len != 32u) return -1;
    char dir[448], path[512];
    if (!get_config_dir(dir, sizeof(dir))) return -2;
    snprintf(path, sizeof(path), "%s/identity.key", dir);
    char tmp[544];
    int nt = snprintf(tmp, sizeof(tmp), "%s.tmp.XXXXXX", path);
    if (nt <= 0 || (size_t)nt >= sizeof(tmp)) return -3;
    int fd = mkstemp(tmp);
    if (fd < 0) return -3;
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        unlink(tmp);
        return -3;
    }
    const uint8_t *p = seed;
    size_t rem = 32u;
    int ok = 1;
    while (rem > 0) {
        ssize_t w = write(fd, p, rem);
        if (w < 0) {
            if (errno == EINTR) continue;
            ok = 0;
            break;
        }
        p += (size_t)w;
        rem -= (size_t)w;
    }
    if (close(fd) != 0) ok = 0;
    if (!ok) {
        unlink(tmp);
        return -4;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -4;
    }
    return 0;
}

int32_t bd_win_load_password_hash(uint8_t *dst, size_t cap) {
    if (!dst || cap < 64u) return 0;
    char dir[448], path[512];
    if (!get_config_dir(dir, sizeof(dir))) return 0;
    snprintf(path, sizeof(path), "%s/config.ini", dir);
    FILE *f = bd_open_regular_nofollow(path, O_RDONLY, 0, "r");
    if (!f) return 0;
    char line[256];
    int32_t res = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "pass_hash=", 10) == 0) {
            char *val = line + 10;
            char *nl = strpbrk(val, "\r\n");
            if (nl) *nl = '\0';
            size_t len = strlen(val);
            if (len > 0 && len <= cap && len <= (size_t)INT32_MAX) { memcpy(dst, val, len); res = (int32_t)len; }
            mac_wipe(line, sizeof(line));
            break;
        }
    }
    mac_wipe(line, sizeof(line));
    fclose(f);
    return res;
}

static int mac_is_reserved_name(const char *s, size_t len) {
    size_t stem = len;
    for (size_t i = 0; i < len; i++) {
        if (s[i] == '.') { stem = i; break; }
    }
    while (stem > 0 && s[stem - 1] == ' ') stem--;
    if (stem == 3) {
        char a = (char)(s[0] | 32), b = (char)(s[1] | 32), c = (char)(s[2] | 32);
        return (a == 'c' && b == 'o' && c == 'n') || (a == 'p' && b == 'r' && c == 'n') ||
               (a == 'a' && b == 'u' && c == 'x') || (a == 'n' && b == 'u' && c == 'l');
    }
    if (stem == 4 && s[3] >= '1' && s[3] <= '9') {
        char a = (char)(s[0] | 32), b = (char)(s[1] | 32), c = (char)(s[2] | 32);
        return (a == 'c' && b == 'o' && c == 'm') || (a == 'l' && b == 'p' && c == 't');
    }
    return 0;
}

static size_t mac_clean_utf8_filename(const uint8_t *name, size_t name_len, char *out, size_t out_cap, size_t max_bytes) {
    char tmp[512];
    size_t tlen = 0;
    if (max_bytes > sizeof(tmp) - 2) max_bytes = sizeof(tmp) - 2;
    if (max_bytes > out_cap - 2) max_bytes = out_cap - 2;
    for (size_t i = 0; i < name_len && tlen + 1 < sizeof(tmp); i++) {
        uint8_t c = name[i];
        if (c < 0x20 || c == 0x7F || c == '\\' || c == '/' || c == ':' ||
            c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') continue;
        tmp[tlen++] = (char)c;
    }
    size_t start = 0;
    while (start < tlen && (tmp[start] == '.' || tmp[start] == ' ')) start++;
    while (tlen > start && (tmp[tlen - 1] == '.' || tmp[tlen - 1] == ' ')) tlen--;
    if (start >= tlen) { memcpy(out, "file.bin", 9); return 8; }
    size_t len = tlen - start;
    memmove(tmp, tmp + start, len);
    tmp[len] = '\0';

    size_t dot = 0;
    for (size_t i = len; i > 0; i--) {
        if (tmp[i - 1] == '.') { dot = i - 1; break; }
    }
    size_t ext_len = (dot > 0 && (len - dot) <= 20) ? (len - dot) : 0;
    if (mac_is_reserved_name(tmp, len) && len + 1 < sizeof(tmp)) {
        memmove(tmp + 1, tmp, len + 1);
        tmp[0] = '_';
        len++;
        if (ext_len > 0) dot++;
    }
    if (len > max_bytes) {
        if (ext_len > 0 && ext_len < max_bytes) {
            size_t stem_lim = max_bytes - ext_len;
            while (stem_lim > 0 && ((uint8_t)tmp[stem_lim] & 0xC0u) == 0x80u) stem_lim--;
            while (stem_lim > 0 && tmp[stem_lim - 1] == ' ') stem_lim--;
            if (stem_lim == 0) { memcpy(out, "file", 4); memcpy(out + 4, tmp + dot, ext_len); out[4 + ext_len] = '\0'; return 4 + ext_len; }
            memcpy(out, tmp, stem_lim);
            memcpy(out + stem_lim, tmp + dot, ext_len);
            out[stem_lim + ext_len] = '\0';
            return stem_lim + ext_len;
        }
        size_t lim = max_bytes;
        while (lim > 0 && ((uint8_t)tmp[lim] & 0xC0u) == 0x80u) lim--;
        while (lim > 0 && (tmp[lim - 1] == '.' || tmp[lim - 1] == ' ')) lim--;
        if (lim == 0) { memcpy(out, "file.bin", 9); return 8; }
        memcpy(out, tmp, lim);
        out[lim] = '\0';
        return lim;
    }
    memcpy(out, tmp, len + 1);
    return len;
}

// "<name>.part" is the temporary file of an upload, so it cannot be a final name.
static int is_part_name(const char *s, size_t n) {
    return n >= 5 && strncasecmp(s + n - 5, ".part", 5) == 0;
}

static int is_valid_download_name(const char *nm, size_t nlen) {
    if (!nm || nlen == 0 || nm[0] == '.') return 0;
    for (size_t i = 0; i < nlen; i++) {
        uint8_t c = (uint8_t)nm[i];
        if (c < 0x20 || c == 0x7F || c == '/' || c == '\\' || c == '|') return 0;
    }
    return !is_part_name(nm, nlen);
}

static int mac_is_real_dir(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static int mac_ensure_real_dir(const char *path) {
    mkdir(path, 0755);
    return mac_is_real_dir(path);
}

static int sanitize_mac_download(const uint8_t *name, size_t name_len, char *full, size_t full_cap) {
    if (!name || name_len == 0 || !full || full_cap < 64u) return 0;
    const char *home = getenv("HOME");
    if (!home || !home[0]) return 0;
    char clean[256];
    mac_clean_utf8_filename(name, name_len, clean, sizeof(clean), 180);
    if (is_part_name(clean, strlen(clean))) return 0;
    char dl[384], dir[448];
    int n1 = snprintf(dl, sizeof(dl), "%s/Downloads", home);
    if (n1 <= 0 || (size_t)n1 >= sizeof(dl)) return 0;
    if (!mac_ensure_real_dir(dl)) return 0;
    int n2 = snprintf(dir, sizeof(dir), "%s/BloodDesk", dl);
    if (n2 <= 0 || (size_t)n2 >= sizeof(dir)) return 0;
    if (!mac_ensure_real_dir(dir)) return 0;
    int nw = snprintf(full, full_cap, "%s/%s", dir, clean);
    return (nw > 0 && (size_t)nw < full_cap);
}

static int resolve_existing_mac_download(const uint8_t *name, size_t name_len, char *full, size_t full_cap) {
    if (!name || !full || full_cap < 64u) return 0;
    if (!is_valid_download_name((const char *)name, name_len)) return 0;
    const char *home = getenv("HOME");
    if (!home || !home[0]) return 0;
    char dl[384], dir[448];
    int n1 = snprintf(dl, sizeof(dl), "%s/Downloads", home);
    if (n1 <= 0 || (size_t)n1 >= sizeof(dl) || !mac_is_real_dir(dl)) return 0;
    int nd = snprintf(dir, sizeof(dir), "%s/BloodDesk", dl);
    if (nd <= 0 || (size_t)nd >= sizeof(dir) || !mac_is_real_dir(dir)) return 0;
    DIR *dp = opendir(dir);
    if (!dp) return 0;
    int found = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        const char *nm = de->d_name;
        if (!nm || nm[0] == '.') continue;
        size_t nlen = strlen(nm);
        if (nlen == name_len && memcmp(nm, name, name_len) == 0) {
            int nw = snprintf(full, full_cap, "%s/%s", dir, nm);
            if (nw > 0 && (size_t)nw < full_cap) {
                struct stat st;
                if (lstat(full, &st) == 0 && S_ISREG(st.st_mode)) found = 1;
            }
            break;
        }
    }
    closedir(dp);
    return found;
}

static void mac_pick_unique_path(const char *base, char *out, size_t out_cap) {
    struct stat st;
    if (lstat(base, &st) != 0) {
        strncpy(out, base, out_cap - 1);
        out[out_cap - 1] = '\0';
        return;
    }
    const char *slash = strrchr(base, '/');
    const char *fname = slash ? (slash + 1) : base;
    const char *dot = strrchr(fname, '.');
    size_t ext_len = (dot && dot > fname && strlen(dot) <= 20) ? strlen(dot) : 0;
    size_t stem_len = ext_len > 0 ? (size_t)(dot - base) : strlen(base);
    for (int idx = 2; idx < 1000; idx++) {
        int nw = ext_len > 0
            ? snprintf(out, out_cap, "%.*s (%d)%s", (int)stem_len, base, idx, dot)
            : snprintf(out, out_cap, "%s (%d)", base, idx);
        if (nw > 0 && (size_t)nw < out_cap && lstat(out, &st) != 0) return;
    }
    strncpy(out, base, out_cap - 1);
    out[out_cap - 1] = '\0';
}

static FILE    *g_wr_f = NULL;
static char     g_wr_path[624] = {0};
static char     g_wr_tmp[624] = {0};
static uint64_t g_wr_pos = 0;

static int mac_is_disk_full(int e) {
    return e == ENOSPC
#ifdef EDQUOT
        || e == EDQUOT
#endif
        ;
}

// Updates pass_hash= in config.ini atomically (0600 temp file + rename), preserving other keys. len == 0 removes it.
int32_t bd_win_save_password_hash(const uint8_t *hash, size_t len) {
    if (len > 240u) return -1;
    if (len > 0) {
        if (!hash) return -1;
        for (size_t i = 0; i < len; i++) {
            uint8_t c = hash[i];
            if (c < 0x20 || c == 0x7F) return -1;
        }
    }
    char dir[448], path[512];
    if (!get_config_dir(dir, sizeof(dir))) return -2;
    snprintf(path, sizeof(path), "%s/config.ini", dir);
    errno = 0;
    FILE *in = bd_open_regular_nofollow(path, O_RDONLY, 0, "r");
    if (!in) {
        if (errno != ENOENT) return -2;
        if (len == 0) return 0;
    }
    char tmp[544];
    int nw = snprintf(tmp, sizeof(tmp), "%s.tmp.XXXXXX", path);
    if (nw <= 0 || (size_t)nw >= sizeof(tmp)) {
        if (in) fclose(in);
        return -2;
    }
    int fd = mkstemp(tmp);
    if (fd < 0) {
        if (in) fclose(in);
        return -2;
    }
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        unlink(tmp);
        if (in) fclose(in);
        return -2;
    }
    FILE *out = fdopen(fd, "w");
    if (!out) {
        close(fd);
        unlink(tmp);
        if (in) fclose(in);
        return -2;
    }
    int ok = 1;
    int need_nl = 0;
    if (in) {
        char line[1024];
        int at_bol = 1;
        int skip = 0;
        while (fgets(line, sizeof(line), in)) {
            size_t ll = strlen(line);
            int has_nl = (ll > 0 && line[ll - 1] == '\n');
            if (at_bol) skip = (strncmp(line, "pass_hash=", 10) == 0);
            if (!skip) {
                if (fwrite(line, 1, ll, out) != ll) { ok = 0; break; }
                need_nl = !has_nl;
            }
            at_bol = has_nl;
        }
        if (ferror(in)) ok = 0;
        mac_wipe(line, sizeof(line));
        fclose(in);
    }
    if (ok && len > 0) {
        if (need_nl && fputc('\n', out) == EOF) ok = 0;
        if (ok && fprintf(out, "pass_hash=%.*s\n", (int)len, (const char *)hash) < 0) ok = 0;
    }
    if (ok && fflush(out) != 0) ok = 0;
    if (fclose(out) != 0) ok = 0;
    if (!ok) {
        unlink(tmp);
        return -3;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -4;
    }
    return 0;
}

static void mac_wr_abort(void) {
    if (g_wr_f) {
        fclose(g_wr_f);
        g_wr_f = NULL;
    }
    if (g_wr_tmp[0] != '\0') {
        unlink(g_wr_tmp);
        g_wr_tmp[0] = '\0';
    }
    g_wr_path[0] = '\0';
    g_wr_pos = 0;
}

int32_t bd_win_file_write_chunk(const uint8_t *name, size_t name_len, uint64_t offset, const uint8_t *data, size_t data_len) {
    if (offset == UINT64_MAX || offset == (UINT64_MAX - 2ull)) {
        if (name && name_len > 0 && g_wr_f) {
            char check[600];
            if (!sanitize_mac_download(name, name_len, check, sizeof(check)) || strcmp(check, g_wr_path) != 0) {
                return -6; // Guard active HTTP/WS .part from being aborted by another transfer.
            }
        }
        mac_wr_abort();
        return 0;
    }
    if (offset == (UINT64_MAX - 1ull)) {
        if (!g_wr_f || g_wr_tmp[0] == '\0' || g_wr_path[0] == '\0') return -5;
        if (name && name_len > 0) {
            char check[600];
            if (!sanitize_mac_download(name, name_len, check, sizeof(check)) || strcmp(check, g_wr_path) != 0) {
                return -6;
            }
        }
        errno = 0;
        int fl = fflush(g_wr_f);
        int fl_err = errno;
        errno = 0;
        int cl = fclose(g_wr_f);
        int cl_err = errno;
        g_wr_f = NULL;
        if (fl != 0 || cl != 0) {
            unlink(g_wr_tmp);
            g_wr_tmp[0] = '\0';
            g_wr_path[0] = '\0';
            g_wr_pos = 0;
            return (mac_is_disk_full(fl_err) || mac_is_disk_full(cl_err)) ? -57 : -5;
        }
        int ln = -1;
        int ln_err = EEXIST;
        for (int tries = 0; tries < 8; tries++) {
            char final_path[640];
            mac_pick_unique_path(g_wr_path, final_path, sizeof(final_path));
            errno = 0;
            ln = link(g_wr_tmp, final_path);
            ln_err = errno;
            if (ln == 0 || ln_err != EEXIST) break;
        }
        unlink(g_wr_tmp);
        g_wr_tmp[0] = '\0';
        g_wr_path[0] = '\0';
        g_wr_pos = 0;
        if (ln != 0) return mac_is_disk_full(ln_err) ? -57 : -5;
        return 0;
    }
    const uint64_t max_file = 4ull * 1024ull * 1024ull * 1024ull;
    if (!name || name_len == 0 || offset > max_file || (uint64_t)data_len > max_file - offset || data_len > (size_t)INT32_MAX) return -1;
    char full[600];
    if (!sanitize_mac_download(name, name_len, full, sizeof(full))) return -1;
    if (!g_wr_f || offset == 0 || strcmp(full, g_wr_path) != 0) {
        if (g_wr_f && strcmp(full, g_wr_path) != 0) {
            return -6; // Another WS/HTTP upload owns the active .part handle; never clobber it.
        }
        mac_wr_abort();
        int nw = snprintf(g_wr_tmp, sizeof(g_wr_tmp), "%s.part", full);
        if (nw <= 0 || (size_t)nw >= sizeof(g_wr_tmp)) {
            g_wr_tmp[0] = '\0';
            g_wr_path[0] = '\0';
            return -2;
        }
        errno = 0;
        int oflags = (offset == 0) ? (O_WRONLY | O_CREAT | O_TRUNC) : (O_RDWR | O_CREAT);
        g_wr_f = bd_open_regular_nofollow(g_wr_tmp, oflags, 0600, offset == 0 ? "wb" : "r+b");
        if (!g_wr_f) {
            int e = errno;
            g_wr_tmp[0] = '\0';
            g_wr_path[0] = '\0';
            return mac_is_disk_full(e) ? -57 : -2;
        }
        setvbuf(g_wr_f, NULL, _IOFBF, 1024 * 1024);
        strncpy(g_wr_path, full, sizeof(g_wr_path) - 1);
        g_wr_path[sizeof(g_wr_path) - 1] = '\0';
        g_wr_pos = 0;
    }
    if (offset != g_wr_pos) {
        if (fseeko(g_wr_f, (off_t)offset, SEEK_SET) != 0) { mac_wr_abort(); return -3; }
        g_wr_pos = offset;
    }
    errno = 0;
    size_t wr = (data && data_len > 0) ? fwrite(data, 1, data_len, g_wr_f) : 0;
    g_wr_pos += wr;
    if (wr != data_len) {
        return mac_is_disk_full(errno) ? -57 : -4;
    }
    return (int32_t)wr;
}

int64_t bd_win_file_size(const uint8_t *name, size_t name_len) {
    char full[600];
    if (!resolve_existing_mac_download(name, name_len, full, sizeof(full))) return -1;
    struct stat st;
    if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) return -1;
    return (int64_t)st.st_size;
}

// Lists regular non-.part files in ~/Downloads/BloodDesk as "name|size\n" lines.
// Returns the byte count of the full list; when it is larger than `cap`, call again with a buffer of that size.
int32_t bd_win_file_list(uint8_t *dst, size_t cap) {
    if (!dst || cap < 2u) return 0;
    const char *home = getenv("HOME");
    if (!home || !home[0]) return 0;
    char dl[384], dir[448];
    int n1 = snprintf(dl, sizeof(dl), "%s/Downloads", home);
    if (n1 <= 0 || (size_t)n1 >= sizeof(dl) || !mac_is_real_dir(dl)) return 0;
    int nd = snprintf(dir, sizeof(dir), "%s/BloodDesk", dl);
    if (nd <= 0 || (size_t)nd >= sizeof(dir) || !mac_is_real_dir(dir)) return 0;
    DIR *dp = opendir(dir);
    if (!dp) return 0;
    size_t pos = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        const char *nm = de->d_name;
        if (!nm || !is_valid_download_name(nm, strlen(nm))) continue;
        char full[720];
        snprintf(full, sizeof(full), "%s/%s", dir, nm);
        struct stat st;
        if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        char line[1100];
        int wrote = snprintf(line, sizeof(line), "%s|%llu\n", nm, (unsigned long long)st.st_size);
        if (wrote <= 0 || (size_t)wrote >= sizeof(line)) continue;
        if (pos + (size_t)wrote > (size_t)INT32_MAX) break;
        // Keep counting past `cap` so the caller learns the size it needs.
        if (pos + (size_t)wrote <= cap) memcpy(dst + pos, line, (size_t)wrote);
        pos += (size_t)wrote;
    }
    closedir(dp);
    return (int32_t)pos;
}

static FILE    *g_rd_f = NULL;
static char     g_rd_path[600] = {0};
static uint64_t g_rd_pos = 0;

int32_t bd_win_file_read_chunk(const uint8_t *name, size_t name_len, uint64_t offset, uint8_t *out_buf, size_t out_cap) {
    if (offset == UINT64_MAX) {
        if (g_rd_f) { fclose(g_rd_f); g_rd_f = NULL; g_rd_path[0] = '\0'; g_rd_pos = 0; }
        return 0;
    }
    if (!out_buf || out_cap == 0) return -1;
    char full[600];
    if (!resolve_existing_mac_download(name, name_len, full, sizeof(full))) return -1;
    if (!g_rd_f || strcmp(full, g_rd_path) != 0) {
        if (g_rd_f) { fclose(g_rd_f); g_rd_f = NULL; }
        g_rd_f = bd_open_regular_nofollow(full, O_RDONLY, 0, "rb");
        if (!g_rd_f) { g_rd_path[0] = '\0'; return -2; }
        setvbuf(g_rd_f, NULL, _IOFBF, 1024 * 1024);
        strncpy(g_rd_path, full, sizeof(g_rd_path) - 1);
        g_rd_path[sizeof(g_rd_path) - 1] = '\0';
        g_rd_pos = 0;
    }
    if (offset != g_rd_pos) {
        if (fseeko(g_rd_f, (off_t)offset, SEEK_SET) != 0) { fclose(g_rd_f); g_rd_f = NULL; g_rd_path[0] = '\0'; g_rd_pos = 0; return -3; }
        g_rd_pos = offset;
    }
    size_t rd = fread(out_buf, 1, out_cap, g_rd_f);
    g_rd_pos += rd;
    if (rd < out_cap) { fclose(g_rd_f); g_rd_f = NULL; g_rd_path[0] = '\0'; g_rd_pos = 0; }
    return (int32_t)rd;
}

// ---- Multi-Monitor CoreGraphics Screen Capture ----
int32_t bd_win_monitor_count(void) {
    active_mac_display();
    return g_mac_mon_cnt > 0 ? (int32_t)g_mac_mon_cnt : 1;
}

int32_t bd_win_set_monitor(int32_t idx) {
    active_mac_display();
    if (idx < 0 || (uint32_t)idx >= g_mac_mon_cnt) idx = 0;
    g_mac_mon_idx = idx;
    return g_mac_mon_idx;
}

int32_t bd_win_list_windows(uint8_t *dst, size_t cap) { (void)dst; (void)cap; return -1; }
int32_t bd_win_set_window(const uint8_t *q, size_t q_len) { (void)q; (void)q_len; return -1; }

// Backing pixels of the display's current mode (3840x2160 for a "looks like 1920x1080" Retina mode),
// so frames are captured 1:1 instead of being resampled to points. Mouse injection maps frame
// coordinates through CGDisplayBounds (points), so it is independent of this size.
static int mac_display_pixel_size(CGDirectDisplayID d, uint32_t *out_w, uint32_t *out_h) {
    size_t w = 0, h = 0;
    if (d != 0 && g_CGDisplayCopyDisplayMode && g_CGDisplayModeGetPixelWidth && g_CGDisplayModeGetPixelHeight) {
        CGDisplayModeRef m = g_CGDisplayCopyDisplayMode(d);
        if (m) {
            w = g_CGDisplayModeGetPixelWidth(m);
            h = g_CGDisplayModeGetPixelHeight(m);
            if (g_CGDisplayModeRelease) g_CGDisplayModeRelease(m);
        }
    }
    if ((w == 0 || h == 0) && d != 0 && g_CGDisplayPixelsWide && g_CGDisplayPixelsHigh) {
        w = g_CGDisplayPixelsWide(d);
        h = g_CGDisplayPixelsHigh(d);
    }
    if (w == 0 || h == 0 || w > 16384u || h > 16384u) return -1;
    *out_w = (uint32_t)w;
    *out_h = (uint32_t)h;
    return 0;
}

// ---- ScreenCaptureKit Display Capture (macOS 14+) ----
// Stream setup, frame-status handling and backing-pixel sizing are adapted from vein
// servers/macos/screen.m, MIT License, Copyright (c) 2026 Upcastr (github.com/blooddownunder/vein).
// One SCStream per active display keeps only the newest complete frame as a retained CVPixelBuffer
// (latest frame wins, no queue). The H.264/HEVC path hands that IOSurface straight to VideoToolbox;
// the RGBA path does one BGRA->RGBA swizzle. CGDisplayCreateImage stays as the fallback on macOS 12-13,
// without Screen Recording permission, in builds without -fblocks, or with BLOODDESK_MAC_CAPTURE=cg.
static uint32_t g_sck_fps = 60u;
static int g_sck_direct_miss = 0; // Capture thread only, consumed by the next RGBA fallback.

static double sck_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0.0;
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

#if defined(__BLOCKS__)
typedef void *MacId;
typedef CVPixelBufferRef (*pCMSampleBufferGetImageBuffer)(CMSampleBufferRef);
typedef CFArrayRef (*pCMSampleBufferGetSampleAttachmentsArray)(CMSampleBufferRef, uint8_t);
typedef size_t (*pCVPixelBufferGetSize)(CVPixelBufferRef);
typedef const void *(*pCFDictionaryGetValue)(CFDictionaryRef, const void *);
typedef uint8_t (*pCFNumberGetValue)(CFNumberRef, CFIndex, void *);
typedef CFTypeRef (*pCFRetain)(CFTypeRef);
typedef struct { void *data; unsigned long height; unsigned long width; size_t row_bytes; } SckVImageBuffer;
typedef long (*pVImagePermute)(const SckVImageBuffer *, const SckVImageBuffer *, const uint8_t *, uint32_t);
typedef struct { uint32_t mNumberChannels; uint32_t mDataByteSize; void *mData; } BdAudioBuffer;
typedef struct { uint32_t mNumberBuffers; BdAudioBuffer mBuffers[8]; } BdAudioBufferList8;
typedef struct {
    double   mSampleRate;
    uint32_t mFormatID;
    uint32_t mFormatFlags;
    uint32_t mBytesPerPacket;
    uint32_t mFramesPerPacket;
    uint32_t mBytesPerFrame;
    uint32_t mChannelsPerFrame;
    uint32_t mBitsPerChannel;
    uint32_t mReserved;
} BdASBD;
typedef int32_t (*pCMSampleBufferGetAudioBufferListWithRetainedBlockBuffer)(
    CMSampleBufferRef, size_t *, void *, size_t, CFAllocatorRef, CFAllocatorRef, uint32_t, CMBlockBufferRef *);
typedef const BdASBD *(*pCMAudioFormatDescriptionGetStreamBasicDescription)(CMFormatDescriptionRef);
typedef void (^SckContentBlock)(MacId content, MacId error);
typedef void (^SckErrorBlock)(MacId error);

enum { SCK_OFF = 0, SCK_STARTING, SCK_RUNNING, SCK_FAILED, SCK_USER_STOPPED };
enum { SCK_BGRA = 0x42475241u, SCK_420V = 0x34323076u };

static struct {
    int tried, ok;
    MacId (*cls)(const char *);
    MacId (*sel)(const char *);
    void *send;
    void *(*pool_push)(void);
    void (*pool_pop)(void *);
    pCMSampleBufferGetImageBuffer sb_image;
    pCMSampleBufferGetSampleAttachmentsArray sb_attach;
    pCMSampleBufferGetAudioBufferListWithRetainedBlockBuffer sb_aud_bl;
    pCMAudioFormatDescriptionGetStreamBasicDescription fmt_asbd;
    pCVPixelBufferGetSize pb_w, pb_h;
    uint32_t (*pb_format)(CVPixelBufferRef);
    pCFDictionaryGetValue dict_get;
    pCFNumberGetValue num_get;
    pCFRetain retain;
    pVImagePermute permute;
    CFStringRef k_status;
    CFStringRef k_srgb;
    MacId output;
    dispatch_queue_t q;
} g_sck;

static pthread_mutex_t g_sck_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_sck_state = SCK_OFF;
static int g_sck_nv12 = 0;
static int g_sck_has_audio = 0;
static int g_sck_audio_unavail = 0;
static int g_aud_sck_want = 0;
static MacId g_sck_stream = NULL;
static CGDirectDisplayID g_sck_display = 0;
static uint32_t g_sck_w = 0, g_sck_h = 0;
static CVPixelBufferRef g_sck_frame = NULL;
static uint64_t g_sck_seq = 0, g_sck_gen = 0;
static double g_sck_retry_at = 0.0, g_sck_last_use = 0.0;
static uint32_t g_sck_fails = 0;
static dispatch_source_t g_sck_timer = NULL;
static int g_sck_logged = 0;
// Consumer-side bookkeeping (capture thread only).
static uint64_t g_sck_rgba_seq = 0, g_sck_enc_seq = 0;
static const uint8_t *g_sck_rgba_dst = NULL;
static uint32_t g_sck_rgba_w = 0, g_sck_rgba_h = 0;

// ---- ScreenCaptureKit System Audio ring buffer (24 kHz mono IMA-ADPCM, matches native/audio_win32.c) ----
#define MAC_AUD_RING_CAP 24000u
static pthread_mutex_t g_aud_mu = PTHREAD_MUTEX_INITIALIZER;
static int16_t  g_aud_ring[MAC_AUD_RING_CAP];
static size_t   g_aud_rpos = 0, g_aud_wpos = 0, g_aud_count = 0;
static int      g_aud_running = 0;
static int      g_aud_pred = 0;
static int      g_aud_idx = 0;
static int16_t  g_aud_pcm_left = 0;
static int      g_aud_pcm_left_n = 0;
static double   g_aud_rs_phase = 0.0;
static float    g_aud_rs_prev = 0.0f;

static void aud_ring_push_s16_locked(int16_t s) {
    if (g_aud_count >= MAC_AUD_RING_CAP) {
        g_aud_rpos = (g_aud_rpos + 1u) % MAC_AUD_RING_CAP;
        g_aud_count--;
    }
    g_aud_ring[g_aud_wpos] = s;
    g_aud_wpos = (g_aud_wpos + 1u) % MAC_AUD_RING_CAP;
    g_aud_count++;
}

static void sck_on_audio_sample(CMSampleBufferRef sb) {
    if (!__atomic_load_n(&g_aud_running, __ATOMIC_ACQUIRE)) return;
    if (!g_sck.sb_aud_bl || !g_sck.fmt_asbd || !g_CMGetFmt || !g_CFRelease) return;
    CMFormatDescriptionRef fmt = g_CMGetFmt(sb);
    const BdASBD *asbd = fmt ? g_sck.fmt_asbd(fmt) : NULL;
    if (!asbd || asbd->mFormatID != 0x6C70636Du /* 'lpcm' */ || !(asbd->mSampleRate >= 8000.0 && asbd->mSampleRate <= 384000.0)) return;
    int is_float = (asbd->mFormatFlags & 1u /* kAudioFormatFlagIsFloat */) != 0;
    int is_signed = (asbd->mFormatFlags & 4u /* kAudioFormatFlagIsSignedInteger */) != 0;
    int is_non_interleaved = (asbd->mFormatFlags & 0x20u /* kAudioFormatFlagIsNonInterleaved */) != 0;
    uint32_t bits = asbd->mBitsPerChannel;
    if (is_float && bits != 32u) return;
    if (!is_float && (!is_signed || bits != 16u)) return;

    BdAudioBufferList8 abl;
    memset(&abl, 0, sizeof(abl));
    size_t needed = 0;
    CMBlockBufferRef bb = NULL;
    if (g_sck.sb_aud_bl(sb, &needed, &abl, sizeof(abl), NULL, NULL, 0, &bb) != 0 || !bb) return;
    if (abl.mNumberBuffers == 0 || abl.mNumberBuffers > 8u) { g_CFRelease(bb); return; }

    size_t sample_bytes = bits / 8u;
    size_t n_frames = 0;
    if (is_non_interleaved) {
        if (!abl.mBuffers[0].mData) { g_CFRelease(bb); return; }
        n_frames = (size_t)abl.mBuffers[0].mDataByteSize / sample_bytes;
    } else {
        uint32_t ch = abl.mBuffers[0].mNumberChannels ? abl.mBuffers[0].mNumberChannels : asbd->mChannelsPerFrame;
        if (ch == 0 || !abl.mBuffers[0].mData) { g_CFRelease(bb); return; }
        n_frames = (size_t)abl.mBuffers[0].mDataByteSize / (sample_bytes * (size_t)ch);
    }
    if (n_frames == 0 || n_frames > 16384u) { g_CFRelease(bb); return; }

    double src_rate = asbd->mSampleRate;
    double step = src_rate / 24000.0;
    int direct = (src_rate >= 23999.0 && src_rate <= 24001.0);

    pthread_mutex_lock(&g_aud_mu);
    if (g_aud_running) {
        for (size_t i = 0; i < n_frames; i++) {
            float mono = 0.0f;
            if (is_non_interleaved) {
                uint32_t nb = abl.mNumberBuffers;
                for (uint32_t b = 0; b < nb; b++) {
                    if (!abl.mBuffers[b].mData) continue;
                    size_t avail = (size_t)abl.mBuffers[b].mDataByteSize / sample_bytes;
                    if (i >= avail) continue;
                    if (is_float) {
                        mono += ((const float *)abl.mBuffers[b].mData)[i];
                    } else {
                        mono += (float)((const int16_t *)abl.mBuffers[b].mData)[i] / 32768.0f;
                    }
                }
                mono /= (float)nb;
            } else {
                uint32_t ch = abl.mBuffers[0].mNumberChannels ? abl.mBuffers[0].mNumberChannels : asbd->mChannelsPerFrame;
                if (is_float) {
                    const float *fp = (const float *)abl.mBuffers[0].mData + i * (size_t)ch;
                    for (uint32_t c = 0; c < ch; c++) mono += fp[c];
                } else {
                    const int16_t *sp = (const int16_t *)abl.mBuffers[0].mData + i * (size_t)ch;
                    for (uint32_t c = 0; c < ch; c++) mono += (float)sp[c] / 32768.0f;
                }
                mono /= (float)ch;
            }
            if (!(mono >= -16.0f && mono <= 16.0f)) mono = 0.0f;
            if (direct) {
                float v = mono > 0.999f ? 0.999f : (mono < -0.999f ? -0.999f : mono);
                aud_ring_push_s16_locked((int16_t)(v * 32767.0f));
            } else {
                while (g_aud_rs_phase <= (double)i) {
                    double frac = g_aud_rs_phase - (double)i + 1.0;
                    if (frac < 0.0) frac = 0.0;
                    if (frac > 1.0) frac = 1.0;
                    float v = (float)((double)g_aud_rs_prev * (1.0 - frac) + (double)mono * frac);
                    if (!(v >= -1.0f && v <= 1.0f)) v = 0.0f;
                    if (v > 0.999f) v = 0.999f;
                    if (v < -0.999f) v = -0.999f;
                    aud_ring_push_s16_locked((int16_t)(v * 32767.0f));
                    g_aud_rs_phase += step;
                }
                g_aud_rs_prev = mono;
            }
        }
        if (!direct) {
            g_aud_rs_phase -= (double)n_frames;
            if (g_aud_rs_phase < -1.0) g_aud_rs_phase = 0.0;
        }
    }
    pthread_mutex_unlock(&g_aud_mu);
    g_CFRelease(bb);
}

static int sck_os_major(void) {
    char v[32] = {0};
    size_t n = sizeof(v) - 1;
    if (sysctlbyname("kern.osproductversion", v, &n, NULL, 0) != 0) return 0;
    return atoi(v);
}

static int sck_pb_matches(CVPixelBufferRef pb, uint32_t w, uint32_t h) {
    return g_sck.pb_w(pb) == (size_t)w && g_sck.pb_h(pb) == (size_t)h;
}

static void sck_on_sample(MacId self, MacId cmd, MacId stream, CMSampleBufferRef sb, long type) {
    (void)self; (void)cmd;
    if (!sb) return;
    if (type == 1 /* SCStreamOutputTypeAudio */) {
        pthread_mutex_lock(&g_sck_mu);
        int ours = (stream == g_sck_stream);
        pthread_mutex_unlock(&g_sck_mu);
        if (ours) sck_on_audio_sample(sb);
        return;
    }
    if (type != 0 /* SCStreamOutputTypeScreen */) return;
    CVPixelBufferRef pb = g_sck.sb_image(sb);
    if (!pb) return;
    // Only SCFrameStatusComplete (0) carries new pixels; Idle/Blank/Suspended keep the last frame.
    CFArrayRef att = g_sck.sb_attach(sb, 0);
    if (!att || g_CFArrayGetCount(att) < 1) return;
    CFDictionaryRef info = (CFDictionaryRef)g_CFArrayGetValueAtIndex(att, 0);
    CFNumberRef st = info ? (CFNumberRef)g_sck.dict_get(info, g_sck.k_status) : NULL;
    int64_t status = -1;
    if (!st || !g_sck.num_get(st, 4 /* kCFNumberSInt64Type */, &status) || status != 0) return;
    CVPixelBufferRef old = NULL;
    pthread_mutex_lock(&g_sck_mu);
    if (stream == g_sck_stream) {
        g_sck.retain(pb);
        old = g_sck_frame;
        g_sck_frame = pb;
        g_sck_seq++;
    }
    pthread_mutex_unlock(&g_sck_mu);
    if (old) g_CFRelease(old);
}

static void sck_release_later(MacId stream) {
    if (!stream) return;
    SckErrorBlock done = ^(MacId e) { (void)e; g_CFRelease(stream); };
    ((void (*)(MacId, MacId, SckErrorBlock))g_sck.send)(stream, g_sck.sel("stopCaptureWithCompletionHandler:"), done);
}

static void sck_log_error(const char *what, MacId err) {
    long code = err ? ((long (*)(MacId, MacId))g_sck.send)(err, g_sck.sel("code")) : 0;
    MacId desc = err ? ((MacId (*)(MacId, MacId))g_sck.send)(err, g_sck.sel("localizedDescription")) : NULL;
    const char *s = desc ? ((const char *(*)(MacId, MacId))g_sck.send)(desc, g_sck.sel("UTF8String")) : NULL;
    fprintf(stderr, "[blooddesk] ScreenCaptureKit %s (%ld%s%s); using CoreGraphics until it recovers\n", what, code, s ? ": " : "", s ? s : "");
    fflush(stderr);
}

static void sck_on_stop(MacId self, MacId cmd, MacId stream, MacId err) {
    (void)self; (void)cmd;
    long code = err ? ((long (*)(MacId, MacId))g_sck.send)(err, g_sck.sel("code")) : 0;
    CVPixelBufferRef old = NULL;
    int ours = 0;
    pthread_mutex_lock(&g_sck_mu);
    if (stream == g_sck_stream) {
        ours = 1;
        g_sck_stream = NULL;
        g_sck_gen++;
        old = g_sck_frame;
        g_sck_frame = NULL;
        if (code == -3817 /* SCStreamErrorUserStopped: Stop in the menu bar */) {
            g_sck_state = SCK_USER_STOPPED;
        } else {
            // Display sleep, unplug, mode change or replayd restart: retry with backoff.
            g_sck_state = SCK_FAILED;
            g_sck_fails++;
            g_sck_retry_at = sck_now() + (g_sck_fails < 5 ? 0.5 * (double)(1u << g_sck_fails) : 15.0);
        }
    }
    pthread_mutex_unlock(&g_sck_mu);
    if (old) g_CFRelease(old);
    if (!ours) return;
    if (code == -3817) {
        fprintf(stderr, "[blooddesk] Screen sharing stopped from the menu bar; video paused until the viewer reconnects\n");
        fflush(stderr);
    } else {
        sck_log_error("stream stopped", err);
    }
    // Release outside the delegate callback that SCStream is still running.
    dispatch_async(g_sck.q, ^{ g_CFRelease(stream); });
}

static int sck_load(void) {
    if (g_sck.tried) return g_sck.ok;
    g_sck.tried = 1;
    const char *mode = getenv("BLOODDESK_MAC_CAPTURE");
    if (mode && strcmp(mode, "cg") == 0) return 0;
    if (!(mode && strcmp(mode, "sck") == 0) && sck_os_major() < 14) return 0;
    load_apple_frameworks();
    void *lo = dlopen("/usr/lib/libobjc.A.dylib", RTLD_LAZY);
    void *sck = dlopen("/System/Library/Frameworks/ScreenCaptureKit.framework/ScreenCaptureKit", RTLD_LAZY);
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);
    void *cg = dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", RTLD_LAZY);
    void *cv = dlopen("/System/Library/Frameworks/CoreVideo.framework/CoreVideo", RTLD_LAZY);
    void *cm = dlopen("/System/Library/Frameworks/CoreMedia.framework/CoreMedia", RTLD_LAZY);
    void *acc = dlopen("/System/Library/Frameworks/Accelerate.framework/Accelerate", RTLD_LAZY);
    if (!lo || !sck || !cf || !cg || !cv || !cm || !g_CFRelease || !g_CFArrayGetCount || !g_CFArrayGetValueAtIndex ||
        !g_CVPBLock || !g_CVPBUnlock || !g_CVPBBase || !g_CVPBStride) return 0;
    g_sck.cls = (MacId (*)(const char *))dlsym(lo, "objc_getClass");
    g_sck.sel = (MacId (*)(const char *))dlsym(lo, "sel_registerName");
    g_sck.send = dlsym(lo, "objc_msgSend");
    g_sck.pool_push = (void *(*)(void))dlsym(lo, "objc_autoreleasePoolPush");
    g_sck.pool_pop = (void (*)(void *))dlsym(lo, "objc_autoreleasePoolPop");
    MacId (*alloc_pair)(MacId, const char *, size_t) = (MacId (*)(MacId, const char *, size_t))dlsym(lo, "objc_allocateClassPair");
    void (*reg_pair)(MacId) = (void (*)(MacId))dlsym(lo, "objc_registerClassPair");
    uint8_t (*add_method)(MacId, MacId, void (*)(void), const char *) = (uint8_t (*)(MacId, MacId, void (*)(void), const char *))dlsym(lo, "class_addMethod");
    uint8_t (*add_proto)(MacId, MacId) = (uint8_t (*)(MacId, MacId))dlsym(lo, "class_addProtocol");
    MacId (*get_proto)(const char *) = (MacId (*)(const char *))dlsym(lo, "objc_getProtocol");
    g_sck.sb_image = (pCMSampleBufferGetImageBuffer)dlsym(cm, "CMSampleBufferGetImageBuffer");
    g_sck.sb_attach = (pCMSampleBufferGetSampleAttachmentsArray)dlsym(cm, "CMSampleBufferGetSampleAttachmentsArray");
    g_sck.sb_aud_bl = (pCMSampleBufferGetAudioBufferListWithRetainedBlockBuffer)dlsym(cm, "CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer");
    g_sck.fmt_asbd = (pCMAudioFormatDescriptionGetStreamBasicDescription)dlsym(cm, "CMAudioFormatDescriptionGetStreamBasicDescription");
    g_sck.pb_w = (pCVPixelBufferGetSize)dlsym(cv, "CVPixelBufferGetWidth");
    g_sck.pb_h = (pCVPixelBufferGetSize)dlsym(cv, "CVPixelBufferGetHeight");
    g_sck.pb_format = (uint32_t (*)(CVPixelBufferRef))dlsym(cv, "CVPixelBufferGetPixelFormatType");
    g_sck.dict_get = (pCFDictionaryGetValue)dlsym(cf, "CFDictionaryGetValue");
    g_sck.num_get = (pCFNumberGetValue)dlsym(cf, "CFNumberGetValue");
    g_sck.retain = (pCFRetain)dlsym(cf, "CFRetain");
    g_sck.permute = acc ? (pVImagePermute)dlsym(acc, "vImagePermuteChannels_ARGB8888") : NULL;
    CFStringRef *ks = (CFStringRef *)dlsym(sck, "SCStreamFrameInfoStatus");
    CFStringRef *kc = (CFStringRef *)dlsym(cg, "kCGColorSpaceSRGB");
    g_sck.k_status = ks ? *ks : NULL;
    g_sck.k_srgb = kc ? *kc : NULL;
    if (!g_sck.cls || !g_sck.sel || !g_sck.send || !alloc_pair || !reg_pair || !add_method || !g_sck.sb_image ||
        !g_sck.sb_attach || !g_sck.pb_w || !g_sck.pb_h || !g_sck.pb_format || !g_sck.dict_get || !g_sck.num_get || !g_sck.retain ||
        !g_sck.k_status || !g_sck.cls("SCStream") || !g_sck.cls("SCShareableContent")) return 0;
    MacId oc = alloc_pair(g_sck.cls("NSObject"), "BloodDeskSCKOutput", 0);
    if (oc) {
        add_method(oc, g_sck.sel("stream:didOutputSampleBuffer:ofType:"), (void (*)(void))sck_on_sample, "v@:@^{opaqueCMSampleBuffer=}q");
        add_method(oc, g_sck.sel("stream:didStopWithError:"), (void (*)(void))sck_on_stop, "v@:@@");
        if (add_proto && get_proto) {
            MacId p1 = get_proto("SCStreamOutput"), p2 = get_proto("SCStreamDelegate");
            if (p1) add_proto(oc, p1);
            if (p2) add_proto(oc, p2);
        }
        reg_pair(oc);
    } else {
        oc = g_sck.cls("BloodDeskSCKOutput");
    }
    if (!oc) return 0;
    MacId o = ((MacId (*)(MacId, MacId))g_sck.send)(oc, g_sck.sel("alloc"));
    g_sck.output = o ? ((MacId (*)(MacId, MacId))g_sck.send)(o, g_sck.sel("init")) : NULL;
    g_sck.q = dispatch_queue_create("com.blooddesk.sck", DISPATCH_QUEUE_SERIAL);
    g_sck.ok = (g_sck.output && g_sck.q) ? 1 : 0;
    return g_sck.ok;
}

static void sck_fail(uint64_t gen, const char *what, MacId err) {
    int ours = 0;
    pthread_mutex_lock(&g_sck_mu);
    if (gen == g_sck_gen && g_sck_state == SCK_STARTING) {
        ours = 1;
        g_sck_state = SCK_FAILED;
        g_sck_fails++;
        g_sck_retry_at = sck_now() + (g_sck_fails < 5 ? 0.5 * (double)(1u << g_sck_fails) : 15.0);
    }
    pthread_mutex_unlock(&g_sck_mu);
    if (ours) sck_log_error(what, err);
}

static void sck_on_content(uint64_t gen, CGDirectDisplayID d, uint32_t w, uint32_t h, uint32_t fps, uint32_t format, MacId content, MacId err) {
    typedef MacId (*m0)(MacId, MacId);
    void *snd = g_sck.send;
    void *pool = g_sck.pool_push ? g_sck.pool_push() : NULL;
    MacId display = NULL;
    if (content && !err) {
        MacId arr = ((m0)snd)(content, g_sck.sel("displays"));
        unsigned long n = arr ? ((unsigned long (*)(MacId, MacId))snd)(arr, g_sck.sel("count")) : 0;
        for (unsigned long i = 0; i < n; i++) {
            MacId x = ((MacId (*)(MacId, MacId, unsigned long))snd)(arr, g_sck.sel("objectAtIndex:"), i);
            if (x && ((uint32_t (*)(MacId, MacId))snd)(x, g_sck.sel("displayID")) == d) { display = x; break; }
        }
    }
    if (!display) {
        sck_fail(gen, err ? "cannot list displays" : "display not found", err);
        if (pool) g_sck.pool_pop(pool);
        return;
    }
    MacId cfg = ((m0)snd)(g_sck.cls("SCStreamConfiguration"), g_sck.sel("new"));
    ((void (*)(MacId, MacId, size_t))snd)(cfg, g_sck.sel("setWidth:"), (size_t)w);
    ((void (*)(MacId, MacId, size_t))snd)(cfg, g_sck.sel("setHeight:"), (size_t)h);
    ((void (*)(MacId, MacId, uint32_t))snd)(cfg, g_sck.sel("setPixelFormat:"), format);
    CMTime iv = { 1, (int32_t)fps, 1 /* kCMTimeFlags_Valid */, 0 };
    ((void (*)(MacId, MacId, CMTime))snd)(cfg, g_sck.sel("setMinimumFrameInterval:"), iv);
    ((void (*)(MacId, MacId, long))snd)(cfg, g_sck.sel("setQueueDepth:"), 4L);
    ((void (*)(MacId, MacId, signed char))snd)(cfg, g_sck.sel("setShowsCursor:"), (signed char)1);
    // sRGB tagging is a GPU-side conversion inside the compositor, not a per-frame CPU ICC pass.
    if (g_sck.k_srgb) ((void (*)(MacId, MacId, CFStringRef))snd)(cfg, g_sck.sel("setColorSpaceName:"), g_sck.k_srgb);
    MacId sel_res = g_sck.sel("setCaptureResolution:");
    if (((signed char (*)(MacId, MacId, MacId))snd)(cfg, g_sck.sel("respondsToSelector:"), sel_res))
        ((void (*)(MacId, MacId, long))snd)(cfg, sel_res, 1L /* SCCaptureResolutionBest */);
    pthread_mutex_lock(&g_sck_mu);
    int want_audio = g_aud_sck_want;
    pthread_mutex_unlock(&g_sck_mu);
    int audio_cfg = 0;
    MacId sel_aud = g_sck.sel("setCapturesAudio:");
    if (want_audio) {
        if (((signed char (*)(MacId, MacId, MacId))snd)(cfg, g_sck.sel("respondsToSelector:"), sel_aud)) {
            ((void (*)(MacId, MacId, signed char))snd)(cfg, sel_aud, (signed char)1);
            MacId sel_excl = g_sck.sel("setExcludesCurrentProcessAudio:");
            if (((signed char (*)(MacId, MacId, MacId))snd)(cfg, g_sck.sel("respondsToSelector:"), sel_excl))
                ((void (*)(MacId, MacId, signed char))snd)(cfg, sel_excl, (signed char)1);
            MacId sel_sr = g_sck.sel("setSampleRate:");
            if (((signed char (*)(MacId, MacId, MacId))snd)(cfg, g_sck.sel("respondsToSelector:"), sel_sr))
                ((void (*)(MacId, MacId, long))snd)(cfg, sel_sr, 24000L);
            MacId sel_ch = g_sck.sel("setChannelCount:");
            if (((signed char (*)(MacId, MacId, MacId))snd)(cfg, g_sck.sel("respondsToSelector:"), sel_ch))
                ((void (*)(MacId, MacId, long))snd)(cfg, sel_ch, 1L);
            audio_cfg = 1;
        } else {
            pthread_mutex_lock(&g_sck_mu);
            g_sck_audio_unavail = 1;
            g_aud_sck_want = 0;
            pthread_mutex_unlock(&g_sck_mu);
            __atomic_store_n(&g_aud_running, 0, __ATOMIC_RELEASE);
        }
    }
    MacId empty = ((m0)snd)(g_sck.cls("NSArray"), g_sck.sel("array"));
    MacId filter = ((m0)snd)(g_sck.cls("SCContentFilter"), g_sck.sel("alloc"));
    filter = ((MacId (*)(MacId, MacId, MacId, MacId))snd)(filter, g_sck.sel("initWithDisplay:excludingWindows:"), display, empty);
    MacId stream = ((m0)snd)(g_sck.cls("SCStream"), g_sck.sel("alloc"));
    stream = filter ? ((MacId (*)(MacId, MacId, MacId, MacId, MacId))snd)(stream, g_sck.sel("initWithFilter:configuration:delegate:"), filter, cfg, g_sck.output) : NULL;
    if (filter) g_CFRelease(filter);
    g_CFRelease(cfg);
    MacId add_err = NULL;
    signed char added = stream ? ((signed char (*)(MacId, MacId, MacId, long, MacId, MacId *))snd)(
        stream, g_sck.sel("addStreamOutput:type:sampleHandlerQueue:error:"), g_sck.output, 0L, (MacId)g_sck.q, &add_err) : 0;
    if (!added) {
        if (stream) g_CFRelease(stream);
        sck_fail(gen, "cannot add stream output", add_err);
        if (pool) g_sck.pool_pop(pool);
        return;
    }
    int audio_added = 0;
    if (audio_cfg) {
        MacId aud_err = NULL;
        if (((signed char (*)(MacId, MacId, MacId, long, MacId, MacId *))snd)(
                stream, g_sck.sel("addStreamOutput:type:sampleHandlerQueue:error:"), g_sck.output, 1L, (MacId)g_sck.q, &aud_err)) {
            audio_added = 1;
        } else {
            sck_log_error("cannot add audio output", aud_err);
            pthread_mutex_lock(&g_sck_mu);
            g_sck_audio_unavail = 1;
            g_aud_sck_want = 0;
            pthread_mutex_unlock(&g_sck_mu);
            __atomic_store_n(&g_aud_running, 0, __ATOMIC_RELEASE);
        }
    }
    int ours = 0;
    pthread_mutex_lock(&g_sck_mu);
    if (gen == g_sck_gen && g_sck_state == SCK_STARTING) {
        ours = 1;
        g_sck_stream = stream;
        g_sck_display = d;
        g_sck_w = w;
        g_sck_h = h;
        g_sck_has_audio = audio_added;
    }
    pthread_mutex_unlock(&g_sck_mu);
    if (!ours) {
        g_CFRelease(stream);
        if (pool) g_sck.pool_pop(pool);
        return;
    }
    SckErrorBlock started = ^(MacId e) {
        int drop = 0;
        CVPixelBufferRef old = NULL;
        pthread_mutex_lock(&g_sck_mu);
        if (gen == g_sck_gen && g_sck_stream == stream) {
            if (!e) {
                g_sck_state = SCK_RUNNING;
                g_sck_fails = 0;
            } else {
                drop = 1;
                g_sck_stream = NULL;
                old = g_sck_frame;
                g_sck_frame = NULL;
                g_sck_gen++;
                g_sck_state = SCK_FAILED;
                g_sck_fails++;
                g_sck_retry_at = sck_now() + (g_sck_fails < 5 ? 0.5 * (double)(1u << g_sck_fails) : 15.0);
            }
        }
        pthread_mutex_unlock(&g_sck_mu);
        if (!e && !g_sck_logged) {
            g_sck_logged = 1;
            fprintf(stderr, "[blooddesk] Screen capture: ScreenCaptureKit %ux%u (display %u)\n", w, h, d);
            fflush(stderr);
        }
        if (drop) {
            if (old) g_CFRelease(old);
            sck_log_error("cannot start capture", e);
            g_CFRelease(stream);
        }
    };
    ((void (*)(MacId, MacId, SckErrorBlock))snd)(stream, g_sck.sel("startCaptureWithCompletionHandler:"), started);
    if (pool) g_sck.pool_pop(pool);
}

// Detaches the live stream under g_sck_mu; the caller stops it after unlocking.
static MacId sck_detach_locked(CVPixelBufferRef *old_frame) {
    MacId s = g_sck_stream;
    g_sck_stream = NULL;
    g_sck_gen++;
    *old_frame = g_sck_frame;
    g_sck_frame = NULL;
    g_sck_has_audio = 0;
    g_sck_state = SCK_OFF;
    return s;
}

// A capture nobody reads for 5 s is stopped, so the menu-bar recording indicator and the
// compositor work end with the session. The next capture call restarts it.
static void sck_idle_tick(void) {
    MacId s = NULL;
    CVPixelBufferRef old = NULL;
    pthread_mutex_lock(&g_sck_mu);
    if (g_sck_state != SCK_OFF && !__atomic_load_n(&g_aud_running, __ATOMIC_ACQUIRE) && sck_now() - g_sck_last_use > 5.0) {
        s = sck_detach_locked(&old);
        if (g_sck_timer) {
            dispatch_source_cancel(g_sck_timer);
            dispatch_release(g_sck_timer);
            g_sck_timer = NULL;
        }
    }
    pthread_mutex_unlock(&g_sck_mu);
    if (old) g_CFRelease(old);
    sck_release_later(s);
}

static void sck_shutdown(void) {
    if (!g_sck.ok) return;
    MacId s = NULL;
    CVPixelBufferRef old = NULL;
    pthread_mutex_lock(&g_sck_mu);
    s = sck_detach_locked(&old);
    pthread_mutex_unlock(&g_sck_mu);
    if (old) g_CFRelease(old);
    if (!s) return;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    SckErrorBlock done = ^(MacId e) { (void)e; dispatch_semaphore_signal(sem); };
    ((void (*)(MacId, MacId, SckErrorBlock))g_sck.send)(s, g_sck.sel("stopCaptureWithCompletionHandler:"), done);
    (void)dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 500000000LL));
}

// Returns the newest frame (retained; caller releases) when it matches w x h on display d.
// NULL means "use CoreGraphics for this frame" unless *paused is set (user pressed Stop).
static CVPixelBufferRef sck_acquire(CGDirectDisplayID d, uint32_t w, uint32_t h, int nv12, uint64_t *seq, int *paused) {
    *paused = 0;
    *seq = 0;
    if (d == 0 || !sck_load()) return NULL;
    static int exit_hooked = 0;
    if (!exit_hooked) { exit_hooked = 1; atexit(sck_shutdown); }
    double now = sck_now();
    MacId stop_s = NULL;
    CVPixelBufferRef old = NULL, out = NULL;
    int start = 0;
    uint64_t gen = 0;
    uint32_t fps = g_sck_fps;
    pthread_mutex_lock(&g_sck_mu);
    g_sck_last_use = now;
    if (!g_sck_timer) {
        g_sck_timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, g_sck.q);
        if (g_sck_timer) {
            dispatch_source_set_timer(g_sck_timer, dispatch_time(DISPATCH_TIME_NOW, 1000000000LL), 1000000000ULL, 100000000ULL);
            dispatch_source_set_event_handler(g_sck_timer, ^{ sck_idle_tick(); });
            dispatch_resume(g_sck_timer);
        }
    }
    if (g_sck_state == SCK_USER_STOPPED) {
        *paused = 1;
        pthread_mutex_unlock(&g_sck_mu);
        return NULL;
    }
    // VideoToolbox also accepts BGRA. Keep a working BGRA stream, but never feed NV12 to RAW/JPEG.
    if ((g_sck_state == SCK_STARTING || g_sck_state == SCK_RUNNING) &&
        (d != g_sck_display || w != g_sck_w || h != g_sck_h || (g_sck_nv12 && !nv12))) {
        stop_s = sck_detach_locked(&old);
        g_sck_fails = 0;
    }
    if (g_sck_state == SCK_OFF || (g_sck_state == SCK_FAILED && now >= g_sck_retry_at)) {
        if (g_CGPreflightScreenCaptureAccess && !g_CGPreflightScreenCaptureAccess()) {
            // No Screen Recording grant: never prompt from here; CoreGraphics reports it clearly.
            g_sck_state = SCK_FAILED;
            g_sck_retry_at = now + 30.0;
        } else {
            start = 1;
            if (g_sck_state == SCK_FAILED) nv12 = 0;
            g_sck_nv12 = nv12;
            gen = ++g_sck_gen;
            g_sck_state = SCK_STARTING;
            g_sck_display = d;
            g_sck_w = w;
            g_sck_h = h;
        }
    }
    if (g_sck_frame && sck_pb_matches(g_sck_frame, w, h)) {
        out = g_sck_frame;
        g_sck.retain(out);
        *seq = g_sck_seq;
    }
    pthread_mutex_unlock(&g_sck_mu);
    if (old) g_CFRelease(old);
    sck_release_later(stop_s);
    if (start) {
        uint32_t format = nv12 ? SCK_420V : SCK_BGRA;
        SckContentBlock got = ^(MacId content, MacId err) { sck_on_content(gen, d, w, h, fps, format, content, err); };
        ((void (*)(MacId, MacId, signed char, signed char, SckContentBlock))g_sck.send)(
            g_sck.cls("SCShareableContent"), g_sck.sel("getShareableContentExcludingDesktopWindows:onScreenWindowsOnly:completionHandler:"),
            (signed char)0, (signed char)1, got);
    }
    return out;
}

// BGRA CVPixelBuffer -> tightly packed RGBA (alpha forced opaque). vImage uses NEON/SSE when present.
static int sck_copy_rgba(CVPixelBufferRef pb, uint8_t *dst, uint32_t w, uint32_t h) {
    const uint8_t *src = (const uint8_t *)g_CVPBBase(pb);
    size_t bpr = g_CVPBStride(pb);
    if (!src || bpr < (size_t)w * 4u) return 0;
    static const uint8_t map[4] = { 2, 1, 0, 3 };
    if (g_sck.permute) {
        SckVImageBuffer s = { (void *)src, h, w, bpr };
        SckVImageBuffer o = { dst, h, w, (size_t)w * 4u };
        if (g_sck.permute(&s, &o, map, 0) == 0) return 1;
    }
    for (uint32_t y = 0; y < h; y++) {
        const uint32_t *s = (const uint32_t *)(const void *)(src + (size_t)y * bpr);
        uint32_t *o = (uint32_t *)(void *)(dst + (size_t)y * w * 4u);
        for (uint32_t x = 0; x < w; x++) {
            uint32_t v = s[x];
            o[x] = (v & 0x0000FF00u) | ((v >> 16) & 0xFFu) | ((v & 0xFFu) << 16) | 0xFF000000u;
        }
    }
    return 1;
}

// >0 bytes written, 0 = unchanged since the last call into this buffer, -3 = paused, -99 = use CoreGraphics.
static int32_t sck_capture_rgba(CGDirectDisplayID d, uint8_t *dst, uint32_t w, uint32_t h) {
    uint64_t seq = 0;
    int paused = 0;
    // A direct miss triggers an immediate RGBA poll. Let the new stream finish starting.
    CVPixelBufferRef pb = sck_acquire(d, w, h, g_sck_direct_miss, &seq, &paused);
    g_sck_direct_miss = 0;
    if (paused) return -3;
    if (!pb) return -99;
    if (seq == g_sck_rgba_seq && dst == g_sck_rgba_dst && w == g_sck_rgba_w && h == g_sck_rgba_h) {
        g_CFRelease(pb);
        return 0;
    }
    if (g_sck.pb_format(pb) != SCK_BGRA || g_CVPBLock(pb, 1 /* kCVPixelBufferLock_ReadOnly */) != 0) {
        g_CFRelease(pb);
        return -99;
    }
    int copied = sck_copy_rgba(pb, dst, w, h);
    g_CVPBUnlock(pb, 1);
    g_CFRelease(pb);
    if (!copied) return -99;
    g_sck_rgba_seq = seq;
    g_sck_rgba_dst = dst;
    g_sck_rgba_w = w;
    g_sck_rgba_h = h;
    return (int32_t)((size_t)w * h * 4u);
}
#else
static CVPixelBufferRef sck_acquire(CGDirectDisplayID d, uint32_t w, uint32_t h, int nv12, uint64_t *seq, int *paused) {
    (void)d; (void)w; (void)h; (void)nv12;
    *seq = 0;
    *paused = 0;
    return NULL;
}
static int32_t sck_capture_rgba(CGDirectDisplayID d, uint8_t *dst, uint32_t w, uint32_t h) {
    (void)d; (void)dst; (void)w; (void)h;
    return -99;
}
static uint64_t g_sck_enc_seq = 0;
#endif

int32_t bd_win_screen_size(uint32_t *out_w, uint32_t *out_h) {
    bd_mac_watch_parent();
    CGDirectDisplayID d = active_mac_display();
    mac_check_screen_perm();
    uint32_t w = 0, h = 0;
    if (mac_display_pixel_size(d, &w, &h) != 0) return -1;
    if (out_w) *out_w = w;
    if (out_h) *out_h = h;
    return 0;
}

int32_t bd_win_capture_rgba(uint8_t *dst, size_t dst_cap, uint32_t *out_w, uint32_t *out_h) {
    bd_mac_watch_parent();
    CGDirectDisplayID d = active_mac_display();
    uint32_t w = 0, h = 0;
    if (mac_display_pixel_size(d, &w, &h) != 0) return -1;
    size_t need = (size_t)w * (size_t)h * 4u;
    if (out_w) *out_w = w;
    if (out_h) *out_h = h;
    if (!dst || dst_cap < need) return -2;
    int32_t src = sck_capture_rgba(d, dst, w, h);
    if (src != -99) return src;
    if (!g_CGDisplayCreateImage || !g_CGBitmapContextCreate || !g_CGColorSpaceCreateDeviceRGB || d == 0) return -1;

    mac_check_screen_perm();
    CGImageRef img = g_CGDisplayCreateImage(d);
    if (!img) return -3;
    CGColorSpaceRef cs = g_CGColorSpaceCreateDeviceRGB();
    CGContextRef ctx = g_CGBitmapContextCreate(dst, w, h, 8, (size_t)w * 4u, cs, 1u /* kCGImageAlphaPremultipliedLast = RGBA */);
    if (ctx) {
        CGRect rc = { { 0.0, 0.0 }, { (double)w, (double)h } };
        g_CGContextDrawImage(ctx, rc, img);
        g_CGContextRelease(ctx);
    }
    if (cs) g_CGColorSpaceRelease(cs);
    g_CGImageRelease(img);
    return ctx ? (int32_t)need : -4;
}

// ---- CoreGraphics Mouse & Keyboard Injection ----
static double g_mac_cx = 0.0, g_mac_cy = 0.0;
static uint32_t g_mac_btn_mask = 0;
static uint32_t g_mac_last_other_btn = 2u;
static double g_mac_last_click_t = 0.0;
static double g_mac_last_click_x = 0.0, g_mac_last_click_y = 0.0;
static uint8_t g_mac_last_click_btn = 0xFFu;
static int64_t g_mac_click_state = 0;

static double mac_now_sec(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0.0;
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

int32_t bd_win_mouse_move(uint16_t x, uint16_t y, uint16_t w, uint16_t h) {
    load_apple_frameworks();
    if (!g_CGEventCreateMouseEvent || !g_CGEventPost || w == 0 || h == 0) return -1;
    CGDirectDisplayID d = active_mac_display();
    double ox = 0.0, oy = 0.0, dw = 0.0, dh = 0.0;
    if (g_CGDisplayBounds && d != 0) {
        CGRect b = g_CGDisplayBounds(d);
        ox = b.origin.x;
        oy = b.origin.y;
        dw = b.size.width;
        dh = b.size.height;
    }
    if (dw <= 0.0 || dh <= 0.0) {
        uint32_t sw = 0, sh = 0;
        if (bd_win_screen_size(&sw, &sh) != 0) return -1;
        dw = (double)sw;
        dh = (double)sh;
    }
    g_mac_cx = ox + ((double)x * dw) / (double)w;
    g_mac_cy = oy + ((double)y * dh) / (double)h;
    CGPoint pt = { g_mac_cx, g_mac_cy };
    uint32_t type = 5u; /* kCGEventMouseMoved */
    uint32_t btn = 0u;
    if ((g_mac_btn_mask & 1u) != 0) {
        type = 6u; /* kCGEventLeftMouseDragged */
        btn = 0u;
    } else if ((g_mac_btn_mask & 2u) != 0) {
        type = 7u; /* kCGEventRightMouseDragged */
        btn = 1u;
    } else if (g_mac_btn_mask != 0) {
        type = 27u; /* kCGEventOtherMouseDragged */
        btn = g_mac_last_other_btn;
    }
    CGEventRef ev = g_CGEventCreateMouseEvent(NULL, type, pt, btn);
    if (!ev) return -2;
    g_CGEventPost(0 /* kCGHIDEventTap */, ev);
    if (g_CFRelease) g_CFRelease(ev);
    return 0;
}

int32_t bd_win_mouse_button(uint8_t button, uint8_t down) {
    load_apple_frameworks();
    if (!g_CGEventCreateMouseEvent || !g_CGEventPost) return -1;
    if (button < 32u) {
        uint32_t bit = 1u << button;
        if (down) g_mac_btn_mask |= bit;
        else g_mac_btn_mask &= ~bit;
    }
    if (button >= 2u && down) g_mac_last_other_btn = (uint32_t)button;
    if (down) {
        double now = mac_now_sec();
        double dx = g_mac_cx - g_mac_last_click_x;
        double dy = g_mac_cy - g_mac_last_click_y;
        if (button == g_mac_last_click_btn && g_mac_click_state > 0 &&
            now > 0.0 && (now - g_mac_last_click_t) <= 0.5 &&
            (dx * dx + dy * dy) <= 25.0) {
            g_mac_click_state++;
        } else {
            g_mac_click_state = 1;
        }
        g_mac_last_click_t = now;
        g_mac_last_click_x = g_mac_cx;
        g_mac_last_click_y = g_mac_cy;
        g_mac_last_click_btn = button;
    }
    uint32_t type = (button == 0) ? (down ? 1u : 2u) : (button == 1 ? (down ? 3u : 4u) : (down ? 25u : 26u));
    CGPoint pt = { g_mac_cx, g_mac_cy };
    CGEventRef ev = g_CGEventCreateMouseEvent(NULL, type, pt, button);
    if (!ev) return -2;
    if (g_CGEventSetIntegerValueField) {
        int64_t cs = (button == g_mac_last_click_btn && g_mac_click_state > 0) ? g_mac_click_state : 1;
        g_CGEventSetIntegerValueField(ev, 1u /* kCGMouseEventClickState */, cs);
    }
    g_CGEventPost(0, ev);
    if (g_CFRelease) g_CFRelease(ev);
    return 0;
}

static int32_t mac_scale_wheel(int16_t delta) {
    if (delta == 0) return 0;
    int32_t v = (int32_t)delta / 40;
    if (v == 0) v = (delta > 0) ? 1 : -1;
    if (v > 30) v = 30;
    if (v < -30) v = -30;
    return v;
}

int32_t bd_win_mouse_wheel_xy(int16_t delta_x, int16_t delta_y) {
    load_apple_frameworks();
    if (!g_CGEventCreateScrollWheelEvent || !g_CGEventPost) return -1;
    int32_t wy = mac_scale_wheel(delta_y);
    int32_t wx = mac_scale_wheel(delta_x);
    if (wx == 0 && wy == 0) return 0;
    CGEventRef ev = g_CGEventCreateScrollWheelEvent(NULL, 1u /* kCGScrollEventUnitLine */, 2u, wy, wx);
    if (!ev) return -2;
    g_CGEventPost(0, ev);
    if (g_CFRelease) g_CFRelease(ev);
    return 0;
}

int32_t bd_win_mouse_wheel(int16_t delta_y) {
    return bd_win_mouse_wheel_xy(0, delta_y);
}

static uint16_t vk_to_macos_kc(uint16_t vk) {
    static const uint16_t letters[26] = {
        0, 11, 8, 2, 14, 3, 5, 4, 34, 38, 40, 37, 46,
        45, 31, 35, 12, 15, 1, 17, 32, 9, 13, 7, 16, 6
    };
    static const uint16_t digits[10] = { 29, 18, 19, 20, 21, 23, 22, 26, 28, 25 };
    static const uint16_t fkeys[12] = { 122, 120, 99, 118, 96, 97, 98, 100, 101, 109, 103, 111 };
    if (vk >= 'A' && vk <= 'Z') return letters[vk - 'A'];
    if (vk >= '0' && vk <= '9') return digits[vk - '0'];
    if (vk >= 0x70 && vk <= 0x7B) return fkeys[vk - 0x70];
    switch (vk) {
        case 0x08: return 51; case 0x09: return 48; case 0x0D: return 36;
        case 0x10: case 0xA0: return 56; case 0xA1: return 60;
        case 0x11: case 0xA2: return 59; case 0xA3: return 62;
        case 0x12: case 0xA4: return 58; case 0xA5: return 61;
        case 0x14: return 57; case 0x1B: return 53; case 0x20: return 49;
        case 0x21: return 116; case 0x22: return 121; case 0x23: return 119; case 0x24: return 115;
        case 0x25: return 123; case 0x26: return 126; case 0x27: return 124; case 0x28: return 125;
        case 0x2D: return 114; case 0x2E: return 117; case 0x5B: return 55; case 0x5C: return 54;
        case 0x5D: return 110; /* VK_APPS -> kVK_ContextualMenu */
        case 0x60: return 82; case 0x61: return 83; case 0x62: return 84; case 0x63: return 85;
        case 0x64: return 86; case 0x65: return 87; case 0x66: return 88; case 0x67: return 89;
        case 0x68: return 91; case 0x69: return 92;
        case 0x6A: return 67; case 0x6B: return 69; case 0x6C: return 76; case 0x6D: return 78;
        case 0x6E: return 65; case 0x6F: return 75;
        case 0x90: return 71; /* Num Lock -> kVK_ANSI_KeypadClear */
        case 0xAD: return 74; case 0xAE: return 73; case 0xAF: return 72;
        case 0xBA: return 41; case 0xBB: return 24; case 0xBC: return 43; case 0xBD: return 27;
        case 0xBE: return 47; case 0xBF: return 44; case 0xC0: return 50; case 0xDB: return 33;
        case 0xDC: return 42; case 0xDD: return 30; case 0xDE: return 39;
        case 0xE2: return 10; /* VK_OEM_102 -> kVK_ISO_Section */
        default: return 0xFFFFu;
    }
}

static int mac_post_media_key(uint16_t vk, uint8_t down) {
    int nx = -1;
    switch (vk) {
        case 0xAD: nx = 7;  break; /* NX_KEYTYPE_MUTE */
        case 0xAE: nx = 1;  break; /* NX_KEYTYPE_SOUND_DOWN */
        case 0xAF: nx = 0;  break; /* NX_KEYTYPE_SOUND_UP */
        case 0xB0: nx = 17; break; /* NX_KEYTYPE_NEXT */
        case 0xB1: nx = 18; break; /* NX_KEYTYPE_PREVIOUS */
        case 0xB3: nx = 16; break; /* NX_KEYTYPE_PLAY */
        default: return -1;
    }
    void *lo = dlopen("/usr/lib/libobjc.A.dylib", RTLD_LAZY);
    void *ak = dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", RTLD_LAZY);
    if (!lo || !ak) return -1;
    void *(*fCls)(const char *) = (void *(*)(const char *))dlsym(lo, "objc_getClass");
    void *(*fSel)(const char *) = (void *(*)(const char *))dlsym(lo, "sel_registerName");
    void *fSend = dlsym(lo, "objc_msgSend");
    void *(*fPoolPush)(void) = (void *(*)(void))dlsym(lo, "objc_autoreleasePoolPush");
    void (*fPoolPop)(void *) = (void (*)(void *))dlsym(lo, "objc_autoreleasePoolPop");
    if (!fCls || !fSel || !fSend) return -1;
    void *cls = fCls("NSEvent");
    if (!cls) return -1;
    void *pool = fPoolPush ? fPoolPush() : NULL;
    int rc = -1;
    long state = down ? 0x0A00L : 0x0B00L;
    long data1 = ((long)nx << 16) | state;
    CGPoint zero = { 0.0, 0.0 };
    typedef void *(*pEvOther)(void *, void *, unsigned long, CGPoint, unsigned long, double, long, void *, short, long, long);
    void *ns = ((pEvOther)fSend)(cls, fSel("otherEventWithType:location:modifierFlags:timestamp:windowNumber:context:subtype:data1:data2:"),
                                 14UL /* NSEventTypeSystemDefined */, zero, (unsigned long)state, 0.0, 0L, NULL, (short)8, data1, -1L);
    if (ns) {
        CGEventRef cg = (CGEventRef)((void *(*)(void *, void *))fSend)(ns, fSel("CGEvent"));
        if (cg && g_CGEventPost) { g_CGEventPost(0, cg); rc = 0; }
    }
    if (pool && fPoolPop) fPoolPop(pool);
    return rc;
}

int32_t bd_win_key_event(uint16_t vk, uint8_t down) {
    load_apple_frameworks();
    if (!g_CGEventCreateKeyboardEvent || !g_CGEventPost) return -1;
    if (vk >= 0xADu && vk <= 0xB3u) {
        if (mac_post_media_key(vk, down) == 0) return 0;
    }
    uint16_t kc = vk_to_macos_kc(vk);
    if (kc == 0xFFFFu) return -1;
    CGEventRef ev = g_CGEventCreateKeyboardEvent(NULL, kc, down ? 1 : 0);
    if (!ev) return -2;
    g_CGEventPost(0, ev);
    if (g_CFRelease) g_CFRelease(ev);
    return 0;
}

static uint16_t g_mac_high_surr[2] = { 0, 0 };

static int32_t mac_post_unicode(const uint16_t *units, unsigned long count, uint8_t down) {
    CGEventRef ev = g_CGEventCreateKeyboardEvent(NULL, 0, down ? 1 : 0);
    if (!ev) return -2;
    g_CGEventKeyboardSetUnicodeString(ev, count, units);
    g_CGEventPost(0, ev);
    if (g_CFRelease) g_CFRelease(ev);
    return 0;
}

int32_t bd_win_key_unicode(uint16_t utf16, uint8_t down) {
    load_apple_frameworks();
    if (!g_CGEventCreateKeyboardEvent || !g_CGEventKeyboardSetUnicodeString || !g_CGEventPost) return -1;
    int slot = down ? 1 : 0;
    if (utf16 >= 0xD800u && utf16 <= 0xDBFFu) {
        if (g_mac_high_surr[slot] != 0) (void)mac_post_unicode(&g_mac_high_surr[slot], 1, down);
        g_mac_high_surr[slot] = utf16;
        return 0;
    }
    if (utf16 >= 0xDC00u && utf16 <= 0xDFFFu) {
        if (g_mac_high_surr[slot] != 0) {
            uint16_t pair[2] = { g_mac_high_surr[slot], utf16 };
            g_mac_high_surr[slot] = 0;
            return mac_post_unicode(pair, 2, down);
        }
        return mac_post_unicode(&utf16, 1, down);
    }
    if (g_mac_high_surr[slot] != 0) {
        uint16_t lone = g_mac_high_surr[slot];
        g_mac_high_surr[slot] = 0;
        (void)mac_post_unicode(&lone, 1, down);
    }
    return mac_post_unicode(&utf16, 1, down);
}

// ---- macOS Clipboard via direct NSPasteboard UTF-8 (concealed password-manager blocking, adapted from MIT vein) ----
static void *g_pb_send = NULL, *g_pb_cls = NULL, *g_pb_nsstr_cls = NULL, *g_pb_nsdata_cls = NULL;
static void *(*g_pb_sel)(const char *) = NULL;
static void *(*g_pb_pool_push)(void) = NULL;
static void (*g_pb_pool_pop)(void *) = NULL;
static void *g_pb_sel_gp = NULL, *g_pb_sel_cc = NULL;
static int g_pb_init = 0;

static int mac_pb_ensure(void) {
    if (!g_pb_init) {
        g_pb_init = 1;
        void *lo = dlopen("/usr/lib/libobjc.A.dylib", RTLD_LAZY);
        void *ak = dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", RTLD_LAZY);
        if (lo && ak) {
            void *(*fCls)(const char *) = (void *(*)(const char *))dlsym(lo, "objc_getClass");
            g_pb_sel = (void *(*)(const char *))dlsym(lo, "sel_registerName");
            g_pb_send = dlsym(lo, "objc_msgSend");
            g_pb_pool_push = (void *(*)(void))dlsym(lo, "objc_autoreleasePoolPush");
            g_pb_pool_pop = (void (*)(void *))dlsym(lo, "objc_autoreleasePoolPop");
            if (fCls && g_pb_sel && g_pb_send) {
                g_pb_cls = fCls("NSPasteboard");
                g_pb_nsstr_cls = fCls("NSString");
                g_pb_nsdata_cls = fCls("NSData");
                g_pb_sel_gp = g_pb_sel("generalPasteboard");
                g_pb_sel_cc = g_pb_sel("changeCount");
            }
        }
    }
    return (g_pb_cls && g_pb_nsstr_cls && g_pb_sel && g_pb_sel_gp && g_pb_sel_cc && g_pb_send);
}

uint32_t bd_win_clipboard_seq(void) {
    if (!mac_pb_ensure()) return 0u;
    void *pb = ((void *(*)(void *, void *))g_pb_send)(g_pb_cls, g_pb_sel_gp);
    if (!pb) return 0u;
    return (uint32_t)((long (*)(void *, void *))g_pb_send)(pb, g_pb_sel_cc);
}

static int mac_pb_is_concealed(void *pb) {
    void *types = ((void *(*)(void *, void *))g_pb_send)(pb, g_pb_sel("types"));
    if (!types) return 1; // fail closed
    unsigned long cnt = ((unsigned long (*)(void *, void *))g_pb_send)(types, g_pb_sel("count"));
    for (unsigned long i = 0; i < cnt; i++) {
        void *ns = ((void *(*)(void *, void *, unsigned long))g_pb_send)(types, g_pb_sel("objectAtIndex:"), i);
        const char *u = ns ? ((const char *(*)(void *, void *))g_pb_send)(ns, g_pb_sel("UTF8String")) : NULL;
        if (u && (strcmp(u, "org.nspasteboard.ConcealedType") == 0 || strcmp(u, "org.nspasteboard.TransientType") == 0)) return 1;
    }
    return 0;
}

int32_t bd_win_clipboard_get(uint8_t *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return -1;
    if (!mac_pb_ensure()) return -1;
    void *pool = g_pb_pool_push ? g_pb_pool_push() : NULL;
    int32_t out = 0;
    void *pb = ((void *(*)(void *, void *))g_pb_send)(g_pb_cls, g_pb_sel_gp);
    if (pb) {
        long cc1 = ((long (*)(void *, void *))g_pb_send)(pb, g_pb_sel_cc);
        if (!mac_pb_is_concealed(pb)) {
            void *ptype = ((void *(*)(void *, void *, const char *))g_pb_send)(g_pb_nsstr_cls, g_pb_sel("stringWithUTF8String:"), "public.utf8-plain-text");
            void *ns = ptype ? ((void *(*)(void *, void *, void *))g_pb_send)(pb, g_pb_sel("stringForType:"), ptype) : NULL;
            long cc2 = ((long (*)(void *, void *))g_pb_send)(pb, g_pb_sel_cc);
            if (cc1 == cc2) {
                const char *u = ns ? ((const char *(*)(void *, void *))g_pb_send)(ns, g_pb_sel("UTF8String")) : NULL;
                if (u) {
                    size_t len = strlen(u);
                    size_t limit = dst_cap < (size_t)INT32_MAX ? dst_cap : (size_t)INT32_MAX;
                    if (len > limit) {
                        len = limit;
                        while (len > 0 && ((uint8_t)u[len] & 0xC0u) == 0x80u) len--;
                    }
                    memcpy(dst, u, len);
                    out = (int32_t)len;
                }
            }
        }
    }
    if (pool && g_pb_pool_pop) g_pb_pool_pop(pool);
    return out;
}

int32_t bd_win_clipboard_set(const uint8_t *src, size_t len) {
    if (!src || !mac_pb_ensure()) return -1;
    void *pool = g_pb_pool_push ? g_pb_pool_push() : NULL;
    int32_t rc = -2;
    void *pb = ((void *(*)(void *, void *))g_pb_send)(g_pb_cls, g_pb_sel_gp);
    void *ptype = ((void *(*)(void *, void *, const char *))g_pb_send)(g_pb_nsstr_cls, g_pb_sel("stringWithUTF8String:"), "public.utf8-plain-text");
    void *ns = ((void *(*)(void *, void *))g_pb_send)(g_pb_nsstr_cls, g_pb_sel("alloc"));
    ns = ns ? ((void *(*)(void *, void *, const void *, unsigned long, unsigned long))g_pb_send)(ns, g_pb_sel("initWithBytes:length:encoding:"), src, (unsigned long)len, 4UL /* NSUTF8StringEncoding */) : NULL;
    if (pb && ptype && ns) {
        ((long (*)(void *, void *))g_pb_send)(pb, g_pb_sel("clearContents"));
        uint8_t ok = ((uint8_t (*)(void *, void *, void *, void *))g_pb_send)(pb, g_pb_sel("setString:forType:"), ns, ptype);
        rc = ok ? 0 : -2;
    }
    if (ns) ((void (*)(void *, void *))g_pb_send)(ns, g_pb_sel("release"));
    if (pool && g_pb_pool_pop) g_pb_pool_pop(pool);
    return rc;
}

#define BD_CLIP_PNG_MAX (4u * 1024u * 1024u)

static int mac_is_png_magic(const uint8_t *p, size_t n) {
    static const uint8_t magic[8] = { 0x89u, 0x50u, 0x4Eu, 0x47u, 0x0Du, 0x0Au, 0x1Au, 0x0Au };
    return p && n >= 8u && memcmp(p, magic, 8u) == 0;
}

int32_t bd_win_clipboard_get_png(uint8_t *dst, size_t dst_cap) {
    if (!dst || dst_cap < 8u) return -1;
    if (!mac_pb_ensure()) return -1;
    void *pool = g_pb_pool_push ? g_pb_pool_push() : NULL;
    int32_t out = 0;
    void *pb = ((void *(*)(void *, void *))g_pb_send)(g_pb_cls, g_pb_sel_gp);
    if (pb) {
        long cc1 = ((long (*)(void *, void *))g_pb_send)(pb, g_pb_sel_cc);
        if (!mac_pb_is_concealed(pb)) {
            void *ptype = ((void *(*)(void *, void *, const char *))g_pb_send)(g_pb_nsstr_cls, g_pb_sel("stringWithUTF8String:"), "public.png");
            void *data = ptype ? ((void *(*)(void *, void *, void *))g_pb_send)(pb, g_pb_sel("dataForType:"), ptype) : NULL;
            long cc2 = ((long (*)(void *, void *))g_pb_send)(pb, g_pb_sel_cc);
            if (data && cc1 == cc2) {
                unsigned long len = ((unsigned long (*)(void *, void *))g_pb_send)(data, g_pb_sel("length"));
                const uint8_t *bytes = (const uint8_t *)((const void *(*)(void *, void *))g_pb_send)(data, g_pb_sel("bytes"));
                if (bytes && len >= 8u && len <= BD_CLIP_PNG_MAX && len <= dst_cap && mac_is_png_magic(bytes, (size_t)len)) {
                    memcpy(dst, bytes, (size_t)len);
                    out = (int32_t)len;
                }
            }
        }
    }
    if (pool && g_pb_pool_pop) g_pb_pool_pop(pool);
    return out;
}

int32_t bd_win_clipboard_set_png(const uint8_t *src, size_t len) {
    if (!src || len < 8u || len > BD_CLIP_PNG_MAX || !mac_is_png_magic(src, len)) return -1;
    if (!mac_pb_ensure() || !g_pb_nsdata_cls) return -1;
    void *pool = g_pb_pool_push ? g_pb_pool_push() : NULL;
    int32_t rc = -2;
    void *pb = ((void *(*)(void *, void *))g_pb_send)(g_pb_cls, g_pb_sel_gp);
    void *ptype = ((void *(*)(void *, void *, const char *))g_pb_send)(g_pb_nsstr_cls, g_pb_sel("stringWithUTF8String:"), "public.png");
    void *data = ((void *(*)(void *, void *, const void *, unsigned long))g_pb_send)(
        g_pb_nsdata_cls, g_pb_sel("dataWithBytes:length:"), src, (unsigned long)len);
    if (pb && ptype && data) {
        ((long (*)(void *, void *))g_pb_send)(pb, g_pb_sel("clearContents"));
        uint8_t ok = ((uint8_t (*)(void *, void *, void *, void *))g_pb_send)(pb, g_pb_sel("setData:forType:"), data, ptype);
        rc = ok ? 0 : -2;
    }
    if (pool && g_pb_pool_pop) g_pb_pool_pop(pool);
    return rc;
}

// ---- Apple Silicon VideoToolbox Hardware H.264 / H.265 / HDR10 Main10 Encoder ----
static pthread_mutex_t g_vt_mu = PTHREAD_MUTEX_INITIALIZER;
static VTCompressionSessionRef g_vt_sess = NULL;
static uint32_t g_vt_w = 0, g_vt_h = 0, g_vt_fps = 60, g_vt_bitrate_bps = 0;
static int g_vt_is_hevc = 0, g_vt_hdr = 0, g_vt_recovery_tried = 0;
static int g_vt_retry_key = 0;
enum { VT_VIDEO_CAP = 1024 * 1024, VT_OVERSIZED = -4 };
static uint64_t g_vt_frame = 0;
static uint8_t *g_vt_out = NULL;
static int32_t g_vt_out_len = 0;
static size_t g_vt_out_cap = 0;
static uint32_t g_vt_out_flags = 0;
static uint8_t *g_vt_prev_rgba = NULL;
static size_t g_vt_prev_cap = 0;
static uint32_t g_vt_prev_w = 0, g_vt_prev_h = 0;
static int g_vt_has_prev = 0;

// Rapid-motion settle detection: emit one crisp IDR when motion calms after sustained large P-frames.
static int g_vt_motion_high = 0;
static int g_vt_motion_high_streak = 0;
static int g_vt_motion_calm_streak = 0;
static int g_vt_force_settle = 0;
static double g_vt_last_active_s = 0.0;
static double g_vt_last_settle_s = 0.0;

static void vt_motion_reset(void) {
    g_vt_motion_high = 0;
    g_vt_motion_high_streak = 0;
    g_vt_motion_calm_streak = 0;
    g_vt_force_settle = 0;
    g_vt_last_active_s = 0.0;
}

static void vt_motion_note_encoded(int32_t bytes, uint32_t flags, double now_s) {
    if (bytes <= 0) return;
    g_vt_last_active_s = now_s;
    if (flags & 1u) {
        g_vt_motion_high = 0;
        g_vt_motion_high_streak = 0;
        g_vt_motion_calm_streak = 0;
        return;
    }
    uint32_t fps = g_vt_fps ? g_vt_fps : 60u;
    uint32_t avg_frame = (g_vt_bitrate_bps / 8u) / fps;
    if (avg_frame < 4096u) avg_frame = 4096u;
    if ((uint32_t)bytes >= (avg_frame * 3u) / 2u) {
        g_vt_motion_calm_streak = 0;
        if (++g_vt_motion_high_streak >= 2) g_vt_motion_high = 1;
    } else if (g_vt_motion_high && (uint32_t)bytes <= (avg_frame / 2u)) {
        g_vt_motion_high_streak = 0;
        if (++g_vt_motion_calm_streak >= 2 && (now_s - g_vt_last_settle_s) >= 1.5) {
            g_vt_force_settle = 1;
            g_vt_last_settle_s = now_s;
            g_vt_motion_high = 0;
            g_vt_motion_calm_streak = 0;
        }
    } else {
        g_vt_motion_high_streak = 0;
        g_vt_motion_calm_streak = 0;
    }
}

static int vt_motion_settle_due(double now_s) {
    if (!g_vt_motion_high) return 0;
    if (g_vt_last_active_s <= 0.0 || (now_s - g_vt_last_active_s) < 0.06) return 0;
    if ((now_s - g_vt_last_settle_s) < 1.5) return 0;
    g_vt_last_settle_s = now_s;
    g_vt_motion_high = 0;
    g_vt_motion_high_streak = 0;
    g_vt_motion_calm_streak = 0;
    return 1;
}

static void vt_emit_cb(void *refcon, void *src_ref, int32_t status, uint32_t info_flags, CMSampleBufferRef sbuf) {
    (void)refcon; (void)src_ref; (void)info_flags;
    if (status != 0 || !sbuf || !g_CMGetDataBuf || !g_CMBlockPtr) return;
    pthread_mutex_lock(&g_vt_mu);
    if (!g_vt_out) {
        pthread_mutex_unlock(&g_vt_mu);
        return;
    }
    // Publish a length and key bit together only after parsing the entire sample.
    g_vt_out_len = -3;
    size_t pos = 0;
    uint32_t flags = 0;
    static const uint8_t sc4[4] = { 0, 0, 0, 1 };

    CMFormatDescriptionRef fmt = g_CMGetFmt ? g_CMGetFmt(sbuf) : NULL;
    if (fmt) {
        for (size_t idx = 0; idx < (g_vt_is_hevc ? 3u : 2u); idx++) {
            const uint8_t *ps = NULL; size_t pslen = 0;
            int32_t r = g_vt_is_hevc
                ? (g_CMHEVCPS ? g_CMHEVCPS(fmt, idx, &ps, &pslen, NULL, NULL) : -1)
                : (g_CMH264PS ? g_CMH264PS(fmt, idx, &ps, &pslen, NULL, NULL) : -1);
            if (r == 0 && ps && pslen > 0) {
                if (pslen > g_vt_out_cap || pos + 4 > g_vt_out_cap - pslen) goto oversized;
                memcpy(g_vt_out + pos, sc4, 4); pos += 4;
                memcpy(g_vt_out + pos, ps, pslen); pos += pslen;
            }
        }
    }

    CMBlockBufferRef bb = g_CMGetDataBuf(sbuf);
    if (!bb) goto done;
    char *dp = NULL; size_t tot = 0, contiguous = 0;
    if (g_CMBlockPtr(bb, 0, &contiguous, &tot, &dp) != 0 || !dp || !tot || contiguous < tot) goto done;
    // Each four-byte NAL length becomes a four-byte start code. Never send a prefix.
    if (tot > g_vt_out_cap - pos) goto oversized;
    size_t off = 0;
    while (off + 4 <= tot) {
        uint32_t nlen = ((uint32_t)(uint8_t)dp[off] << 24) | ((uint32_t)(uint8_t)dp[off+1] << 16)
                      | ((uint32_t)(uint8_t)dp[off+2] << 8) | (uint32_t)(uint8_t)dp[off+3];
        off += 4;
        if (nlen == 0 || nlen > tot - off) goto done;
        memcpy(g_vt_out + pos, sc4, 4); pos += 4;
        memcpy(g_vt_out + pos, dp + off, nlen);
        uint8_t b0 = (uint8_t)dp[off];
        if (g_vt_is_hevc) {
            uint8_t nt = (b0 >> 1) & 0x3Fu;
            if (nt == 19 || nt == 20 || nt == 21) flags = 1u;
        } else {
            if ((b0 & 0x1Fu) == 5) flags = 1u;
        }
        pos += nlen;
        off += nlen;
    }
    if (off == tot && pos <= INT32_MAX) {
        g_vt_out_len = (int32_t)pos;
        g_vt_out_flags = flags;
    }
    goto done;
oversized:
    g_vt_out_len = VT_OVERSIZED;
done:
    pthread_mutex_unlock(&g_vt_mu);
}

static void vt_close_session(void) {
    if (g_vt_sess) {
        if (g_VTInvalidate) g_VTInvalidate(g_vt_sess);
        if (g_CFRelease) g_CFRelease(g_vt_sess);
        g_vt_sess = NULL;
    }
}

void bd_h264_close(void) {
    vt_close_session();
    pthread_mutex_lock(&g_vt_mu);
    g_vt_out = NULL;
    g_vt_out_len = 0;
    g_vt_out_cap = 0;
    g_vt_out_flags = 0;
    pthread_mutex_unlock(&g_vt_mu);
    free(g_vt_prev_rgba);
    g_vt_prev_rgba = NULL;
    g_vt_prev_cap = 0;
    g_vt_prev_w = 0;
    g_vt_prev_h = 0;
    g_vt_has_prev = 0;
    g_vt_retry_key = 0;
    vt_motion_reset();
    g_vt_last_settle_s = 0.0;
    g_vt_w = 0; g_vt_h = 0; g_vt_bitrate_bps = 0; g_vt_is_hevc = 0; g_vt_frame = 0;
    g_sck_direct_miss = 0;
    g_sck_enc_seq = 0;
}

// VideoToolbox needs the rate limit before session preparation. Only constrain
// a session after a burst exceeds the host's 1 MiB video buffer.
static int vt_limit_bursts(VTCompressionSessionRef sess, int32_t fps) {
    if (!g_kVTDataRateLimits || !g_kVTExpectedFrameRate || !g_CFArrayCreate ||
        !g_kCFTypeArrayCallBacks || !g_CFNumberCreate) return 0;
    // Keep the same per-frame burst budget below 60 fps.
    int32_t bytes = fps < 60 ? VT_VIDEO_CAP * fps / 60 : VT_VIDEO_CAP;
    int32_t seconds = 1;
    CFNumberRef rate = g_CFNumberCreate(NULL, 3, &fps);
    const void *pair[] = {g_CFNumberCreate(NULL, 3, &bytes), g_CFNumberCreate(NULL, 3, &seconds)};
    CFArrayRef limits = pair[0] && pair[1] ? g_CFArrayCreate(NULL, pair, 2, g_kCFTypeArrayCallBacks) : NULL;
    int ok = rate && limits && g_VTSetProp(sess, g_kVTExpectedFrameRate, rate) == 0 &&
             g_VTSetProp(sess, g_kVTDataRateLimits, limits) == 0;
    if (rate) g_CFRelease(rate);
    if (limits) g_CFRelease(limits);
    if (pair[0]) g_CFRelease(pair[0]);
    if (pair[1]) g_CFRelease(pair[1]);
    return ok;
}

static int32_t init_vt_encoder(int is_hevc, int is_hdr10, uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps, int limited) {
    load_apple_frameworks();
    if (!g_VTCreate || !g_VTSetProp || !g_VTEncode || !g_CFStringCreateWithCString || !g_CFRelease) return -1;
    w &= ~1u; h &= ~1u;
    if (w < 64u || h < 64u) return -1;
    if (!limited) bd_h264_close();

    uint32_t fourcc = is_hevc ? 0x68766331u /* 'hvc1' */ : 0x61766331u /* 'avc1' */;
    VTCompressionSessionRef sess = NULL;
    if (g_VTCreate(NULL, (int32_t)w, (int32_t)h, fourcc, NULL, NULL, NULL, vt_emit_cb, NULL, &sess) != 0 || !sess) {
        return -2;
    }
    CFStringRef kRT = g_CFStringCreateWithCString(NULL, "RealTime", 0x08000100u);
    CFStringRef kReord = g_CFStringCreateWithCString(NULL, "AllowFrameReordering", 0x08000100u);
    CFStringRef kBR = g_kVTPropAvgBitRate ? g_kVTPropAvgBitRate : g_CFStringCreateWithCString(NULL, "AverageBitRate", 0x08000100u);
    CFStringRef kQual = g_CFStringCreateWithCString(NULL, "Quality", 0x08000100u);
    CFStringRef kMaxKF = g_CFStringCreateWithCString(NULL, "MaxKeyFrameInterval", 0x08000100u);
    CFStringRef kProf = g_CFStringCreateWithCString(NULL, "ProfileLevel", 0x08000100u);
    int32_t init_br = (int32_t)(bitrate_bps ? (bitrate_bps > 0x7FFFFFFFu ? 0x7FFFFFFFu : bitrate_bps) : 4000000u);
    uint32_t eff_fps = fps ? fps : 60u;
    if (kRT && g_kCFBooleanTrue) g_VTSetProp(sess, kRT, g_kCFBooleanTrue);
    if (kRT) g_CFRelease(kRT);
    if (kReord && g_kCFBooleanFalse) g_VTSetProp(sess, kReord, g_kCFBooleanFalse);
    if (kReord) g_CFRelease(kReord);
    if (kBR && g_CFNumberCreate) {
        CFNumberRef n = g_CFNumberCreate(NULL, 3 /* kCFNumberSInt32Type */, &init_br);
        if (n) { g_VTSetProp(sess, kBR, n); g_CFRelease(n); }
        if (!g_kVTPropAvgBitRate) g_CFRelease(kBR);
    } else if (kBR && !g_kVTPropAvgBitRate) {
        g_CFRelease(kBR);
    }
    if (kQual && g_CFNumberCreate) {
        float qval = 0.78f;
        CFNumberRef qn = g_CFNumberCreate(NULL, 5 /* kCFNumberFloat32Type */, &qval);
        if (qn) { g_VTSetProp(sess, kQual, qn); g_CFRelease(qn); }
    }
    if (kQual) g_CFRelease(kQual);
    if (kMaxKF && g_CFNumberCreate) {
        int32_t gop = (int32_t)(eff_fps * 2u);
        CFNumberRef kn = g_CFNumberCreate(NULL, 3 /* kCFNumberSInt32Type */, &gop);
        if (kn) { g_VTSetProp(sess, kMaxKF, kn); g_CFRelease(kn); }
    }
    if (kMaxKF) g_CFRelease(kMaxKF);
    if (kProf && is_hevc && is_hdr10) {
        CFStringRef m10 = g_CFStringCreateWithCString(NULL, "HEVC_Main10_AutoLevel", 0x08000100u);
        if (m10) { g_VTSetProp(sess, kProf, m10); g_CFRelease(m10); }
    }
    if (kProf) g_CFRelease(kProf);
    if (limited) {
        if (!vt_limit_bursts(sess, (int32_t)eff_fps) || (g_VTPrepare && g_VTPrepare(sess) != 0)) {
            if (g_VTInvalidate) g_VTInvalidate(sess);
            g_CFRelease(sess);
            return -2;
        }
        vt_close_session(); // Swap only after preparation succeeds. Keep the idle cache.
    } else if (g_VTPrepare) {
        g_VTPrepare(sess);
    }
    g_vt_recovery_tried = limited;
    g_vt_hdr = is_hdr10;

    g_vt_sess = sess;
    g_vt_w = w; g_vt_h = h; g_vt_fps = eff_fps; g_vt_bitrate_bps = (uint32_t)init_br; g_vt_is_hevc = is_hevc; g_vt_frame = 0;
    vt_motion_reset();
    g_sck_fps = g_vt_fps < 30u ? 30u : (g_vt_fps > 120u ? 120u : g_vt_fps);
    g_sck_enc_seq = 0;
    return 0;
}

int32_t bd_h264_init(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) { return init_vt_encoder(0, 0, w, h, fps, bitrate_bps, 0); }
int32_t bd_hevc_init(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) { return init_vt_encoder(1, 0, w, h, fps, bitrate_bps, 0); }
int32_t bd_hevc_init_hdr(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) { return init_vt_encoder(1, 1, w, h, fps, bitrate_bps, 0); }

// Live adaptive bitrate update when target differs by >= 10% (no session restart).
static void vt_update_bitrate(uint32_t bitrate_bps) {
    if (bitrate_bps > 0 && g_VTSetProp && g_CFNumberCreate && g_CFRelease) {
        uint32_t prev = g_vt_bitrate_bps;
        uint32_t diff = (bitrate_bps > prev) ? (bitrate_bps - prev) : (prev - bitrate_bps);
        if (prev == 0 || (uint64_t)diff * 10u >= (uint64_t)prev) {
            CFStringRef kBR = g_kVTPropAvgBitRate;
            int owned = 0;
            if (!kBR && g_CFStringCreateWithCString) {
                kBR = g_CFStringCreateWithCString(NULL, "AverageBitRate", 0x08000100u);
                owned = 1;
            }
            if (kBR) {
                int32_t br = (bitrate_bps > 0x7FFFFFFFu) ? 0x7FFFFFFF : (int32_t)bitrate_bps;
                CFNumberRef n = g_CFNumberCreate(NULL, 3 /* kCFNumberSInt32Type */, &br);
                if (n) {
                    if (g_VTSetProp(g_vt_sess, kBR, n) == 0) g_vt_bitrate_bps = (uint32_t)br;
                    g_CFRelease(n);
                }
                if (owned) g_CFRelease(kBR);
            }
        }
    }
}

// Encodes one CVPixelBuffer synchronously. A buffer whose size differs from the session
// (Smooth half-res, >4K screens) is scaled by VideoToolbox's own pixel transfer on the GPU.
static int32_t vt_encode_once(CVPixelBufferRef pb, int32_t force_key, uint8_t *out_buf, size_t out_cap, uint32_t *out_flags) {
    CFMutableDictionaryRef fprops = NULL;
    if (force_key && g_kVTForceKeyFrame && g_kCFBooleanTrue &&
        g_CFDictionaryCreateMutable && g_CFDictionarySetValue &&
        g_kCFTypeDictionaryKeyCallBacks && g_kCFTypeDictionaryValueCallBacks) {
        fprops = g_CFDictionaryCreateMutable(NULL, 1, g_kCFTypeDictionaryKeyCallBacks, g_kCFTypeDictionaryValueCallBacks);
        if (fprops) g_CFDictionarySetValue(fprops, g_kVTForceKeyFrame, g_kCFBooleanTrue);
    }

    pthread_mutex_lock(&g_vt_mu);
    g_vt_out = out_buf;
    g_vt_out_len = 0;
    g_vt_out_cap = out_cap;
    g_vt_out_flags = 0;
    pthread_mutex_unlock(&g_vt_mu);

    CMTime pts = { (int64_t)(g_vt_frame++), (int32_t)g_vt_fps, 1, 0 };
    CMTime dur = { 1, (int32_t)g_vt_fps, 1, 0 };
    int32_t rc = g_VTEncode(g_vt_sess, pb, pts, dur, fprops, NULL, NULL);
    int32_t crc = 0;
    if (rc == 0 && g_VTComplete) {
        CMTime inv = { 0, 0, 0, 0 };
        crc = g_VTComplete(g_vt_sess, inv);
    }
    if (fprops) g_CFRelease(fprops);

    pthread_mutex_lock(&g_vt_mu);
    int32_t emitted = g_vt_out_len;
    uint32_t eflags = g_vt_out_flags;
    g_vt_out = NULL;
    g_vt_out_len = 0;
    g_vt_out_cap = 0;
    pthread_mutex_unlock(&g_vt_mu);

    if (rc != 0 || crc != 0) return -3;
    *out_flags = eflags;
    return emitted;
}

static int32_t vt_encode_pixbuf(CVPixelBufferRef pb, int32_t force_key, uint8_t *out_buf, size_t out_cap, uint32_t *out_flags) {
    uint32_t flags = 0;
    int32_t n = vt_encode_once(pb, force_key || g_vt_retry_key, out_buf, out_cap, &flags);
    if (n == VT_OVERSIZED && !g_vt_retry_key && out_cap >= VT_VIDEO_CAP) {
        if (!g_vt_recovery_tried) {
            // Some encoders reject DataRateLimits. Keep the original session
            // in that case and let its rate controller handle the retry.
            g_vt_recovery_tried = 1;
            init_vt_encoder(g_vt_is_hevc, g_vt_hdr, g_vt_w, g_vt_h, g_vt_fps, g_vt_bitrate_bps, 1);
        }
        g_vt_retry_key = 1;
        n = vt_encode_once(pb, 1, out_buf, out_cap, &flags);
    }
    if (n == VT_OVERSIZED) {
        g_vt_retry_key = 1;
        return out_cap < VT_VIDEO_CAP ? n : 0;
    }
    // The next frame must be independently decodable after a dropped sample.
    if (g_vt_retry_key && n > 0) {
        if (!(flags & 1)) return 0;
        g_vt_retry_key = 0;
    }
    if (out_flags) *out_flags = flags;
    return n;
}

int32_t bd_h264_encode_rgba(const uint8_t *rgba, uint32_t src_w, uint32_t src_h, int32_t force_key, uint32_t bitrate_bps, uint8_t *out_buf, size_t out_cap, uint32_t *out_flags) {
    if (out_flags) *out_flags = 0;
    if (!g_vt_sess || !rgba || !out_buf || !g_CVPBCreate || !g_CVPBLock || !g_CVPBUnlock ||
        !g_CVPBBase || !g_CVPBStride || !g_CFRelease ||
        src_w < 64 || src_h < 64 || g_vt_w == 0 || g_vt_h == 0) return -1;
    vt_update_bitrate(bitrate_bps);
    double now_s = sck_now();
    int eff_key = force_key || g_vt_force_settle;
    // Skip encoding when frame is byte-identical to previous frame (0 KB/s idle desktop bandwidth).
    size_t rgba_sz = (size_t)src_w * (size_t)src_h * 4u;
    if (!eff_key && !g_vt_retry_key && g_vt_has_prev && g_vt_prev_w == src_w && g_vt_prev_h == src_h && g_vt_prev_rgba && g_vt_prev_cap >= rgba_sz && memcmp(g_vt_prev_rgba, rgba, rgba_sz) == 0) {
        if (!vt_motion_settle_due(now_s)) return 0;
        eff_key = 1;
    }
    CVPixelBufferRef pb = NULL;
    if (g_CVPBCreate(NULL, g_vt_w, g_vt_h, 0x42475241u /* 'BGRA' */, NULL, &pb) != 0 || !pb) return -2;
    if (g_CVPBLock(pb, 0) != 0) {
        g_CFRelease(pb);
        return -2;
    }
    uint8_t *dst = (uint8_t *)g_CVPBBase(pb);
    size_t bpr = g_CVPBStride(pb);
    if (!dst || bpr < (size_t)g_vt_w * 4u) {
        g_CVPBUnlock(pb, 0);
        g_CFRelease(pb);
        return -2;
    }
    if (src_w == g_vt_w && src_h >= g_vt_h && src_h <= g_vt_h + 1) {
        // Exact match or odd height (ignore last row without resampling).
        for (uint32_t y = 0; y < g_vt_h; y++) {
            const uint8_t *s = rgba + (size_t)y * (size_t)src_w * 4u;
            uint8_t *d = dst + (size_t)y * bpr;
            for (uint32_t x = 0; x < g_vt_w; x++) {
                d[x*4] = s[x*4+2]; d[x*4+1] = s[x*4+1]; d[x*4+2] = s[x*4]; d[x*4+3] = 255u;
            }
        }
    } else {
        // Scale Smooth quality (e.g. half-res) or >4K screens down to encoder dimensions.
        for (uint32_t y = 0; y < g_vt_h; y++) {
            uint32_t sy = (uint32_t)(((uint64_t)y * (uint64_t)src_h) / (uint64_t)g_vt_h);
            if (sy >= src_h) sy = src_h - 1;
            const uint8_t *s = rgba + (size_t)sy * (size_t)src_w * 4u;
            uint8_t *d = dst + (size_t)y * bpr;
            for (uint32_t x = 0; x < g_vt_w; x++) {
                uint32_t sx = (uint32_t)(((uint64_t)x * (uint64_t)src_w) / (uint64_t)g_vt_w);
                if (sx >= src_w) sx = src_w - 1;
                d[x*4] = s[sx*4+2]; d[x*4+1] = s[sx*4+1]; d[x*4+2] = s[sx*4]; d[x*4+3] = 255u;
            }
        }
    }
    g_CVPBUnlock(pb, 0);
    int32_t enc = vt_encode_pixbuf(pb, eff_key, out_buf, out_cap, out_flags);
    g_CFRelease(pb);
    if (enc >= 0) g_vt_force_settle = 0;
    if (enc > 0) {
        if (rgba_sz > g_vt_prev_cap) {
            uint8_t *nb = (uint8_t *)realloc(g_vt_prev_rgba, rgba_sz);
            if (nb) { g_vt_prev_rgba = nb; g_vt_prev_cap = rgba_sz; }
        }
        if (g_vt_prev_rgba && g_vt_prev_cap >= rgba_sz) {
            memcpy(g_vt_prev_rgba, rgba, rgba_sz);
            g_vt_prev_w = src_w;
            g_vt_prev_h = src_h;
            g_vt_has_prev = 1;
        }
        vt_motion_note_encoded(enc, out_flags ? *out_flags : 0u, now_s);
    }
    return enc;
}

// Zero-copy path: the newest ScreenCaptureKit IOSurface goes straight into VideoToolbox (no CPU
// colour conversion, no RGBA copy, no memcmp). Returns 0 when nothing changed since the last
// encode, and -99 when ScreenCaptureKit cannot serve this frame so the caller uses the RGBA path.
int32_t bd_h264_capture_and_encode(int32_t force_key, uint32_t bitrate_bps, uint8_t *out_buf, size_t out_cap, uint32_t *out_flags) {
    if (out_flags) *out_flags = 0;
    if (!g_vt_sess || !out_buf || out_cap < 1024u || !g_VTEncode || !g_CFRelease) return -99;
    // Size the selected display directly. sck_acquire checks access on each stream start.
    bd_mac_watch_parent();
    CGDirectDisplayID d = active_mac_display();
    uint32_t w = 0, h = 0;
    if (mac_display_pixel_size(d, &w, &h) != 0) return -99;
    uint64_t seq = 0;
    int paused = 0;
    int nv12 = !g_vt_hdr && w == g_vt_w && h == g_vt_h;
    CVPixelBufferRef pb = sck_acquire(d, w, h, nv12, &seq, &paused);
    g_sck_direct_miss = nv12 && !pb && !paused;
    if (paused) return 0;
    if (!pb) return -99;
    double now_s = sck_now();
    int eff_key = force_key || g_vt_force_settle;
    if (!eff_key && !g_vt_retry_key && seq == g_sck_enc_seq) {
        if (!vt_motion_settle_due(now_s)) {
            g_CFRelease(pb);
            return 0;
        }
        eff_key = 1;
    }
    vt_update_bitrate(bitrate_bps);
    int32_t enc = vt_encode_pixbuf(pb, eff_key, out_buf, out_cap, out_flags);
    g_CFRelease(pb);
    if (enc < 0) return -99;
    g_vt_force_settle = 0;
    if (!enc) return 0;
    vt_motion_note_encoded(enc, out_flags ? *out_flags : 0u, now_s);
    g_sck_enc_seq = seq;
    if (out_flags) *out_flags |= 0x80u; // bit 7 = zero-copy GPU capture pipeline active
    return enc;
}

// ---- Security.framework Native P-256 ECDSA (zero OpenSSL needed on macOS!) ----
static SecKeyRef g_sec_priv = NULL;
static uint8_t g_sec_pub65[65];
static int g_sec_ready = 0;

int32_t bd_p256_init(uint8_t *out_pub65, size_t cap) {
    if (!out_pub65 || cap < 65u) return -1;
    if (g_sec_ready) { memcpy(out_pub65, g_sec_pub65, 65u); return 65; }
    load_apple_frameworks();
    if (!g_SecKeyCreateRandomKey || !g_SecKeyCopyPublicKey || !g_SecKeyCopyExternalRepresentation ||
        !g_CFDictionaryCreateMutable || !g_CFDictionarySetValue || !g_CFNumberCreate || !g_CFRelease ||
        !g_CFDataGetLength || !g_CFDataGetBytePtr ||
        !g_kCFTypeDictionaryKeyCallBacks || !g_kCFTypeDictionaryValueCallBacks ||
        !g_kSecAttrKeyType || !g_kSecAttrKeyTypeECSECPrimeRandom || !g_kSecAttrKeySizeInBits) return -2;
    CFMutableDictionaryRef attrs = g_CFDictionaryCreateMutable(NULL, 2, g_kCFTypeDictionaryKeyCallBacks, g_kCFTypeDictionaryValueCallBacks);
    int32_t bits = 256;
    CFNumberRef nbits = g_CFNumberCreate(NULL, 3, &bits);
    if (!attrs || !nbits) {
        if (nbits) g_CFRelease(nbits);
        if (attrs) g_CFRelease(attrs);
        return -3;
    }
    g_CFDictionarySetValue(attrs, g_kSecAttrKeyType, g_kSecAttrKeyTypeECSECPrimeRandom);
    g_CFDictionarySetValue(attrs, g_kSecAttrKeySizeInBits, nbits);
    SecKeyRef priv = g_SecKeyCreateRandomKey(attrs, NULL);
    g_CFRelease(nbits); g_CFRelease(attrs);
    if (!priv) return -3;
    SecKeyRef pub = g_SecKeyCopyPublicKey(priv);
    if (!pub) { g_CFRelease(priv); return -4; }
    CFDataRef raw = g_SecKeyCopyExternalRepresentation(pub, NULL);
    g_CFRelease(pub);
    if (!raw || g_CFDataGetLength(raw) != 65) {
        if (raw) g_CFRelease(raw);
        g_CFRelease(priv);
        return -5;
    }
    const uint8_t *rptr = g_CFDataGetBytePtr(raw);
    if (!rptr) { g_CFRelease(raw); g_CFRelease(priv); return -5; }
    memcpy(g_sec_pub65, rptr, 65u);
    g_CFRelease(raw);
    g_sec_priv = priv;
    g_sec_ready = 1;
    memcpy(out_pub65, g_sec_pub65, 65u);
    return 65;
}

int32_t bd_p256_sign(const uint8_t *hash32, size_t hash_len, uint8_t *der_out, size_t cap) {
    if (!g_sec_ready || !g_sec_priv || !g_SecKeyCreateSignature || !g_CFDataCreate || !g_CFRelease ||
        !g_CFDataGetLength || !g_CFDataGetBytePtr || !g_kSecKeyAlgorithmECDSASignatureDigestX962SHA256 ||
        !hash32 || hash_len != 32u || !der_out || cap < 80u) return -1;
    CFDataRef d = g_CFDataCreate(NULL, hash32, 32);
    if (!d) return -2;
    CFDataRef sig = g_SecKeyCreateSignature(g_sec_priv, (CFStringRef)g_kSecKeyAlgorithmECDSASignatureDigestX962SHA256, d, NULL);
    g_CFRelease(d);
    if (!sig) return -3;
    CFIndex slen = g_CFDataGetLength(sig);
    const uint8_t *sptr = g_CFDataGetBytePtr(sig);
    if (!sptr || slen <= 0 || (size_t)slen > cap || (size_t)slen > (size_t)INT32_MAX) { g_CFRelease(sig); return -4; }
    memcpy(der_out, sptr, (size_t)slen);
    g_CFRelease(sig);
    return (int32_t)slen;
}

// ---- Non-blocking IPv4 UDP & Wake-on-LAN ----
static int g_udp_fd = -1;

void bd_udp_close(void) {
    if (g_udp_fd >= 0) { close(g_udp_fd); g_udp_fd = -1; }
}

int32_t bd_udp_open(uint16_t port) {
    bd_udp_close();
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return -2; }
    socklen_t sl = sizeof(sa);
    if (getsockname(fd, (struct sockaddr *)&sa, &sl) != 0) { close(fd); return -3; }
    g_udp_fd = fd;
    return (int32_t)ntohs(sa.sin_port);
}

int32_t bd_udp_send(uint32_t dst_ip_be, uint16_t dst_port, const uint8_t *data, size_t len) {
    if (g_udp_fd < 0 || !data || len == 0) return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = dst_ip_be; sa.sin_port = htons(dst_port);
    ssize_t rc = sendto(g_udp_fd, data, len, 0, (const struct sockaddr *)&sa, sizeof(sa));
    return rc >= 0 ? (int32_t)rc : -1;
}

int32_t bd_udp_recv(uint8_t *dst, size_t cap, uint32_t *out_ip_be, uint16_t *out_port) {
    if (g_udp_fd < 0 || !dst || cap == 0) return -1;
    struct sockaddr_in from; socklen_t flen = sizeof(from);
    ssize_t rc = recvfrom(g_udp_fd, dst, cap, 0, (struct sockaddr *)&from, &flen);
    if (rc < 0) return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? 0 : -1;
    if (out_ip_be) *out_ip_be = from.sin_addr.s_addr;
    if (out_port) *out_port = ntohs(from.sin_port);
    return (int32_t)rc;
}

int32_t bd_udp_wol(const uint8_t *mac6, uint32_t bcast_ip_be, uint16_t port) {
    if (!mac6) return -1;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -2;
    int bcast = 1;
    setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &bcast, sizeof(bcast));
    uint8_t magic[102];
    memset(magic, 0xFF, 6);
    for (int i = 0; i < 16; i++) memcpy(magic + 6 + i * 6, mac6, 6);
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = bcast_ip_be ? bcast_ip_be : htonl(INADDR_BROADCAST);
    dst.sin_port = htons(port ? port : 9u);
    ssize_t n = sendto(fd, magic, sizeof(magic), 0, (struct sockaddr *)&dst, sizeof(dst));
    close(fd);
    return n == (ssize_t)sizeof(magic) ? 0 : -3;
}

// ---- macOS Display Enumeration, Mode Switching & Auto Screen-Match ----
static CGDisplayModeRef g_mac_orig_mode = NULL;
static CGDirectDisplayID g_mac_orig_dpy = 0;

int32_t bd_display_list(uint8_t *dst, size_t cap) {
    if (!dst || cap < 32u) return -1;
    active_mac_display();
    size_t pos = 0;
    uint32_t cnt = g_mac_mon_cnt > 0 ? g_mac_mon_cnt : 1u;
    for (uint32_t i = 0; i < cnt; i++) {
        CGDirectDisplayID d = g_mac_mon_cnt > 0 ? g_mac_mons[i] : active_mac_display();
        size_t w = g_CGDisplayPixelsWide ? g_CGDisplayPixelsWide(d) : 0;
        size_t h = g_CGDisplayPixelsHigh ? g_CGDisplayPixelsHigh(d) : 0;
        uint32_t hz = 60u;
        if (g_CGDisplayCopyDisplayMode && g_CGDisplayModeGetRefreshRate) {
            CGDisplayModeRef cur = g_CGDisplayCopyDisplayMode(d);
            if (cur) {
                double r = g_CGDisplayModeGetRefreshRate(cur);
                if (r > 0.0) hz = (uint32_t)(r + 0.5);
                if (g_CGDisplayModeRelease) g_CGDisplayModeRelease(cur);
            }
        }
        int n = snprintf((char *)dst + pos, cap - pos, "%u|CGDisplay-%u|%zu|%zu|%u|%d|0|Apple CoreGraphics\n", i, d, w, h, hz, i == 0 ? 1 : 0);
        if (n > 0 && pos + (size_t)n < cap) pos += (size_t)n;
    }
    return (int32_t)pos;
}

int32_t bd_display_set_mode(int32_t mon_idx, uint32_t width, uint32_t height, uint32_t hz) {
    active_mac_display();
    if (!g_CGDisplayCopyAllDisplayModes || !g_CGDisplaySetDisplayMode ||
        !g_CFArrayGetCount || !g_CFArrayGetValueAtIndex ||
        !g_CGDisplayModeGetWidth || !g_CGDisplayModeGetHeight) return -1;
    CGDirectDisplayID d = (mon_idx >= 0 && (uint32_t)mon_idx < g_mac_mon_cnt) ? g_mac_mons[mon_idx] : active_mac_display();
    CFArrayRef modes = g_CGDisplayCopyAllDisplayModes(d, NULL);
    if (!modes) return -2;
    CFIndex n = g_CFArrayGetCount(modes);
    CGDisplayModeRef exact = NULL;
    double best_hz_diff = 1e18;
    for (CFIndex i = 0; i < n; i++) {
        CGDisplayModeRef m = (CGDisplayModeRef)g_CFArrayGetValueAtIndex(modes, i);
        size_t mw = g_CGDisplayModeGetWidth(m), mh = g_CGDisplayModeGetHeight(m);
        if (mw == width && mh == height) {
            double mhz = g_CGDisplayModeGetRefreshRate ? g_CGDisplayModeGetRefreshRate(m) : 0.0;
            double diff = (hz > 0 && mhz > 0.0) ? ((mhz > (double)hz) ? (mhz - (double)hz) : ((double)hz - mhz)) : 0.0;
            if (!exact || diff < best_hz_diff) {
                exact = m;
                best_hz_diff = diff;
            }
        }
    }
    int32_t rc = exact ? g_CGDisplaySetDisplayMode(d, exact, NULL) : -2;
    if (g_CFRelease) g_CFRelease(modes);
    return rc == 0 ? 0 : (exact ? -4 : -2);
}

int32_t bd_display_match(int32_t action, int32_t mon_idx, uint32_t req_w, uint32_t req_h) {
    load_apple_frameworks();
    if (action == 0) {
        if (!g_mac_orig_mode || !g_CGDisplaySetDisplayMode) return 0;
        int32_t rc = g_CGDisplaySetDisplayMode(g_mac_orig_dpy, g_mac_orig_mode, NULL);
        if (g_CGDisplayModeRelease) g_CGDisplayModeRelease(g_mac_orig_mode);
        g_mac_orig_mode = NULL;
        return rc == 0 ? 0 : -1;
    }
    active_mac_display();
    CGDirectDisplayID d = (mon_idx >= 0 && (uint32_t)mon_idx < g_mac_mon_cnt) ? g_mac_mons[mon_idx] : active_mac_display();
    if (!g_mac_orig_mode && g_CGDisplayCopyDisplayMode) {
        g_mac_orig_mode = g_CGDisplayCopyDisplayMode(d);
        g_mac_orig_dpy = d;
    }
    return bd_display_set_mode(mon_idx, req_w, req_h, 60u);
}

int32_t bd_display_vdd_manage(int32_t action, uint32_t width, uint32_t height, uint32_t hz) {
    (void)action; (void)width; (void)height; (void)hz;
    return 0;
}

#if defined(__BLOCKS__)
// IMA-ADPCM tables matching native/audio_win32.c byte-for-byte (24 kHz mono).
static const int MAC_IMA_STEP[89] = {
    7,8,9,10,11,12,13,14,16,17,19,21,23,25,28,31,34,37,41,45,50,55,60,66,73,80,88,97,107,118,
    130,143,157,173,190,209,230,253,279,307,337,371,408,449,494,544,598,658,724,796,876,963,
    1060,1166,1282,1411,1552,1707,1878,2066,2272,2499,2749,3024,3327,3660,4026,4428,4871,5358,
    5894,6484,7132,7845,8630,9493,10442,11487,12635,13899,15289,16818,18500,20350,22385,24623,
    27086,29794,32767
};
static const int MAC_IMA_IDX_TBL[16] = { -1,-1,-1,-1,2,4,6,8,-1,-1,-1,-1,2,4,6,8 };

static uint8_t mac_ima_encode_sample(int16_t sample) {
    int diff = (int)sample - g_aud_pred;
    int sign = 0;
    if (diff < 0) { sign = 8; diff = -diff; }
    int step = MAC_IMA_STEP[g_aud_idx];
    int code = 0;
    int vpdiff = step >> 3;
    if (diff >= step) { code |= 4; diff -= step; vpdiff += step; }
    step >>= 1;
    if (diff >= step) { code |= 2; diff -= step; vpdiff += step; }
    step >>= 1;
    if (diff >= step) { code |= 1; vpdiff += step; }
    g_aud_pred += sign ? -vpdiff : vpdiff;
    if (g_aud_pred > 32767) g_aud_pred = 32767;
    if (g_aud_pred < -32768) g_aud_pred = -32768;
    code |= sign;
    g_aud_idx += MAC_IMA_IDX_TBL[code];
    if (g_aud_idx < 0) g_aud_idx = 0;
    if (g_aud_idx > 88) g_aud_idx = 88;
    return (uint8_t)(code & 0x0F);
}

int32_t bd_audio_start(void) {
    if (sck_os_major() < 14 || !sck_load()) return -1;
    if (!g_sck.sb_aud_bl || !g_sck.fmt_asbd || !g_CMGetFmt) return -1;
    if (g_CGPreflightScreenCaptureAccess && !g_CGPreflightScreenCaptureAccess()) return -1;
    MacId cfg_cls = g_sck.cls("SCStreamConfiguration");
    MacId sel_aud = g_sck.sel("setCapturesAudio:");
    if (!cfg_cls || !sel_aud || !((signed char (*)(MacId, MacId, MacId))g_sck.send)(
            cfg_cls, g_sck.sel("instancesRespondToSelector:"), sel_aud)) {
        return -1;
    }

    MacId old_stream = NULL;
    CVPixelBufferRef old_frame = NULL;
    pthread_mutex_lock(&g_sck_mu);
    if (g_sck_state == SCK_USER_STOPPED || g_sck_audio_unavail) {
        pthread_mutex_unlock(&g_sck_mu);
        return -1;
    }
    g_aud_sck_want = 1;
    int nv12 = (g_sck_state == SCK_STARTING || g_sck_state == SCK_RUNNING) && g_sck_nv12;
    if ((g_sck_state == SCK_STARTING || g_sck_state == SCK_RUNNING) && !g_sck_has_audio) {
        old_stream = sck_detach_locked(&old_frame);
    }
    pthread_mutex_unlock(&g_sck_mu);

    pthread_mutex_lock(&g_aud_mu);
    g_aud_rpos = 0;
    g_aud_wpos = 0;
    g_aud_count = 0;
    g_aud_pred = 0;
    g_aud_idx = 0;
    g_aud_pcm_left = 0;
    g_aud_pcm_left_n = 0;
    g_aud_rs_phase = 0.0;
    g_aud_rs_prev = 0.0f;
    __atomic_store_n(&g_aud_running, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_aud_mu);

    if (old_frame) g_CFRelease(old_frame);
    sck_release_later(old_stream);

    // Kick off ScreenCaptureKit with audio enabled even if video capture has not polled yet.
    CGDirectDisplayID d = active_mac_display();
    uint32_t w = 0, h = 0;
    if (d != 0 && mac_display_pixel_size(d, &w, &h) == 0) {
        uint64_t seq = 0;
        int paused = 0;
        CVPixelBufferRef pb = sck_acquire(d, w, h, nv12, &seq, &paused);
        if (pb) g_CFRelease(pb);
        pthread_mutex_lock(&g_sck_mu);
        int ok = !g_sck_audio_unavail && (g_sck_state == SCK_STARTING || g_sck_state == SCK_RUNNING);
        if (!ok) g_aud_sck_want = 0;
        pthread_mutex_unlock(&g_sck_mu);
        if (!ok) {
            __atomic_store_n(&g_aud_running, 0, __ATOMIC_RELEASE);
            return -1;
        }
        return 0;
    }
    pthread_mutex_lock(&g_sck_mu);
    g_aud_sck_want = 0;
    pthread_mutex_unlock(&g_sck_mu);
    __atomic_store_n(&g_aud_running, 0, __ATOMIC_RELEASE);
    return -1;
}

int32_t bd_audio_read_adpcm(uint8_t *out, size_t out_cap) {
    if (!out || out_cap < 32u) return -1;
    if (!__atomic_load_n(&g_aud_running, __ATOMIC_ACQUIRE)) return -1;

    int16_t pcm24[2048];
    size_t pcm_n = 0;
    int non_silent = 0;

    pthread_mutex_lock(&g_aud_mu);
    if (g_aud_pcm_left_n) { pcm24[pcm_n++] = g_aud_pcm_left; g_aud_pcm_left_n = 0; }
    while (pcm_n < 960u && g_aud_count > 0) {
        int16_t s = g_aud_ring[g_aud_rpos];
        g_aud_rpos = (g_aud_rpos + 1u) % MAC_AUD_RING_CAP;
        g_aud_count--;
        if (s > 40 || s < -40) non_silent = 1;
        pcm24[pcm_n++] = s;
    }
    if (pcm_n & 1u) { g_aud_pcm_left = pcm24[--pcm_n]; g_aud_pcm_left_n = 1; }
    if (pcm_n < 4u || !non_silent) {
        pthread_mutex_unlock(&g_aud_mu);
        return 0;
    }
    size_t nib_bytes = (pcm_n + 1u) / 2u;
    if (4u + nib_bytes > out_cap) {
        pcm_n = (out_cap - 4u) * 2u;
        nib_bytes = (pcm_n + 1u) / 2u;
    }
    out[0] = 24u;
    out[1] = (uint8_t)(g_aud_pred & 0xFF);
    out[2] = (uint8_t)((g_aud_pred >> 8) & 0xFF);
    out[3] = (uint8_t)(g_aud_idx & 0xFF);
    for (size_t i = 0; i < nib_bytes; i++) {
        uint8_t lo = mac_ima_encode_sample(pcm24[i * 2u]);
        uint8_t hi = (i * 2u + 1u < pcm_n) ? mac_ima_encode_sample(pcm24[i * 2u + 1u]) : 0u;
        out[4u + i] = (uint8_t)(lo | (hi << 4));
    }
    pthread_mutex_unlock(&g_aud_mu);
    return (int32_t)(4u + nib_bytes);
}

void bd_audio_stop(void) {
    pthread_mutex_lock(&g_aud_mu);
    __atomic_store_n(&g_aud_running, 0, __ATOMIC_RELEASE);
    g_aud_rpos = 0;
    g_aud_wpos = 0;
    g_aud_count = 0;
    g_aud_pred = 0;
    g_aud_idx = 0;
    g_aud_pcm_left = 0;
    g_aud_pcm_left_n = 0;
    pthread_mutex_unlock(&g_aud_mu);

    MacId rm_stream = NULL;
    pthread_mutex_lock(&g_sck_mu);
    g_aud_sck_want = 0;
    if (g_sck_stream && g_sck_has_audio) {
        g_sck.retain(g_sck_stream);
        rm_stream = g_sck_stream;
        g_sck_has_audio = 0;
    }
    pthread_mutex_unlock(&g_sck_mu);
    if (rm_stream) {
        void *pool = g_sck.pool_push ? g_sck.pool_push() : NULL;
        MacId rm_sel = g_sck.sel("removeStreamOutput:type:error:");
        if (((signed char (*)(MacId, MacId, MacId))g_sck.send)(rm_stream, g_sck.sel("respondsToSelector:"), rm_sel)) {
            MacId rm_err = NULL;
            (void)((signed char (*)(MacId, MacId, MacId, long, MacId *))g_sck.send)(
                rm_stream, rm_sel, g_sck.output, 1L, &rm_err);
        }
        if (pool && g_sck.pool_pop) g_sck.pool_pop(pool);
        g_CFRelease(rm_stream);
    }
}
#else
int32_t bd_audio_start(void) { return -1; }
int32_t bd_audio_read_adpcm(uint8_t *dst, size_t cap) { (void)dst; (void)cap; return 0; }
void bd_audio_stop(void) {}
#endif
void bd_win_trim_memory(void) {}
int32_t bd_service_manage(int32_t action) { (void)action; return -1; }
int32_t bd_service_run(void) { return -1; }
int32_t bd_send_sas(void) { return -1; }
// 1 when this host is a Mac: its shortcuts use Command where Windows and Linux use Ctrl.
int32_t bd_host_is_mac(void) { return 1; }

int32_t bd_term_init(void) {
    bd_mac_watch_parent();
    if (!isatty(STDOUT_FILENO)) return 0;
    if (getenv("NO_COLOR") != NULL) return 0;
    const char *term = getenv("TERM");
    if (term && strcmp(term, "dumb") == 0) return 0;
    return 1;
}
int32_t bd_resolve_ipv4(const uint8_t *host, size_t host_len, uint8_t *out_ip4) {
    if (!host || host_len == 0 || host_len > 253u || !out_ip4) return -1;
    char hbuf[256];
    memcpy(hbuf, host, host_len);
    hbuf[host_len] = '\0';
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(hbuf, NULL, &hints, &res) != 0 || !res) return -2;
    struct sockaddr_in *sin = (struct sockaddr_in *)res->ai_addr;
    memcpy(out_ip4, &sin->sin_addr, 4u);
    freeaddrinfo(res);
    return 0;
}

// Async native --ask approval dialog using osascript via fork+execvp (peer label passed via argv).
static pthread_mutex_t g_ask_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_ask_cond = PTHREAD_COND_INITIALIZER;
static pthread_t       g_ask_thread;
static int             g_ask_active = 0;
static int             g_ask_joining = 0;
static int             g_ask_done = 0;
static int             g_ask_result = 0;
static int             g_ask_cancel = 0;
static pid_t           g_ask_pid = -1;
static char            g_ask_label[256];

static void ask_sanitize_label(const uint8_t *label, size_t label_len, char out[256]) {
    size_t n = 0;
    if (label && label_len > 0) {
        for (size_t i = 0; i < label_len && n < 255u; i++) {
            unsigned char c = label[i];
            out[n++] = (c < 0x20u || c == 0x7fu) ? ' ' : (char)c;
        }
    }
    if (n == 0) {
        memcpy(out, "Remote viewer", 14u);
    } else {
        out[n] = '\0';
    }
}

static void *ask_approval_thread(void *arg) {
    (void)arg;
    static const char *script =
        "on run argv\n"
        "  set peerLabel to item 1 of argv\n"
        "  set res to display dialog (peerLabel & \" has verified the PIN/password.\" & return & \"Allow this remote session?\") with title \"BloodDesk\" buttons {\"Deny\", \"Allow\"} default button \"Deny\" giving up after 40\n"
        "  if gave up of res or button returned of res is not \"Allow\" then error number 1\n"
        "end run";

    char local_label[256];
    pthread_mutex_lock(&g_ask_mu);
    memcpy(local_label, g_ask_label, sizeof(local_label));
    int cancelled = g_ask_cancel;
    pthread_mutex_unlock(&g_ask_mu);
    int rc = 0;
    if (!cancelled) {
        pid_t pid = fork();
        if (pid == 0) {
            char *argv[] = { (char *)"osascript", (char *)"-e", (char *)script, (char *)"--", local_label, NULL };
            execvp(argv[0], argv);
            _exit(127);
        }
        if (pid > 0) {
            pthread_mutex_lock(&g_ask_mu);
            g_ask_pid = pid;
            cancelled = g_ask_cancel;
            pthread_mutex_unlock(&g_ask_mu);
            if (cancelled) kill(pid, SIGTERM);

            struct timespec now, dl;
            clock_gettime(CLOCK_MONOTONIC, &dl);
            dl.tv_sec += 42;
            int st = 0;
            int got_status = 0;
            for (;;) {
                pid_t wr = waitpid(pid, &st, WNOHANG);
                if (wr == pid) { got_status = 1; break; }
                if (wr < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                pthread_mutex_lock(&g_ask_mu);
                cancelled = g_ask_cancel;
                pthread_mutex_unlock(&g_ask_mu);
                clock_gettime(CLOCK_MONOTONIC, &now);
                int timed_out = (now.tv_sec > dl.tv_sec) || (now.tv_sec == dl.tv_sec && now.tv_nsec >= dl.tv_nsec);
                if (cancelled || timed_out) {
                    kill(pid, SIGTERM);
                    for (int k = 0; k < 10; k++) {
                        if (waitpid(pid, &st, WNOHANG) == pid) goto mac_reaped;
                        usleep(20000u);
                    }
                    kill(pid, SIGKILL);
                    (void)waitpid(pid, &st, 0);
                    goto mac_reaped;
                }
                usleep(50000u);
            }
mac_reaped:
            pthread_mutex_lock(&g_ask_mu);
            g_ask_pid = -1;
            cancelled = g_ask_cancel;
            pthread_mutex_unlock(&g_ask_mu);
            if (!cancelled && got_status && WIFEXITED(st)) {
                int code = WEXITSTATUS(st);
                if (code == 0) {
                    rc = 1;
                } else if (code == 127) {
                    fprintf(stderr, "[blooddesk] --ask approval denied: osascript unavailable\n");
                }
            }
        }
    }
    pthread_mutex_lock(&g_ask_mu);
    g_ask_result = rc;
    g_ask_done = 1;
    pthread_cond_broadcast(&g_ask_cond);
    pthread_mutex_unlock(&g_ask_mu);
    return NULL;
}

// Opens the dialog on the first call, then waits up to 1 s: 1 = allowed, 0 = refused, -1 = pending.
int32_t bd_ask_approval(const uint8_t *label, size_t label_len) {
    pthread_mutex_lock(&g_ask_mu);
    while (g_ask_joining) {
        pthread_cond_wait(&g_ask_cond, &g_ask_mu);
    }
    if (!g_ask_active) {
        ask_sanitize_label(label, label_len, g_ask_label);
        g_ask_done = 0;
        g_ask_result = 0;
        g_ask_cancel = 0;
        g_ask_pid = -1;
        g_ask_active = 1;
        if (pthread_create(&g_ask_thread, NULL, ask_approval_thread, NULL) != 0) {
            g_ask_active = 0;
            pthread_mutex_unlock(&g_ask_mu);
            return 0;
        }
    }
    if (!g_ask_done) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += 1;
        (void)pthread_cond_timedwait(&g_ask_cond, &g_ask_mu, &ts);
    }
    if (!g_ask_done) {
        pthread_mutex_unlock(&g_ask_mu);
        return -1;
    }
    int res = g_ask_result;
    if (g_ask_joining) {
        pthread_mutex_unlock(&g_ask_mu);
        return -1;
    }
    g_ask_joining = 1;
    pthread_t th = g_ask_thread;
    pthread_mutex_unlock(&g_ask_mu);
    (void)pthread_join(th, NULL);
    pthread_mutex_lock(&g_ask_mu);
    g_ask_active = 0;
    g_ask_joining = 0;
    g_ask_pid = -1;
    pthread_cond_broadcast(&g_ask_cond);
    pthread_mutex_unlock(&g_ask_mu);
    return res;
}

void bd_ask_approval_cancel(void) {
    pthread_mutex_lock(&g_ask_mu);
    while (g_ask_joining) {
        pthread_cond_wait(&g_ask_cond, &g_ask_mu);
    }
    if (!g_ask_active) {
        pthread_mutex_unlock(&g_ask_mu);
        return;
    }
    g_ask_cancel = 1;
    g_ask_joining = 1;
    pid_t pid = g_ask_pid;
    pthread_t th = g_ask_thread;
    pthread_mutex_unlock(&g_ask_mu);
    if (pid > 0) kill(pid, SIGTERM);
    (void)pthread_join(th, NULL);
    pthread_mutex_lock(&g_ask_mu);
    g_ask_active = 0;
    g_ask_joining = 0;
    g_ask_pid = -1;
    pthread_cond_broadcast(&g_ask_cond);
    pthread_mutex_unlock(&g_ask_mu);
}

static pthread_mutex_t g_sh_mu = PTHREAD_MUTEX_INITIALIZER;
static pid_t g_sh_pid = -1;
static int   g_sh_in_fd = -1;
static int   g_sh_out_fd = -1;
static int   g_sh_is_pty = 0;
static int   g_sh_sigpipe_ign = 0;

static uint16_t sh_clamp_cols(uint16_t c) { return c < 20u ? 20u : (c > 500u ? 500u : c); }
static uint16_t sh_clamp_rows(uint16_t r) { return r < 5u ? 5u : (r > 200u ? 200u : r); }

static void sh_close_locked(void) {
    if (g_sh_in_fd >= 0) {
        int fd = g_sh_in_fd;
        g_sh_in_fd = -1;
        if (g_sh_out_fd == fd) g_sh_out_fd = -1;
        close(fd);
    }
    if (g_sh_out_fd >= 0) { close(g_sh_out_fd); g_sh_out_fd = -1; }
    g_sh_is_pty = 0;
    if (g_sh_pid > 0) {
        int st = 0;
        kill(-g_sh_pid, SIGTERM);
        if (waitpid(g_sh_pid, &st, WNOHANG) == 0) {
            usleep(50000u);
            if (waitpid(g_sh_pid, &st, WNOHANG) == 0) {
                kill(-g_sh_pid, SIGKILL);
                (void)waitpid(g_sh_pid, &st, 0);
            }
        }
        g_sh_pid = -1;
    }
}

void bd_shell_close(void) {
    pthread_mutex_lock(&g_sh_mu);
    sh_close_locked();
    pthread_mutex_unlock(&g_sh_mu);
}

int32_t bd_shell_resize(uint16_t cols, uint16_t rows) {
    pthread_mutex_lock(&g_sh_mu);
    if (g_sh_in_fd < 0 || !g_sh_is_pty) {
        pthread_mutex_unlock(&g_sh_mu);
        return -1;
    }
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = sh_clamp_cols(cols);
    ws.ws_row = sh_clamp_rows(rows);
    int rc = (ioctl(g_sh_in_fd, TIOCSWINSZ, &ws) == 0) ? 0 : -1;
    pthread_mutex_unlock(&g_sh_mu);
    return rc;
}

static int sh_open_pty_locked(uint16_t cols, uint16_t rows) {
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0) return 0;
    if (grantpt(master) != 0 || unlockpt(master) != 0) {
        close(master);
        return 0;
    }
    const char *sname = ptsname(master);
    if (!sname || !sname[0]) {
        close(master);
        return 0;
    }
    char slave_path[128];
    snprintf(slave_path, sizeof(slave_path), "%s", sname);
    (void)fcntl(master, F_SETFD, FD_CLOEXEC);

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = sh_clamp_cols(cols);
    ws.ws_row = sh_clamp_rows(rows);
    (void)ioctl(master, TIOCSWINSZ, &ws);

    pid_t pid = fork();
    if (pid < 0) {
        close(master);
        return 0;
    }
    if (pid == 0) {
        (void)setsid();
        int slave = open(slave_path, O_RDWR);
        if (slave < 0) _exit(126);
        (void)ioctl(slave, TIOCSCTTY, 0);
        (void)ioctl(slave, TIOCSWINSZ, &ws);
        dup2(slave, STDIN_FILENO);
        dup2(slave, STDOUT_FILENO);
        dup2(slave, STDERR_FILENO);
        if (slave > 2) close(slave);
        close(master);
        long maxfd = sysconf(_SC_OPEN_MAX);
        if (maxfd <= 0 || maxfd > 65536) maxfd = 4096;
        for (int fd = 3; fd < (int)maxfd; fd++) close(fd);
        (void)setenv("TERM", "xterm-256color", 0);
        const char *env_sh = getenv("SHELL");
        const char *sh_path = (env_sh && env_sh[0] == '/' && access(env_sh, X_OK) == 0) ? env_sh : "/bin/sh";
        char *argv[] = { (char *)sh_path, (char *)"-i", NULL };
        execvp(argv[0], argv);
        _exit(127);
    }
    int fl = fcntl(master, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(master, F_SETFL, fl | O_NONBLOCK);
    g_sh_pid = pid;
    g_sh_in_fd = master;
    g_sh_out_fd = master;
    g_sh_is_pty = 1;
    return 1;
}

int32_t bd_shell_open(uint16_t cols, uint16_t rows) {
    pthread_mutex_lock(&g_sh_mu);
    if (!g_sh_sigpipe_ign) {
        signal(SIGPIPE, SIG_IGN);
        g_sh_sigpipe_ign = 1;
    }
    sh_close_locked();
    if (sh_open_pty_locked(cols, rows)) {
        pthread_mutex_unlock(&g_sh_mu);
        return 0;
    }
    int in_p[2] = {-1, -1}, out_p[2] = {-1, -1};
    if (pipe(in_p) != 0) { pthread_mutex_unlock(&g_sh_mu); return -1; }
    if (pipe(out_p) != 0) { close(in_p[0]); close(in_p[1]); pthread_mutex_unlock(&g_sh_mu); return -2; }
    (void)fcntl(in_p[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(in_p[1], F_SETFD, FD_CLOEXEC);
    (void)fcntl(out_p[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(out_p[1], F_SETFD, FD_CLOEXEC);
    pid_t pid = fork();
    if (pid < 0) {
        close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]);
        pthread_mutex_unlock(&g_sh_mu);
        return -3;
    }
    if (pid == 0) {
        (void)setsid();
        dup2(in_p[0], STDIN_FILENO);
        dup2(out_p[1], STDOUT_FILENO);
        dup2(out_p[1], STDERR_FILENO);
        close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]);
        long maxfd = sysconf(_SC_OPEN_MAX);
        if (maxfd <= 0 || maxfd > 65536) maxfd = 4096;
        for (int fd = 3; fd < (int)maxfd; fd++) close(fd);
        char *argv[] = { (char *)"/bin/sh", (char *)"-i", NULL };
        execvp(argv[0], argv);
        _exit(127);
    }
    close(in_p[0]);
    close(out_p[1]);
    int fl_out = fcntl(out_p[0], F_GETFL, 0);
    if (fl_out >= 0) (void)fcntl(out_p[0], F_SETFL, fl_out | O_NONBLOCK);
    int fl_in = fcntl(in_p[1], F_GETFL, 0);
    if (fl_in >= 0) (void)fcntl(in_p[1], F_SETFL, fl_in | O_NONBLOCK);
    g_sh_pid = pid;
    g_sh_in_fd = in_p[1];
    g_sh_out_fd = out_p[0];
    pthread_mutex_unlock(&g_sh_mu);
    return 0;
}

int32_t bd_shell_read(uint8_t *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return -1;
    pthread_mutex_lock(&g_sh_mu);
    if (g_sh_out_fd < 0) { pthread_mutex_unlock(&g_sh_mu); return -1; }
    size_t want = dst_cap > 8192u ? 8192u : dst_cap;
    ssize_t n = read(g_sh_out_fd, dst, want);
    if (n > 0) { pthread_mutex_unlock(&g_sh_mu); return (int32_t)n; }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        if (g_sh_pid > 0) {
            int st = 0;
            if (waitpid(g_sh_pid, &st, WNOHANG) == g_sh_pid) {
                g_sh_pid = -1;
                pthread_mutex_unlock(&g_sh_mu);
                return -1;
            }
        }
        pthread_mutex_unlock(&g_sh_mu);
        return 0;
    }
    pthread_mutex_unlock(&g_sh_mu);
    return -1;
}

int32_t bd_shell_write(const uint8_t *src, size_t len) {
    if (!src || len == 0) return -1;
    pthread_mutex_lock(&g_sh_mu);
    if (g_sh_in_fd < 0) { pthread_mutex_unlock(&g_sh_mu); return -1; }
    size_t max_len = len > 65536u ? 65536u : len;
    size_t total = 0;
    struct timespec now, dl;
    clock_gettime(CLOCK_MONOTONIC, &dl);
    dl.tv_nsec += 200000000L;
    if (dl.tv_nsec >= 1000000000L) { dl.tv_sec += 1; dl.tv_nsec -= 1000000000L; }
    while (total < max_len) {
        ssize_t n = write(g_sh_in_fd, src + total, max_len - total);
        if (n > 0) { total += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            clock_gettime(CLOCK_MONOTONIC, &now);
            long rem_ms = (long)(dl.tv_sec - now.tv_sec) * 1000L + (dl.tv_nsec - now.tv_nsec) / 1000000L;
            if (rem_ms <= 0) break;
            struct pollfd pf = { g_sh_in_fd, POLLOUT, 0 };
            int pr = poll(&pf, 1, (int)rem_ms);
            if (pr <= 0 || (pf.revents & (POLLERR | POLLHUP | POLLNVAL))) {
                if (pr > 0 && total == 0) { pthread_mutex_unlock(&g_sh_mu); return -1; }
                break;
            }
            continue;
        }
        pthread_mutex_unlock(&g_sh_mu);
        return total > 0 ? (int32_t)total : -1;
    }
    pthread_mutex_unlock(&g_sh_mu);
    return (int32_t)total;
}

// Polls stdin up to timeout_ms: >0 bytes read, 0 timeout/no data, -1 EOF/error.
int32_t bd_stdin_poll_read(uint8_t *dst, size_t cap, int32_t timeout_ms) {
    if (!dst || cap == 0) return -1;
    if (timeout_ms < 0) timeout_ms = 0;
    struct pollfd pf;
    pf.fd = STDIN_FILENO;
    pf.events = POLLIN;
    pf.revents = 0;
    int pr = poll(&pf, 1, timeout_ms);
    if (pr == 0) return 0;
    if (pr < 0) return (errno == EINTR) ? 0 : -1;
    if (!(pf.revents & (POLLIN | POLLHUP | POLLERR))) return 0;
    int fl = fcntl(STDIN_FILENO, F_GETFL, 0);
    int restore = 0;
    if (fl >= 0 && (fl & O_NONBLOCK) == 0) {
        if (fcntl(STDIN_FILENO, F_SETFL, fl | O_NONBLOCK) == 0) restore = 1;
    }
    ssize_t n = read(STDIN_FILENO, dst, cap > (size_t)INT32_MAX ? (size_t)INT32_MAX : cap);
    int rerr = errno;
    if (restore) (void)fcntl(STDIN_FILENO, F_SETFL, fl);
    if (n > 0) return (int32_t)n;
    if (n == 0) return -1;
    return (rerr == EAGAIN || rerr == EWOULDBLOCK || rerr == EINTR) ? 0 : -1;
}
#endif
