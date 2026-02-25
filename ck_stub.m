// ck_stub.m — Full bypass dylib loaded via injected LC_LOAD_DYLIB.
//
// Replaces the need for DYLD_INSERT_LIBRARIES by:
//   1. CKContainer stubs (prevent CloudKit crashes)
//   2. swift_allocObject GOT rebinding (capture license/onboarding objects)
//   3. License state manipulation (DebugLicenseProvider.isLicenseValid = YES)
//   4. Paywall UI suppression (viewDidLoad swizzle + present blocking)
//   5. Onboarding skip + main window creation (delayed timer)

#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <signal.h>
#import <stdatomic.h>
#import <mach-o/dyld.h>
#import <mach-o/getsect.h>
#import <mach/mach.h>
#import <malloc/malloc.h>

#define LOG(fmt, ...) NSLog(@"[BYPASS] " fmt, ##__VA_ARGS__)

// ── Class Names ──────────────────────────────────────────────
static const char *kDebugProviderCls =
    "_TtC18PasteCoreLicensing20DebugLicenseProvider";
static const char *kLicenseManagerCls =
    "_TtC18PasteCoreLicensing18LicenseManagerImpl";
static const char *kPaywallVCCls =
    "_TtC5PasteP33_0834BD6CB1CDAA1FA46B007E7F71175821PaywallViewController";
static const char *kOnboardingPresenterCls =
    "_TtC15PasteOnboarding23OnboardingPresenterImpl";
static const char *kMainWindowCtrlCls =
    "_TtC5Paste20MainWindowController";

// ── Global State ─────────────────────────────────────────────
static NSMutableArray *g_debugProviders = nil;
static NSMutableArray *g_licenseManagers = nil;
static id g_onboardingPresenter = nil;
static id g_mainWindowController = nil;
static atomic_int g_paywallInterceptCount = 0;
static atomic_int g_presentBlockCount = 0;
static atomic_int g_windowBlockCount = 0;

// ── Utility ──────────────────────────────────────────────────

static BOOL isHeapObject(const void *ptr) {
    if (!ptr) return NO;
    uintptr_t addr = (uintptr_t)ptr;
    if (addr < 0x1000) return NO;       // small integer, not a pointer
    if (addr & 0x7) return NO;          // must be 8-byte aligned
    return malloc_size(ptr) > 0;        // valid heap allocation?
}

static ptrdiff_t ivarOffset(Class cls, const char *name) {
    Ivar ivar = class_getInstanceVariable(cls, name);
    return ivar ? ivar_getOffset(ivar) : -1;
}

static void setBoolAt(id obj, ptrdiff_t off, BOOL val) {
    if (off < 0) return;
    *(BOOL *)((char *)(__bridge void *)obj + off) = val;
}

static id getObjAt(id obj, ptrdiff_t off) {
    if (off < 0) return nil;
    return (__bridge id)(*(void **)((char *)(__bridge void *)obj + off));
}

static id getIvarObj(id obj, const char *name) {
    Ivar ivar = class_getInstanceVariable(object_getClass(obj), name);
    if (!ivar) return nil;
    return object_getIvar(obj, ivar);
}

static BOOL isPaywallClass(Class cls) {
    if (!cls) return NO;
    const char *name = class_getName(cls);
    return (strstr(name, "Paywall") || strstr(name, "paywall") ||
            strstr(name, "PurchaseView") || strstr(name, "purchaseView"));
}

// =================================================================
// PHASE 0: CKContainer Stubs + Signal Handlers
// =================================================================

static void sigtrap_handler(int sig) { /* absorb */ }

static id stub_containerWithId(id self, SEL _cmd, NSString *ident) {
    return nil;
}
static id stub_defaultContainer(id self, SEL _cmd) {
    return nil;
}

static void installCKContainerSwizzle(void) {
    signal(SIGTRAP, sigtrap_handler);
    signal(SIGBUS, SIG_IGN);

    Class ck = objc_getClass("CKContainer");
    if (ck) {
        Method m;
        m = class_getClassMethod(ck, @selector(containerWithIdentifier:));
        if (m) method_setImplementation(m, (IMP)stub_containerWithId);

        m = class_getClassMethod(ck, @selector(defaultContainer));
        if (m) method_setImplementation(m, (IMP)stub_defaultContainer);

        m = class_getInstanceMethod(ck,
                NSSelectorFromString(@"initWithContainerIdentifier:"));
        if (m) {
            IMP stub = imp_implementationWithBlock(
                ^(id self, NSString *ident) { return self; });
            method_setImplementation(m, stub);
        }
        LOG("Phase 0: CKContainer stubs installed");
    }

    Method fm = class_getInstanceMethod([NSFileManager class],
        @selector(containerURLForSecurityApplicationGroupIdentifier:));
    if (fm) {
        IMP stub = imp_implementationWithBlock(^(id self, NSString *gid) {
            return [NSURL fileURLWithPath:NSTemporaryDirectory()];
        });
        method_setImplementation(fm, stub);
    }
}

// =================================================================
// PHASE 1: swift_allocObject GOT Rebinding
// =================================================================

extern void *swift_allocObject(const void *metadata, size_t requiredSize,
                               size_t requiredAlignmentMask);

static void *(*orig_swift_allocObject)(const void *, size_t, size_t) = NULL;
static void manipulateDebugProvider(id obj);
static void manipulateLicenseManager(id obj);

static void *hooked_swift_allocObject(const void *metadata, size_t size,
                                       size_t align) {
    void *obj = orig_swift_allocObject(metadata, size, align);

    static Class dpClass = Nil, lmClass = Nil;
    static Class opClass = Nil, mwClass = Nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        dpClass = objc_getClass(kDebugProviderCls);
        lmClass = objc_getClass(kLicenseManagerCls);
    });
    if (!opClass) opClass = objc_getClass(kOnboardingPresenterCls);
    if (!mwClass) mwClass = objc_getClass(kMainWindowCtrlCls);

    if (dpClass && metadata == (__bridge const void *)dpClass) {
        LOG("*** INTERCEPTED: DebugLicenseProvider at %p ***", obj);
        id nsObj = (__bridge id)obj;
        @synchronized(g_debugProviders) {
            [g_debugProviders addObject:[NSValue valueWithNonretainedObject:nsObj]];
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 80 * NSEC_PER_MSEC),
                       dispatch_get_main_queue(), ^{
            manipulateDebugProvider(nsObj);
        });
    }

    if (lmClass && metadata == (__bridge const void *)lmClass) {
        LOG("*** INTERCEPTED: LicenseManagerImpl at %p ***", obj);
        id nsObj = (__bridge id)obj;
        @synchronized(g_licenseManagers) {
            [g_licenseManagers addObject:[NSValue valueWithNonretainedObject:nsObj]];
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 50 * NSEC_PER_MSEC),
                       dispatch_get_main_queue(), ^{
            manipulateLicenseManager(nsObj);
        });
    }

    if (opClass && metadata == (__bridge const void *)opClass) {
        LOG("*** INTERCEPTED: OnboardingPresenterImpl at %p ***", obj);
        g_onboardingPresenter = (__bridge id)obj;
    }

    if (mwClass && metadata == (__bridge const void *)mwClass) {
        LOG("*** INTERCEPTED: MainWindowController at %p ***", obj);
        g_mainWindowController = (__bridge id)obj;
    }

    return obj;
}

static void replaceInSection(void **section, unsigned long size,
                              void *find, void *replace) {
    size_t count = size / sizeof(void *);
    for (size_t i = 0; i < count; i++) {
        if (section[i] == find) {
            mach_vm_address_t addr = (mach_vm_address_t)&section[i];
            vm_size_t ps = getpagesize();
            mach_vm_address_t page = addr & ~((mach_vm_address_t)ps - 1);
            kern_return_t kr = vm_protect(mach_task_self(), page, ps, false,
                                          VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
            if (kr == KERN_SUCCESS) {
                section[i] = replace;
                vm_protect(mach_task_self(), page, ps, false, VM_PROT_READ);
                LOG("  GOT entry replaced at %p", &section[i]);
            } else {
                LOG("  vm_protect failed: %d", kr);
            }
        }
    }
}

static void rebindSwiftAllocObject(void) {
    orig_swift_allocObject = dlsym(RTLD_DEFAULT, "swift_allocObject");
    if (!orig_swift_allocObject) {
        LOG("Phase 1: swift_allocObject not found");
        return;
    }
    LOG("Phase 1: swift_allocObject at %p", orig_swift_allocObject);

    int replaced = 0;
    uint32_t imgCount = _dyld_image_count();
    for (uint32_t i = 0; i < imgCount; i++) {
        const struct mach_header_64 *hdr =
            (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!hdr) continue;

        unsigned long sz;
        // Try all possible GOT/lazy symbol pointer locations
        const char *segments[] = {"__DATA_CONST", "__DATA", "__AUTH_CONST", NULL};
        const char *sections[] = {"__got", "__la_symbol_ptr", "__auth_got", NULL};

        for (int s = 0; segments[s]; s++) {
            for (int t = 0; sections[t]; t++) {
                uint8_t *sec = getsectiondata(hdr, segments[s], sections[t], &sz);
                if (sec && sz > 0) {
                    size_t cnt = sz / sizeof(void *);
                    for (size_t j = 0; j < cnt; j++) {
                        void **ptr = (void **)sec + j;
                        if (*ptr == orig_swift_allocObject) {
                            mach_vm_address_t addr = (mach_vm_address_t)ptr;
                            vm_size_t ps = getpagesize();
                            mach_vm_address_t page = addr & ~((mach_vm_address_t)ps - 1);
                            kern_return_t kr = vm_protect(mach_task_self(), page, ps,
                                false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
                            if (kr == KERN_SUCCESS) {
                                *ptr = (void *)hooked_swift_allocObject;
                                vm_protect(mach_task_self(), page, ps, false, VM_PROT_READ);
                                replaced++;
                            }
                        }
                    }
                }
            }
        }
    }
    LOG("Phase 1: Replaced %d GOT entries for swift_allocObject", replaced);
}

// =================================================================
// PHASE 2: License State Manipulation
// =================================================================

static void manipulateDebugProvider(id obj) {
    @try {
        Class cls = object_getClass(obj);
        if (!cls) return;
        ptrdiff_t off = ivarOffset(cls, "isLicenseValid");
        if (off >= 0) {
            setBoolAt(obj, off, YES);
        } else {
            // Fallback to known offset
            setBoolAt(obj, 32, YES);
        }
        LOG("*** DebugLicenseProvider.isLicenseValid = YES ***");
    } @catch (NSException *e) {
        LOG("manipulateDebugProvider exception: %@", e.reason);
    }
}

static void injectLicenseIntoSubject(id subject) {
    if (!subject) return;
    char *base = (char *)(__bridge void *)subject;
    char *cvPtr = base + 48;
    void *firstWord = *(void **)cvPtr;
    if (firstWord != NULL) return; // already has a license
    memset(cvPtr, 0, 64);
    cvPtr[0] = 0x01;
    LOG("  Injected minimal license pattern into currentValue");
}

static void manipulateLicenseManager(id obj) {
    @try {
        id subject = getIvarObj(obj, "activeLicenseSubject");
        if (subject) {
            char *subjPtr = (char *)(__bridge void *)subject;
            void *firstWord = *(void **)(subjPtr + 48);
            if (firstWord == NULL) {
                injectLicenseIntoSubject(subject);
            }
        }
    } @catch (NSException *e) {
        LOG("manipulateLicenseManager exception: %@", e.reason);
    }
}

// ── DebugLicenseProvider Discovery (via LicenseManagerImpl ivars) ──

static void findAndPatchDebugProviders(void) {
    // Simplified: just log ivar names, avoid unsafe pointer dereferences.
    // Actual license patching will be done after Frida analysis.
    @synchronized(g_licenseManagers) {
        for (NSValue *v in g_licenseManagers) {
            id lm = [v nonretainedObjectValue];
            if (!lm) continue;

            Class lmCls = object_getClass(lm);
            unsigned int ivarCount = 0;
            Ivar *ivars = class_copyIvarList(lmCls, &ivarCount);
            LOG("  LicenseManagerImpl %p (%d ivars):", (__bridge void *)lm, ivarCount);
            for (unsigned int i = 0; i < ivarCount; i++) {
                LOG("    ivar[%d] '%s' offset=%td", i,
                    ivar_getName(ivars[i]) ?: "?", ivar_getOffset(ivars[i]));
            }
            if (ivars) free(ivars);
        }
    }
}

// =================================================================
// PHASE 3: Paywall UI Suppression
// =================================================================

static IMP orig_paywall_viewDidLoad = NULL;

static void swizzled_paywall_viewDidLoad(id self, SEL _cmd) {
    atomic_fetch_add(&g_paywallInterceptCount, 1);
    Class superCls = class_getSuperclass(object_getClass(self));
    void (*superImpl)(id, SEL) =
        (void (*)(id, SEL))class_getMethodImplementation(superCls, _cmd);
    if (superImpl) superImpl(self, _cmd);

    dispatch_async(dispatch_get_main_queue(), ^{
        @try {
            NSViewController *vc = (NSViewController *)self;
            vc.view.hidden = YES;
            NSViewController *presenting = vc.presentingViewController;
            if (presenting) [presenting dismissViewController:vc];
        } @catch (NSException *e) {}
    });
}

static IMP orig_presentAsSheet = NULL;
static IMP orig_presentAnimator = NULL;

static void swizzled_presentAsSheet(id self, SEL _cmd, NSViewController *vc) {
    if (isPaywallClass(object_getClass(vc))) {
        atomic_fetch_add(&g_presentBlockCount, 1);
        return;
    }
    ((void (*)(id, SEL, NSViewController *))orig_presentAsSheet)(self, _cmd, vc);
}

static void swizzled_presentAnimator(id self, SEL _cmd, NSViewController *vc,
                                      id animator) {
    if (isPaywallClass(object_getClass(vc))) {
        atomic_fetch_add(&g_presentBlockCount, 1);
        return;
    }
    ((void (*)(id, SEL, NSViewController *, id))orig_presentAnimator)(
        self, _cmd, vc, animator);
}

static void installPaywallSwizzles(void) {
    Class cls = objc_getClass(kPaywallVCCls);
    if (cls) {
        Method m = class_getInstanceMethod(cls, @selector(viewDidLoad));
        if (m) {
            orig_paywall_viewDidLoad = method_getImplementation(m);
            BOOL added = class_addMethod(cls, @selector(viewDidLoad),
                                         (IMP)swizzled_paywall_viewDidLoad,
                                         method_getTypeEncoding(m));
            if (!added)
                method_setImplementation(m, (IMP)swizzled_paywall_viewDidLoad);
            LOG("Phase 3: PaywallVC.viewDidLoad swizzled (addMethod=%d)", added);
        }
    }

    // Generic paywall/purchase VC suppression
    unsigned int count = 0;
    Class *classes = objc_copyClassList(&count);
    for (unsigned int i = 0; i < count; i++) {
        if (classes[i] == cls) continue;
        const char *name = class_getName(classes[i]);
        if ((strstr(name, "Paywall") || strstr(name, "PurchaseView")) &&
            strstr(name, "Controller")) {
            Method m = class_getInstanceMethod(classes[i], @selector(viewDidLoad));
            if (m) {
                IMP newIMP = imp_implementationWithBlock(^(id self) {
                    Class sup = class_getSuperclass(object_getClass(self));
                    void (*si)(id, SEL) = (void (*)(id, SEL))
                        class_getMethodImplementation(sup, @selector(viewDidLoad));
                    if (si) si(self, @selector(viewDidLoad));
                });
                BOOL added = class_addMethod(classes[i], @selector(viewDidLoad),
                                             newIMP, method_getTypeEncoding(m));
                if (!added) method_setImplementation(m, newIMP);
            }
        }
    }
    free(classes);

    // Block sheet/popover presentation of paywall VCs
    Class nsvcClass = [NSViewController class];
    Method mSheet = class_getInstanceMethod(nsvcClass,
                        @selector(presentViewControllerAsSheet:));
    if (mSheet) {
        orig_presentAsSheet = method_getImplementation(mSheet);
        method_setImplementation(mSheet, (IMP)swizzled_presentAsSheet);
    }
    Method mAnim = class_getInstanceMethod(nsvcClass,
                        @selector(presentViewController:animator:));
    if (mAnim) {
        orig_presentAnimator = method_getImplementation(mAnim);
        method_setImplementation(mAnim, (IMP)swizzled_presentAnimator);
    }
    LOG("Phase 3: Paywall suppression installed");
}

// =================================================================
// PHASE 4: Window Monitoring
// =================================================================

static void installWindowMonitor(void) {
    [[NSNotificationCenter defaultCenter]
        addObserverForName:NSWindowDidBecomeKeyNotification
                    object:nil
                     queue:[NSOperationQueue mainQueue]
                usingBlock:^(NSNotification *note) {
        NSWindow *window = note.object;
        NSViewController *vc = window.contentViewController;
        if (!vc) return;
        if (isPaywallClass(object_getClass(vc))) {
            atomic_fetch_add(&g_windowBlockCount, 1);
            dispatch_async(dispatch_get_main_queue(), ^{
                vc.view.hidden = YES;
                NSViewController *presenting = vc.presentingViewController;
                if (presenting) [presenting dismissViewController:vc];
            });
        }
    }];
    LOG("Phase 4: Window monitor installed");
}

// =================================================================
// PHASE 8: Core Bypass (Delayed Timer)
// =================================================================

static void executePhase8(void) {
    LOG("Phase 8: Executing core bypass...");

    id appDelegate = [NSApp delegate];
    if (!appDelegate) {
        LOG("  AppDelegate is nil — aborting");
        return;
    }

    char *adBase = (char *)(__bridge void *)appDelegate;
    id appCoord = *((__unsafe_unretained id *)(adBase + 72));
    LOG("  AppCoordinator: %p", (__bridge void *)appCoord);

    BOOL curInit = *(BOOL *)(adBase + 80);
    LOG("  isInitialized (before): %d", curInit);

    id mwc = nil;
    if (appCoord) {
        mwc = *((__unsafe_unretained id *)((char *)(__bridge void *)appCoord + 168));
        LOG("  mainWindowController (before): %p", (__bridge void *)mwc);
    }

    // Step 1a: Re-patch all captured DebugLicenseProviders
    @synchronized(g_debugProviders) {
        int dpCount = (int)[g_debugProviders count];
        LOG("  Step 1a: %d captured DebugLicenseProviders", dpCount);
        for (NSValue *v in g_debugProviders) {
            id dp = [v nonretainedObjectValue];
            if (dp) manipulateDebugProvider(dp);
        }
    }

    // Step 1b: Re-patch license managers
    @synchronized(g_licenseManagers) {
        int lmCount = (int)[g_licenseManagers count];
        LOG("  Step 1b: %d captured LicenseManagers", lmCount);
        for (NSValue *v in g_licenseManagers) {
            id lm = [v nonretainedObjectValue];
            if (lm) {
                id subject = getIvarObj(lm, "activeLicenseSubject");
                if (subject) injectLicenseIntoSubject(subject);
            }
        }
    }

    // Step 1c: Discover DebugLicenseProvider via LicenseManagerImpl ivars
    LOG("  Step 1c: Searching for DebugLicenseProvider via LM ivars...");
    findAndPatchDebugProviders();

    // Step 2: Full window inventory + close unwanted windows
    LOG("  Step 2: Window inventory:");
    int closed = 0;
    NSArray *closePatterns = @[
        @"Onboarding", @"Subscription", @"Subscribe", @"Paywall",
        @"Purchase", @"Setting", @"Welcome", @"Trial", @"License",
        @"Activation", @"GetStarted", @"SignUp", @"SignIn"
    ];
    for (NSWindow *w in [[NSApp windows] copy]) {
        NSString *wcClass = NSStringFromClass(object_getClass(w));
        NSString *vcClass = w.contentViewController
            ? NSStringFromClass(object_getClass(w.contentViewController))
            : @"(none)";
        NSRect frame = w.frame;
        LOG("    [%@] vc=[%@] %.0fx%.0f vis=%d title='%@'",
            wcClass, vcClass, frame.size.width, frame.size.height,
            w.isVisible, w.title ?: @"");

        if (!w.isVisible) continue;

        BOOL shouldClose = NO;
        for (NSString *pat in closePatterns) {
            if ([vcClass containsString:pat] || [wcClass containsString:pat] ||
                [w.title containsString:pat]) {
                shouldClose = YES;
                break;
            }
        }

        // Heuristic: square-ish windows (480-520 x 480-700) are likely onboarding
        if (!shouldClose &&
            frame.size.width >= 480 && frame.size.width <= 560 &&
            frame.size.height >= 480 && frame.size.height <= 720) {
            // But NOT if it's the MainWindowController
            if (![vcClass containsString:@"MainWindow"] &&
                ![wcClass containsString:@"MainWindow"]) {
                shouldClose = YES;
                LOG("    (matched by size heuristic)");
            }
        }

        if (shouldClose) {
            LOG("    -> CLOSING");
            [w orderOut:nil];
            [w close];
            closed++;
        }
    }
    LOG("  Closed %d windows", closed);

    // Step 3: Set isInitialized = YES
    *(BOOL *)(adBase + 80) = YES;
    LOG("  isInitialized = YES");

    // Step 4: Trigger applicationShouldHandleReopen:
    LOG("  Step 4: Triggering applicationShouldHandleReopen:...");
    dispatch_after(
        dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
        dispatch_get_main_queue(), ^{
            @try {
                BOOL result = [appDelegate applicationShouldHandleReopen:NSApp
                                                       hasVisibleWindows:NO];
                LOG("  applicationShouldHandleReopen: returned %d", result);
            } @catch (NSException *e) {
                LOG("  Exception: %@", e.reason);
            }

            // Step 5: Verify + second sweep
            dispatch_after(
                dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                dispatch_get_main_queue(), ^{
                    id mwcAfter = nil;
                    if (appCoord) {
                        mwcAfter = *((__unsafe_unretained id *)(
                            (char *)(__bridge void *)appCoord + 168));
                        LOG("  mainWindowController (after): %p (%s)",
                            (__bridge void *)mwcAfter,
                            mwcAfter ? class_getName(object_getClass(mwcAfter))
                                     : "nil");
                    }

                    if (mwcAfter) {
                        LOG("  *** SUCCESS: Main window created! ***");
                        [NSApp activateIgnoringOtherApps:YES];
                    } else {
                        LOG("  Main window not found. Visible windows:");
                        for (NSWindow *w in [NSApp windows]) {
                            if (w.isVisible) {
                                LOG("    %@ vc=%@ %.0fx%.0f '%@'",
                                    NSStringFromClass(object_getClass(w)),
                                    w.contentViewController
                                        ? NSStringFromClass(object_getClass(
                                              w.contentViewController))
                                        : @"(none)",
                                    w.frame.size.width, w.frame.size.height,
                                    w.title ?: @"");
                            }
                        }
                    }

                    // Second sweep: re-patch providers
                    findAndPatchDebugProviders();

                    // Force license change notifications
                    [[NSNotificationCenter defaultCenter]
                        postNotificationName:@"LicenseStateDidChange" object:nil];
                    [[NSNotificationCenter defaultCenter]
                        postNotificationName:@"com.wiheads.paste.licenseChanged"
                                      object:nil];
                    LOG("  Phase 8 complete.");
                });
        });
}

// =================================================================
// CONSTRUCTOR
// =================================================================

__attribute__((constructor))
static void bypass_init(void) {
    LOG("=== Bypass dylib loaded (LC_LOAD_DYLIB) ===");

    g_debugProviders = [NSMutableArray new];
    g_licenseManagers = [NSMutableArray new];

    // Phase 0: CKContainer stubs + signal handlers
    installCKContainerSwizzle();

    // Phase 1: swift_allocObject GOT rebinding
    rebindSwiftAllocObject();

    // Phase 3: Paywall suppression
    installPaywallSwizzles();

    // Phase 4: Window monitoring
    installWindowMonitor();

    // Phase 8: Delayed core bypass (3 seconds after launch)
    dispatch_after(
        dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)),
        dispatch_get_main_queue(), ^{
            executePhase8();
        });

    LOG("=== All phases scheduled ===");
}
