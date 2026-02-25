// paste_bypass_v4.m
//
// Compile:
//   clang -dynamiclib -framework Foundation -framework AppKit \
//         -framework CloudKit -lobjc \
//         -Wl,-U,_swift_allocObject \
//         -arch arm64 -o /tmp/paste_bypass.dylib /tmp/paste_bypass_v4.m
//
// Run:
//   DYLD_INSERT_LIBRARIES=/tmp/paste_bypass.dylib \
//   /tmp/Paste_test.app/Contents/MacOS/Paste 2>&1 | tee /tmp/v4f_full.log |
//   grep "\[BYPASS\]"
//

#import <AppKit/AppKit.h>
#import <CloudKit/CloudKit.h>
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <signal.h>
#import <stdatomic.h>

#define DYLD_INTERPOSE(_replacement, _replacee)                                \
  __attribute__((used)) static struct {                                        \
    const void *replacement;                                                   \
    const void *replacee;                                                      \
  } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = {  \
      (const void *)(unsigned long)&_replacement,                              \
      (const void *)(unsigned long)&_replacee};

// ─── Configuration ──────────────────────────────────────────────

#define LOG(fmt, ...) NSLog(@"[BYPASS] " fmt, ##__VA_ARGS__)

static const char *kDebugProviderCls =
    "_TtC18PasteCoreLicensing20DebugLicenseProvider";
static const char *kLicenseManagerCls =
    "_TtC18PasteCoreLicensing18LicenseManagerImpl";
static const char *kPaywallVCCls =
    "_TtC5PasteP33_0834BD6CB1CDAA1FA46B007E7F71175821PaywallViewController";
static const char *kOnboardingPresenterCls =
    "_TtC15PasteOnboarding23OnboardingPresenterImpl";
static const char *kMainWindowCtrlCls = "_TtC5Paste20MainWindowController";

// ─── Global State ───────────────────────────────────────────────

static NSMutableArray *g_debugProviders = nil;
static NSMutableArray *g_licenseManagers = nil;
static id g_onboardingPresenter = nil;  // captured OnboardingPresenterImpl
static id g_mainWindowController = nil; // captured MainWindowController
static int g_trapCount = 0;
static const int kMaxTraps = 50;
static atomic_int g_paywallInterceptCount = 0;
static atomic_int g_presentBlockCount = 0;
static atomic_int g_windowBlockCount = 0;
static atomic_int g_onboardingSkipped = 0;

// ─── Utility ────────────────────────────────────────────────────

static ptrdiff_t ivarOffset(Class cls, const char *name) {
  Ivar ivar = class_getInstanceVariable(cls, name);
  return ivar ? ivar_getOffset(ivar) : -1;
}

static void setBoolAt(id obj, ptrdiff_t off, BOOL val) {
  if (off < 0)
    return;
  *(BOOL *)((char *)(__bridge void *)obj + off) = val;
}

static id getObjAt(id obj, ptrdiff_t off) {
  if (off < 0)
    return nil;
  return (__bridge id)(*(void **)((char *)(__bridge void *)obj + off));
}

static id getIvarObj(id obj, const char *name) {
  Ivar ivar = class_getInstanceVariable(object_getClass(obj), name);
  return ivar ? object_getIvar(obj, ivar) : nil;
}

static BOOL isPaywallClass(Class cls) {
  if (!cls)
    return NO;
  const char *name = class_getName(cls);
  return (strstr(name, "Paywall") || strstr(name, "paywall") ||
          strstr(name, "PurchaseView") || strstr(name, "purchaseView"));
}

static void dumpClass(Class cls) {
  if (!cls)
    return;
  const char *name = class_getName(cls);
  unsigned int ic = 0;
  Ivar *ivars = class_copyIvarList(cls, &ic);
  LOG("  %s (%zu bytes, %u ivars):", name, class_getInstanceSize(cls), ic);
  for (unsigned int i = 0; i < ic; i++) {
    LOG("    ivar: %s  offset=%td", ivar_getName(ivars[i]),
        ivar_getOffset(ivars[i]));
  }
  if (ivars)
    free(ivars);
  unsigned int mc = 0;
  Method *methods = class_copyMethodList(cls, &mc);
  LOG("  %u ObjC methods", mc);
  for (unsigned int i = 0; i < mc && i < 10; i++) {
    LOG("    method: %s", sel_getName(method_getName(methods[i])));
  }
  if (methods)
    free(methods);
}

// Forward declarations
static void manipulateDebugProvider(id obj);
static void manipulateLicenseManager(id obj);

// =================================================================
// PHASE 0: Crash Suppression (SIGTRAP + SIGBUS)
// =================================================================

static void fault_handler(int sig, siginfo_t *info, void *ctx) {
  g_trapCount++;
  if (g_trapCount > kMaxTraps) {
    signal(SIGTRAP, SIG_DFL);
    signal(SIGBUS, SIG_DFL);
    return;
  }

  ucontext_t *uc = (ucontext_t *)ctx;
  uint64_t pc = uc->uc_mcontext->__ss.__pc;
  const char *signame = (sig == SIGTRAP) ? "SIGTRAP" : "SIGBUS";
  LOG("%s #%d at pc=0x%llx — skipping", signame, g_trapCount, pc);
  uc->uc_mcontext->__ss.__pc = pc + 4;
  if (sig == SIGBUS) {
    uc->uc_mcontext->__ss.__x[0] = 0;
  }
}

static void installCrashSuppression(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = fault_handler;
  sa.sa_flags = SA_SIGINFO;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGTRAP, &sa, NULL);
  sigaction(SIGBUS, &sa, NULL);
  LOG("Phase 0: SIGTRAP+SIGBUS handlers installed");
}

// =================================================================
// PHASE 0b: CKContainer Swizzle (prevent CloudKit crash at source)
// =================================================================

static id swizzled_containerWithIdentifier(id self, SEL _cmd,
                                           NSString *identifier) {
  LOG("CKContainer.containerWithIdentifier:%@ — returning nil", identifier);
  return nil;
}

static id swizzled_defaultContainer(id self, SEL _cmd) {
  LOG("CKContainer.defaultContainer — returning nil");
  return nil;
}

static void installCKContainerSwizzle(void) {
  Class ckContainerClass = objc_getClass("CKContainer");
  if (!ckContainerClass) {
    LOG("CKContainer class not found");
    return;
  }

  Method m1 = class_getClassMethod(ckContainerClass,
                                   @selector(containerWithIdentifier:));
  if (m1) {
    method_setImplementation(m1, (IMP)swizzled_containerWithIdentifier);
    LOG("Phase 0b: Swizzled +[CKContainer containerWithIdentifier:]");
  }

  Method m2 =
      class_getClassMethod(ckContainerClass, @selector(defaultContainer));
  if (m2) {
    method_setImplementation(m2, (IMP)swizzled_defaultContainer);
    LOG("Phase 0b: Swizzled +[CKContainer defaultContainer]");
  }

  Method m3 = class_getInstanceMethod(
      ckContainerClass, NSSelectorFromString(@"initWithContainerIdentifier:"));
  if (m3) {
    IMP newInit = imp_implementationWithBlock(^(id self, NSString *identifier) {
      LOG("CKContainer.initWithContainerIdentifier:%@ — stub", identifier);
      return self;
    });
    method_setImplementation(m3, newInit);
  }

  Method m4 = class_getInstanceMethod(
      [NSFileManager class],
      @selector(containerURLForSecurityApplicationGroupIdentifier:));
  if (m4) {
    IMP newImpl = imp_implementationWithBlock(^(id self, NSString *groupId) {
      NSURL *tmpURL = [NSURL fileURLWithPath:NSTemporaryDirectory()];
      return tmpURL;
    });
    method_setImplementation(m4, newImpl);
    LOG("Phase 0b: Swizzled "
        "containerURLForSecurityApplicationGroupIdentifier:");
  }
}

// =================================================================
// PHASE 1: Swift Allocation Interception (DYLD_INTERPOSE)
// =================================================================

extern void *swift_allocObject(const void *metadata, size_t requiredSize,
                               size_t requiredAlignmentMask);

static void *my_swift_allocObject(const void *metadata, size_t requiredSize,
                                  size_t requiredAlignmentMask) {
  void *obj = swift_allocObject(metadata, requiredSize, requiredAlignmentMask);

  // Core license classes — cached once (always available early)
  static Class dpClass = Nil;
  static Class lmClass = Nil;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    dpClass = objc_getClass(kDebugProviderCls);
    lmClass = objc_getClass(kLicenseManagerCls);
  });

  // Lazily-loaded framework classes — retry until found
  static Class opClass = Nil;
  static Class mwClass = Nil;
  if (!opClass)
    opClass = objc_getClass(kOnboardingPresenterCls);
  if (!mwClass)
    mwClass = objc_getClass(kMainWindowCtrlCls);

  if (dpClass && metadata == (__bridge const void *)dpClass) {
    LOG("*** INTERCEPTED: DebugLicenseProvider allocated at %p ***", obj);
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
    LOG("*** INTERCEPTED: LicenseManagerImpl allocated at %p ***", obj);
    id nsObj = (__bridge id)obj;
    @synchronized(g_licenseManagers) {
      [g_licenseManagers addObject:[NSValue valueWithNonretainedObject:nsObj]];
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 50 * NSEC_PER_MSEC),
                   dispatch_get_main_queue(), ^{
                     manipulateLicenseManager(nsObj);
                   });
  }

  // v4f: Capture OnboardingPresenterImpl
  if (opClass && metadata == (__bridge const void *)opClass) {
    LOG("*** INTERCEPTED: OnboardingPresenterImpl allocated at %p ***", obj);
    g_onboardingPresenter = (__bridge id)obj;
  }

  // v4f: Capture MainWindowController
  if (mwClass && metadata == (__bridge const void *)mwClass) {
    LOG("*** INTERCEPTED: MainWindowController allocated at %p ***", obj);
    g_mainWindowController = (__bridge id)obj;
  }

  return obj;
}

DYLD_INTERPOSE(my_swift_allocObject, swift_allocObject)

// =================================================================
// PHASE 2: License State Manipulation
// =================================================================

static void manipulateDebugProvider(id obj) {
  @try {
    Class cls = object_getClass(obj);
    if (!cls)
      return;
    LOG("Manipulating DebugLicenseProvider %p", obj);

    ptrdiff_t off = ivarOffset(cls, "isLicenseValid");
    if (off >= 0) {
      setBoolAt(obj, off, YES);
      LOG("*** DebugLicenseProvider.isLicenseValid = YES (offset %td) ***",
          off);
    } else {
      LOG("Brute-forcing isLicenseValid at known offset 32...");
      setBoolAt(obj, 32, YES);
    }
  } @catch (NSException *e) {
    LOG("Exception in manipulateDebugProvider: %@", e.reason);
  }
}

static void injectLicenseIntoSubject(id subject) {
  if (!subject)
    return;
  char *base = (char *)(__bridge void *)subject;
  char *cvPtr = base + 48;

  void *firstWord = *(void **)cvPtr;
  if (firstWord != NULL) {
    LOG("  currentValue already non-nil (%p) — not overwriting", firstWord);
    return;
  }

  LOG("  Attempting license injection into currentValue...");
  memset(cvPtr, 0, 64);
  cvPtr[0] = 0x01;

  LOG("  Wrote minimal license pattern into currentValue (64 bytes at +48)");

  NSMutableString *hex = [NSMutableString new];
  for (int i = 0; i < 64; i++) {
    [hex appendFormat:@"%02x", (unsigned char)cvPtr[i]];
    if ((i + 1) % 16 == 0) {
      LOG("    +%02d: %@", i - 15, hex);
      [hex setString:@""];
    } else if ((i + 1) % 8 == 0) {
      [hex appendString:@" "];
    }
  }
}

static void manipulateLicenseManager(id obj) {
  @try {
    Class cls = object_getClass(obj);
    if (!cls)
      return;
    LOG("Manipulating LicenseManagerImpl %p", obj);

    id subject = getIvarObj(obj, "activeLicenseSubject");
    if (subject) {
      const char *subjClass = class_getName(object_getClass(subject));
      LOG("activeLicenseSubject: %s", subjClass);

      Class subjCls = object_getClass(subject);
      unsigned int ic = 0;
      Ivar *ivars = class_copyIvarList(subjCls, &ic);
      for (unsigned int i = 0; i < ic; i++) {
        LOG("  subject ivar: %s offset=%td", ivar_getName(ivars[i]),
            ivar_getOffset(ivars[i]));
      }
      if (ivars)
        free(ivars);

      char *subjPtr = (char *)(__bridge void *)subject;
      char *currentValuePtr = subjPtr + 48;
      LOG("  currentValue raw (first 16 bytes):");
      NSMutableString *hex = [NSMutableString new];
      for (int i = 0; i < 16; i++) {
        [hex appendFormat:@"%02x", (unsigned char)currentValuePtr[i]];
      }
      LOG("    %@", hex);

      void *firstWord = *(void **)currentValuePtr;
      if (firstWord == NULL) {
        LOG("  *** currentValue is nil — attempting injection ***");
        injectLicenseIntoSubject(subject);
      } else {
        LOG("  *** currentValue non-nil (%p) — license present ***", firstWord);
      }
    }

    ptrdiff_t providersOff = ivarOffset(cls, "registeredProviders");
    if (providersOff >= 0) {
      id providers = getObjAt(obj, providersOff);
      if (providers) {
        Class provCls = object_getClass(providers);
        LOG("registeredProviders: %s", class_getName(provCls));
        if (class_getInstanceMethod(provCls, @selector(count))) {
          NSUInteger count = [(NSArray *)providers count];
          LOG("  %lu registered providers", (unsigned long)count);
        }
      }
    }
  } @catch (NSException *e) {
    LOG("Exception in manipulateLicenseManager: %@", e.reason);
  }
}

// =================================================================
// PHASE 2b: Proactive License Instance Creation
// =================================================================

static void proactivelyCreateLicenseProvider(void) {
  LOG("Phase 2b: Proactive DebugLicenseProvider creation...");

  Class dpClass = objc_getClass(kDebugProviderCls);
  if (!dpClass) {
    LOG("  DebugLicenseProvider class not found");
    return;
  }

  size_t instanceSize = class_getInstanceSize(dpClass);
  LOG("  instance size: %zu", instanceSize);

  void *(*swift_alloc)(const void *, size_t, size_t) =
      (void *(*)(const void *, size_t, size_t))dlsym(RTLD_DEFAULT,
                                                     "swift_allocObject");

  if (!swift_alloc) {
    LOG("  swift_allocObject not found via dlsym");
    return;
  }

  void *raw = swift_alloc((__bridge const void *)dpClass, instanceSize, 15);
  if (!raw) {
    LOG("  swift_allocObject returned NULL");
    return;
  }

  id instance = (__bridge id)raw;
  LOG("  *** Created DebugLicenseProvider via swift_allocObject: %p ***", raw);

  ptrdiff_t off = ivarOffset(dpClass, "isLicenseValid");
  if (off < 0)
    off = 32;
  setBoolAt(instance, off, YES);
  LOG("  isLicenseValid = YES at offset %td", off);

  @synchronized(g_debugProviders) {
    [g_debugProviders addObject:[NSValue valueWithNonretainedObject:instance]];
  }

  @synchronized(g_licenseManagers) {
    for (NSValue *v in g_licenseManagers) {
      @try {
        id lm = [v nonretainedObjectValue];
        if (!lm)
          continue;
        id subject = getIvarObj(lm, "activeLicenseSubject");
        if (subject) {
          injectLicenseIntoSubject(subject);
        }
      } @catch (NSException *e) {
        LOG("  Exception re-injecting: %@", e.reason);
      }
    }
  }
}

// =================================================================
// PHASE 3: Paywall UI Suppression
// =================================================================

static IMP orig_paywall_viewDidLoad = NULL;

static void swizzled_paywall_viewDidLoad(id self, SEL _cmd) {
  int count = atomic_fetch_add(&g_paywallInterceptCount, 1) + 1;
  if (count <= 5) {
    LOG("*** PaywallViewController.viewDidLoad INTERCEPTED (#%d) ***", count);
  } else if (count == 6) {
    LOG("*** PaywallViewController.viewDidLoad — suppressing further logs ***");
  }

  Class superCls = class_getSuperclass(object_getClass(self));
  void (*superImpl)(id, SEL) =
      (void (*)(id, SEL))class_getMethodImplementation(superCls, _cmd);
  if (superImpl)
    superImpl(self, _cmd);

  if (count <= 3) {
    dispatch_async(dispatch_get_main_queue(), ^{
      @try {
        NSViewController *vc = (NSViewController *)self;
        vc.view.hidden = YES;
        NSViewController *presenting = vc.presentingViewController;
        if (presenting) {
          [presenting dismissViewController:vc];
          LOG("Dismissed paywall VC (sheet/popover)");
        }
      } @catch (NSException *e) {
      }
    });
  }
}

static IMP orig_presentAsSheet = NULL;
static IMP orig_presentAnimator = NULL;

static void swizzled_presentAsSheet(id self, SEL _cmd, NSViewController *vc) {
  if (isPaywallClass(object_getClass(vc))) {
    int count = atomic_fetch_add(&g_presentBlockCount, 1) + 1;
    if (count <= 5) {
      LOG("*** BLOCKED presentViewControllerAsSheet: %s (#%d) ***",
          class_getName(object_getClass(vc)), count);
    }
    return;
  }
  ((void (*)(id, SEL, NSViewController *))orig_presentAsSheet)(self, _cmd, vc);
}

static void swizzled_presentAnimator(id self, SEL _cmd, NSViewController *vc,
                                     id animator) {
  if (isPaywallClass(object_getClass(vc))) {
    int count = atomic_fetch_add(&g_presentBlockCount, 1) + 1;
    if (count <= 5) {
      LOG("*** BLOCKED presentViewController:animator: %s (#%d) ***",
          class_getName(object_getClass(vc)), count);
    }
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
      // CRITICAL: Use class_addMethod to avoid polluting NSViewController base
      // class. If PaywallVC doesn't directly override viewDidLoad,
      // class_getInstanceMethod returns the inherited NSViewController method.
      // method_setImplementation would then modify ALL NSViewController
      // subclasses (crashing system TUINSWindow etc).
      BOOL added = class_addMethod(cls, @selector(viewDidLoad),
                                   (IMP)swizzled_paywall_viewDidLoad,
                                   method_getTypeEncoding(m));
      if (!added) {
        method_setImplementation(m, (IMP)swizzled_paywall_viewDidLoad);
      }
      LOG("Phase 3: Swizzled PaywallViewController.viewDidLoad (addMethod=%d)",
          added);
    }
  }

  unsigned int count = 0;
  Class *classes = objc_copyClassList(&count);
  for (unsigned int i = 0; i < count; i++) {
    const char *name = class_getName(classes[i]);
    if (classes[i] == cls)
      continue;
    if ((strstr(name, "Paywall") || strstr(name, "PurchaseView")) &&
        strstr(name, "Controller")) {
      Method m = class_getInstanceMethod(classes[i], @selector(viewDidLoad));
      if (m) {
        IMP newIMP = imp_implementationWithBlock(^(id self) {
          int c = atomic_fetch_add(&g_paywallInterceptCount, 1) + 1;
          if (c <= 5) {
            LOG("*** %s.viewDidLoad INTERCEPTED (#%d) ***",
                class_getName(object_getClass(self)), c);
          }
          Class sup = class_getSuperclass(object_getClass(self));
          void (*si)(id, SEL) =
              (void (*)(id, SEL))class_getMethodImplementation(sup, @selector
                                                               (viewDidLoad));
          if (si)
            si(self, @selector(viewDidLoad));
        });
        // Same pattern: class_addMethod to avoid polluting parent class
        BOOL added = class_addMethod(classes[i], @selector(viewDidLoad), newIMP,
                                     method_getTypeEncoding(m));
        if (!added) {
          method_setImplementation(m, newIMP);
        }
        LOG("Phase 3: Also swizzled %s.viewDidLoad (addMethod=%d)", name,
            added);
      }
    }
  }
  free(classes);

  Class nsvcClass = [NSViewController class];

  Method mSheet = class_getInstanceMethod(nsvcClass, @selector
                                          (presentViewControllerAsSheet:));
  if (mSheet) {
    orig_presentAsSheet = method_getImplementation(mSheet);
    method_setImplementation(mSheet, (IMP)swizzled_presentAsSheet);
    LOG("Phase 3: Hooked presentViewControllerAsSheet:");
  }

  Method mAnim = class_getInstanceMethod(nsvcClass, @selector
                                         (presentViewController:animator:));
  if (mAnim) {
    orig_presentAnimator = method_getImplementation(mAnim);
    method_setImplementation(mAnim, (IMP)swizzled_presentAnimator);
    LOG("Phase 3: Hooked presentViewController:animator:");
  }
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
                if (!vc)
                  return;

                if (isPaywallClass(object_getClass(vc))) {
                  int count = atomic_fetch_add(&g_windowBlockCount, 1) + 1;
                  if (count <= 5) {
                    LOG("*** PAYWALL WINDOW DETECTED: %s (#%d) — hiding "
                        "content ***",
                        class_getName(object_getClass(vc)), count);
                  }
                  dispatch_async(dispatch_get_main_queue(), ^{
                    @try {
                      vc.view.hidden = YES;
                      window.alphaValue = 0.0;
                      [window resignKeyWindow];
                      [window orderOut:nil];
                    } @catch (NSException *e) {
                    }
                  });
                }
              }];
  LOG("Phase 4: Window monitor installed");
}

// =================================================================
// PHASE 5: UserDefaults Cache Tampering
// =================================================================

static void tamperCaches(void) {
  LOG("Phase 5: Tampering caches...");
  NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];

  for (NSString *key in @[
         @"appstore-license-cache", @"ls-license-cache", @"license-cache",
         @"subscription-cache"
       ]) {
    id val = [ud objectForKey:key];
    if (!val)
      continue;
    LOG("  Found cache: %@ (%s)", key, class_getName(object_getClass(val)));

    if ([val isKindOfClass:[NSDictionary class]]) {
      NSMutableDictionary *d = [(NSDictionary *)val mutableCopy];
      d[@"isValid"] = @YES;
      d[@"isActive"] = @YES;
      d[@"status"] = @"active";
      [ud setObject:d forKey:key];
      LOG("  MODIFIED %@", key);
    } else if ([val isKindOfClass:[NSData class]]) {
      NSData *data = (NSData *)val;
      LOG("  NSData (%lu bytes)", (unsigned long)data.length);
      NSError *err = nil;
      id plist = [NSPropertyListSerialization
          propertyListWithData:data
                       options:NSPropertyListMutableContainersAndLeaves
                        format:NULL
                         error:&err];
      if (plist && [plist isKindOfClass:[NSMutableDictionary class]]) {
        plist[@"isValid"] = @YES;
        plist[@"isActive"] = @YES;
        NSData *mod = [NSPropertyListSerialization
            dataWithPropertyList:plist
                          format:NSPropertyListBinaryFormat_v1_0
                         options:0
                           error:NULL];
        if (mod)
          [ud setObject:mod forKey:key];
      }
    }
  }
  [ud synchronize];
}

// =================================================================
// PHASE 6: Evidence Collection
// =================================================================

static void collectEvidence(void) {
  LOG("=== EVIDENCE COLLECTION ===");

  unsigned int count = 0;
  Class *classes = objc_copyClassList(&count);
  for (unsigned int i = 0; i < count; i++) {
    const char *n = class_getName(classes[i]);
    if (strstr(n, "AppleReceiptValidator") || strstr(n, "ReceiptValidator")) {
      ptrdiff_t off = ivarOffset(classes[i], "sharedSecret");
      if (off >= 0) {
        LOG("!!! CRITICAL: %s.sharedSecret at offset %td !!!", n, off);
      }
    }
  }

  const char *targetClasses[] = {
      kDebugProviderCls,
      kLicenseManagerCls,
      "PasteLicensingDirect.DirectLicenseProvider",
      "PasteLicensingDirect.DirectLicenseManager",
      "PasteLicensingAppStore.StoreKit2LicenseProvider",
      "PasteLicensingAppStore.StoreKit1LicenseProvider",
      "PasteLicensingAppStore.TestFlightLicenseProvider",
      NULL};
  for (int i = 0; targetClasses[i]; i++) {
    Class cls = objc_getClass(targetClasses[i]);
    if (cls)
      dumpClass(cls);
  }
  free(classes);
  LOG("=== END EVIDENCE ===");
}

// =================================================================
// PHASE 7: Periodic Re-enforcement
// =================================================================

static void periodicEnforcement(void) {
  @synchronized(g_debugProviders) {
    for (NSValue *v in g_debugProviders) {
      @try {
        id obj = [v nonretainedObjectValue];
        if (!obj)
          continue;
        Class cls = object_getClass(obj);
        if (!cls)
          continue;
        ptrdiff_t off = ivarOffset(cls, "isLicenseValid");
        if (off >= 0) {
          BOOL cur = *(BOOL *)((char *)(__bridge void *)obj + off);
          if (!cur) {
            setBoolAt(obj, off, YES);
            LOG("Re-enforced isLicenseValid=YES on %p", obj);
          }
        }
      } @catch (NSException *e) {
      }
    }
  }

  @synchronized(g_licenseManagers) {
    for (NSValue *v in g_licenseManagers) {
      @try {
        id lm = [v nonretainedObjectValue];
        if (!lm)
          continue;
        id subject = getIvarObj(lm, "activeLicenseSubject");
        if (subject) {
          char *base = (char *)(__bridge void *)subject;
          void *cv = *(void **)(base + 48);
          if (cv == NULL) {
            injectLicenseIntoSubject(subject);
          }
        }
      } @catch (NSException *e) {
      }
    }
  }

  dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC),
                 dispatch_get_main_queue(), ^{
                   periodicEnforcement();
                 });
}

// =================================================================
// PHASE 8: Onboarding Skip (v4f11 — applicationShouldHandleReopen strategy)
// =================================================================
//
// Architecture (from Ghidra analysis):
//   OnboardingPresenterImpl.onClose is only set when onboarding
//   reaches the "macos_paywall" step (via FUN_10041d034 string check).
//   It's always NULL at startup — explaining all previous failures.
//
//   AppDelegate.applicationShouldHandleReopen:hasVisibleWindows:
//   checks isInitialized, then calls FUN_10008aac0 (URL router),
//   which calls FUN_10008e24c — the "show main window" function.
//
//   FUN_10008e24c CREATES MainWindowController if it doesn't exist
//   (via FUN_100018038 + swift_allocObject with proper DI), stores
//   it in AppCoordinator+0xA8, and shows it.
//
//   Strategy: Close onboarding window, set isInitialized = true,
//   then call applicationShouldHandleReopen: to trigger the
//   MainWindowController creation path.
//
// =================================================================

static void skipOnboarding(void) {
  if (atomic_fetch_add(&g_onboardingSkipped, 1) > 0) {
    return; // Already attempted
  }

  LOG("Phase 8: Skipping onboarding (v4f11)...");
  LOG("  Strategy: close onboarding → set isInitialized → trigger "
      "applicationShouldHandleReopen");

  // ── Step 1: Get AppDelegate and AppCoordinator ──
  id appDelegate = [NSApp delegate];
  if (!appDelegate) {
    LOG("  ERROR: NSApp.delegate is nil");
    return;
  }
  LOG("  AppDelegate: %p (%s)", (__bridge void *)appDelegate,
      class_getName(object_getClass(appDelegate)));

  // AppCoordinator at AppDelegate offset 72
  char *adBase = (char *)(__bridge void *)appDelegate;
  id appCoord = *((__unsafe_unretained id *)(adBase + 72));
  LOG("  AppCoordinator: %p (%s)", (__bridge void *)appCoord,
      appCoord ? class_getName(object_getClass(appCoord)) : "nil");

  // Read current isInitialized (AppDelegate offset 80)
  BOOL curInit = *(BOOL *)(adBase + 80);
  LOG("  isInitialized (before): %d", curInit);

  // Read mainWindowController (AppCoordinator offset 168 = 0xA8)
  id mwc = nil;
  if (appCoord) {
    char *acBase = (char *)(__bridge void *)appCoord;
    mwc = *((__unsafe_unretained id *)(acBase + 168));
    LOG("  mainWindowController (before): %p", (__bridge void *)mwc);
  }

  // ── Step 2: Close onboarding window ──
  LOG("  Step 2: Closing onboarding windows...");
  int closedCount = 0;
  for (NSWindow *w in [[NSApp windows] copy]) {
    NSString *vcClass = @"";
    if (w.contentViewController) {
      vcClass = [NSString stringWithUTF8String:class_getName(object_getClass(
                                                   w.contentViewController))];
    }
    NSString *wcClass =
        [NSString stringWithUTF8String:class_getName(object_getClass(w))];

    if ([vcClass containsString:@"Onboarding"] ||
        [wcClass containsString:@"Onboarding"]) {
      LOG("    Closing onboarding window: '%@' class=%@ vc=%@", w.title,
          wcClass, vcClass);
      [w orderOut:nil]; // soft close — no delegate callbacks
      closedCount++;
    }
  }
  LOG("  Closed %d onboarding window(s)", closedCount);

  // ── Step 3: Set isInitialized = YES ──
  LOG("  Step 3: Setting isInitialized = YES on AppDelegate...");
  *(BOOL *)(adBase + 80) = YES;
  LOG("  isInitialized (after): %d", *(BOOL *)(adBase + 80));

  // ── Step 4: Trigger applicationShouldHandleReopen:hasVisibleWindows: ──
  // This is the standard macOS path when user clicks the dock icon.
  // When isInitialized == YES, it routes to FUN_10008e24c which
  // creates MainWindowController if nil and shows the main window.
  LOG("  Step 4: Triggering applicationShouldHandleReopen:...");
  dispatch_after(
      dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
      dispatch_get_main_queue(), ^{
        @try {
          BOOL result = [appDelegate applicationShouldHandleReopen:NSApp
                                                 hasVisibleWindows:NO];
          LOG("  applicationShouldHandleReopen: returned %d", result);
        } @catch (NSException *e) {
          LOG("  Exception in applicationShouldHandleReopen: %@", e.reason);
        }

        // ── Step 5: Check results after 1s ──
        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
            dispatch_get_main_queue(), ^{
              LOG("  Step 5: Checking results...");

              // Re-read mainWindowController
              id mwcAfter = nil;
              if (appCoord) {
                char *acBase2 = (char *)(__bridge void *)appCoord;
                mwcAfter = *((__unsafe_unretained id *)(acBase2 + 168));
                LOG("  mainWindowController (after): %p (%s)",
                    (__bridge void *)mwcAfter,
                    mwcAfter ? class_getName(object_getClass(mwcAfter))
                             : "nil");
              }

              // Check windows
              BOOL foundMainWindow = NO;
              for (NSWindow *w in [NSApp windows]) {
                NSString *vcClass = @"";
                if (w.contentViewController) {
                  vcClass = [NSString
                      stringWithUTF8String:class_getName(object_getClass(
                                               w.contentViewController))];
                }
                LOG("    Window: '%@' visible=%d class=%s vc=%@", w.title,
                    w.isVisible, class_getName(object_getClass(w)), vcClass);
                if (w.isVisible && ![vcClass containsString:@"Onboarding"]) {
                  foundMainWindow = YES;
                }
              }

              if (foundMainWindow || mwcAfter) {
                LOG("  *** SUCCESS: Main window created! ***");
                [NSApp activateIgnoringOtherApps:YES];
              } else {
                LOG("  Main window NOT found. Trying fallback...");

                // Fallback: Try activating the app + a second reopen call
                [NSApp activateIgnoringOtherApps:YES];

                dispatch_after(
                    dispatch_time(DISPATCH_TIME_NOW,
                                  (int64_t)(1.0 * NSEC_PER_SEC)),
                    dispatch_get_main_queue(), ^{
                      LOG("  Fallback: Second "
                          "applicationShouldHandleReopen...");
                      @try {
                        [appDelegate applicationShouldHandleReopen:NSApp
                                                 hasVisibleWindows:NO];
                      } @catch (NSException *e) {
                        LOG("  Exception: %@", e.reason);
                      }

                      // Final check after 2s
                      dispatch_after(
                          dispatch_time(DISPATCH_TIME_NOW,
                                        (int64_t)(2.0 * NSEC_PER_SEC)),
                          dispatch_get_main_queue(), ^{
                            LOG("  --- Final window state ---");
                            id mwcFinal = nil;
                            if (appCoord) {
                              char *acBase3 = (char *)(__bridge void *)appCoord;
                              mwcFinal =
                                  *((__unsafe_unretained id *)(acBase3 + 168));
                              LOG("  mainWindowController: %p",
                                  (__bridge void *)mwcFinal);
                            }
                            for (NSWindow *w in [NSApp windows]) {
                              NSViewController *wvc = w.contentViewController;
                              LOG("    '%@' visible=%d class=%s vc=%s", w.title,
                                  w.isVisible,
                                  class_getName(object_getClass(w)),
                                  wvc ? class_getName(object_getClass(wvc))
                                      : "nil");
                            }
                            LOG("  isInitialized: %d", *(BOOL *)(adBase + 80));
                          });
                    });
              }
            });
      });
}

// =================================================================
// CONSTRUCTOR
// =================================================================

__attribute__((constructor)) static void paste_bypass_init(void) {
  LOG("╔══════════════════════════════════════════════╗");
  LOG("║  Paste Paywall Bypass PoC v4f11               ║");
  LOG("║  Internal Security Assessment                ║");
  LOG("╚══════════════════════════════════════════════╝");

  g_debugProviders = [NSMutableArray new];
  g_licenseManagers = [NSMutableArray new];

  // Phase 0: Crash suppression
  installCrashSuppression();

  // Phase 0b: CKContainer swizzle
  installCKContainerSwizzle();

  // Phase 0c: Pre-set UserDefaults to mark onboarding as done
  // This runs BEFORE applicationDidFinishLaunching
  {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    // Set every plausible onboarding/migration key
    [ud setBool:YES forKey:@"migration-complete"];
    [ud setBool:YES forKey:@"onboarding-complete"];
    [ud setBool:YES forKey:@"has-completed-onboarding"];
    [ud setBool:YES forKey:@"hasCompletedOnboarding"];
    [ud setBool:YES forKey:@"onboardingCompleted"];
    [ud setBool:YES forKey:@"isOnboardingComplete"];
    [ud setBool:YES forKey:@"didFinishOnboarding"];
    [ud setBool:YES forKey:@"hasLaunchedBefore"];
    [ud setBool:YES forKey:@"hasLaunched"];
    [ud setObject:@"5.0" forKey:@"app-version"];
    [ud setObject:@"5.0" forKey:@"last-version"];
    [ud synchronize];
    LOG("Phase 0c: Pre-set onboarding UserDefaults keys");
  }

  // Phase 1: swift_allocObject interpose (DYLD_INTERPOSE — already active)
  LOG("Phase 1: swift_allocObject interpose ACTIVE (DebugLP + LicenseMgr + "
      "OnboardingPresenter + MainWC)");

  // Phase 3: Paywall UI suppression (viewDidLoad + presentation hooks)
  installPaywallSwizzles();

  // Phase 3b: Swizzle OnboardingPresenterImpl to capture instance
  {
    Class opCls = objc_getClass(kOnboardingPresenterCls);
    if (opCls) {
      // Swizzle +allocWithZone: on the metaclass to catch allocation
      // Must use class_addMethod to avoid affecting NSObject superclass
      Class opMeta = object_getClass(opCls); // metaclass
      SEL allocSel = @selector(allocWithZone:);
      Method origAllocM = class_getInstanceMethod(opMeta, allocSel);
      __block IMP origAllocIMP = method_getImplementation(origAllocM);
      IMP newAllocIMP =
          imp_implementationWithBlock(^(id self, struct _NSZone *zone) {
            id result = ((id(*)(id, SEL, struct _NSZone *))origAllocIMP)(
                self, @selector(allocWithZone:), zone);
            LOG("*** OnboardingPresenterImpl +allocWithZone: %p ***", result);
            // Retain to prevent deallocation before we can read onClose
            CFRetain((__bridge CFTypeRef)result);
            g_onboardingPresenter = result;

            // Schedule onClose read after init completes
            dispatch_after(
                dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)),
                dispatch_get_main_queue(), ^{
                  if (!g_onboardingPresenter)
                    return;
                  char *base = (char *)(__bridge void *)g_onboardingPresenter;
                  // Dump all fields
                  size_t sz = class_getInstanceSize(
                      object_getClass(g_onboardingPresenter));
                  LOG("  OP quick-read (%zu bytes):", sz);
                  for (size_t i = 0; i < sz; i += 8) {
                    void *v = *(void **)(base + i);
                    LOG("    OP+%zu: %p", i, v);
                  }
                  // Try reading onClose
                  void *fn = *(void **)(base + 16);
                  void *ctx = *(void **)(base + 24);
                  LOG("  OP quick-read onClose: fn=%p ctx=%p", fn, ctx);
                  if (fn) {
                    LOG("  *** Quick-invoking onClose! ***");
                    @try {
                      ((void (*)(void *))fn)(ctx);
                      LOG("  *** onClose invoked! ***");
                    } @catch (NSException *e) {
                      LOG("  onClose exception: %@", e.reason);
                    }
                  }
                });
            return result;
          });
      // Add class-specific override first
      BOOL added = class_addMethod(opMeta, allocSel, newAllocIMP,
                                   method_getTypeEncoding(origAllocM));
      if (added) {
        LOG("Phase 3b: Added OP +allocWithZone: override");
      } else {
        // Class already overrides it — swizzle in place
        method_setImplementation(origAllocM, newAllocIMP);
        LOG("Phase 3b: Swizzled existing OP +allocWithZone:");
      }

      // Also swizzle -init to capture after initialization
      Method initM = class_getInstanceMethod(opCls, @selector(init));
      if (initM) {
        __block IMP origInit = method_getImplementation(initM);
        IMP newInit = imp_implementationWithBlock(^(id self) {
          id result = ((id(*)(id, SEL))origInit)(self, @selector(init));
          LOG("*** OnboardingPresenterImpl.init: %p ***", result);
          g_onboardingPresenter = result;
          return result;
        });
        method_setImplementation(initM, newInit);
        LOG("Phase 3b: Swizzled OnboardingPresenterImpl.init");
      }

      // Also swizzle windowShouldClose: to see when it's called
      Method wscM =
          class_getInstanceMethod(opCls, @selector(windowShouldClose:));
      if (wscM) {
        __block IMP origWSC = method_getImplementation(wscM);
        IMP newWSC = imp_implementationWithBlock(^(id self, id window) {
          LOG("*** OnboardingPresenterImpl.windowShouldClose: ***");
          if (!g_onboardingPresenter)
            g_onboardingPresenter = self;
          BOOL result = ((BOOL(*)(id, SEL, id))origWSC)(
              self, @selector(windowShouldClose:), window);
          LOG("*** windowShouldClose: returned %d ***", result);
          return result;
        });
        method_setImplementation(wscM, newWSC);
        LOG("Phase 3b: Swizzled windowShouldClose:");
      }
    } else {
      LOG("Phase 3b: OnboardingPresenterImpl not found — will retry");
      dispatch_after(
          dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
          dispatch_get_main_queue(), ^{
            Class opCls2 = objc_getClass(kOnboardingPresenterCls);
            if (opCls2) {
              Class opMeta2 = object_getClass(opCls2);
              SEL allocSel2 = @selector(allocWithZone:);
              Method origAM2 = class_getInstanceMethod(opMeta2, allocSel2);
              __block IMP origAIMP2 = method_getImplementation(origAM2);
              IMP newAIMP2 =
                  imp_implementationWithBlock(^(id self, struct _NSZone *zone) {
                    id result = ((id(*)(id, SEL, struct _NSZone *))origAIMP2)(
                        self, @selector(allocWithZone:), zone);
                    LOG("*** OP +allocWithZone: (late): %p ***", result);
                    CFRetain((__bridge CFTypeRef)result);
                    g_onboardingPresenter = result;
                    return result;
                  });
              BOOL added2 = class_addMethod(opMeta2, allocSel2, newAIMP2,
                                            method_getTypeEncoding(origAM2));
              if (added2) {
                LOG("Phase 3b: Late-added OP +allocWithZone:");
              } else {
                method_setImplementation(origAM2, newAIMP2);
                LOG("Phase 3b: Late-swizzled OP +allocWithZone:");
              }
            } else {
              LOG("Phase 3b: OnboardingPresenterImpl still not found");
            }
          });
    }
  }

  // Phase 4: Window monitoring (detect + hide, don't close)
  installWindowMonitor();

  LOG("Constructor complete. Waiting for app launch...");
  LOG("All phases armed.");

  // Post-launch phases
  [[NSNotificationCenter defaultCenter]
      addObserverForName:NSApplicationDidFinishLaunchingNotification
                  object:nil
                   queue:[NSOperationQueue mainQueue]
              usingBlock:^(NSNotification *note) {
                LOG("=== App launched ===");

                // Phase 5: Cache tampering
                tamperCaches();

                // Phase 6: Evidence collection
                collectEvidence();

                // Phase 2b: Proactive instance creation (delayed)
                dispatch_after(
                    dispatch_time(DISPATCH_TIME_NOW, 1 * NSEC_PER_SEC),
                    dispatch_get_main_queue(), ^{
                      proactivelyCreateLicenseProvider();
                    });

                // Phase 7: Periodic enforcement
                LOG("Phase 7: Starting periodic enforcement");
                dispatch_after(
                    dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC),
                    dispatch_get_main_queue(), ^{
                      periodicEnforcement();
                    });

                // Phase 8: Skip onboarding (v4f — wait for
                // OnboardingPresenterImpl capture) Use 3s delay to ensure
                // OnboardingPresenterImpl is allocated and initialized
                dispatch_after(
                    dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC),
                    dispatch_get_main_queue(), ^{
                      skipOnboarding();
                    });

                // Status report at 2s and 10s
                for (int delay = 2; delay <= 10; delay += 8) {
                  int d = delay;
                  dispatch_after(
                      dispatch_time(DISPATCH_TIME_NOW, d * NSEC_PER_SEC),
                      dispatch_get_main_queue(), ^{
                        LOG("=== STATUS REPORT (%ds) ===", d);
                        LOG("  DebugLicenseProviders captured: %lu",
                            (unsigned long)g_debugProviders.count);
                        LOG("  LicenseManagerImpls captured:   %lu",
                            (unsigned long)g_licenseManagers.count);
                        LOG("  OnboardingPresenter captured:   %s",
                            g_onboardingPresenter ? "YES" : "NO");
                        LOG("  MainWindowController captured:  %s",
                            g_mainWindowController ? "YES" : "NO");
                        LOG("  Signal traps handled:           %d",
                            g_trapCount);
                        LOG("  Paywall viewDidLoad intercepts: %d",
                            atomic_load(&g_paywallInterceptCount));
                        LOG("  Paywall presentations blocked:  %d",
                            atomic_load(&g_presentBlockCount));
                        LOG("  Paywall windows hidden:         %d",
                            atomic_load(&g_windowBlockCount));
                        LOG("  Onboarding skip attempted:      %d",
                            atomic_load(&g_onboardingSkipped));

                        LOG("  --- Current windows ---");
                        for (NSWindow *w in [NSApp windows]) {
                          NSViewController *wvc = w.contentViewController;
                          LOG("    '%@' visible=%d class=%s vc=%s", w.title,
                              w.isVisible, class_getName(object_getClass(w)),
                              wvc ? class_getName(object_getClass(wvc))
                                  : "nil");
                        }
                        LOG("===========================");
                      });
                }
              }];
}
