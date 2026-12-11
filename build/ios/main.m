//go:build ios
// Minimal bootstrap: delegate comes from Go archive (WailsAppDelegate)
#import <UIKit/UIKit.h>
#import <WebKit/WebKit.h>
#import <objc/runtime.h>
#include <stdio.h>

// Wails v3.1.0 normally insets WKWebView to safeAreaInsets. This app already
// handles iOS safe areas in CSS (viewport-fit=cover + env(safe-area-inset-*)),
// so keep the web view edge-to-edge and reserve space only for a native tab bar.
static IMP cfbestip_original_view_did_layout_subviews = NULL;

static void cfbestip_edge_to_edge_view_did_layout_subviews(UIViewController *controller, SEL selector) {
    if (cfbestip_original_view_did_layout_subviews != NULL) {
        ((void (*)(UIViewController *, SEL))cfbestip_original_view_did_layout_subviews)(controller, selector);
    }

    UIView *rootView = controller.view;
    if (rootView == nil) return;

    WKWebView *webView = nil;
    for (UIView *subview in rootView.subviews) {
        if ([subview isKindOfClass:[WKWebView class]]) {
            webView = (WKWebView *)subview;
            break;
        }
    }
    if (webView == nil) return;

    CGFloat tabBarHeight = 0;
    UITabBar *tabBar = nil;
    @try {
        id candidate = [controller valueForKey:@"tabBar"];
        if ([candidate isKindOfClass:[UITabBar class]]) {
            tabBar = (UITabBar *)candidate;
        }
    } @catch (__unused NSException *exception) {
        tabBar = nil;
    }

    CGRect bounds = rootView.bounds;
    if (tabBar != nil && !tabBar.hidden) {
        CGSize size = [tabBar sizeThatFits:CGSizeMake(CGRectGetWidth(bounds), CGFLOAT_MAX)];
        tabBarHeight = size.height;
        UIEdgeInsets safe = rootView.safeAreaInsets;
        tabBar.frame = CGRectMake(0, CGRectGetHeight(bounds) - safe.bottom - tabBarHeight,
                                  CGRectGetWidth(bounds), tabBarHeight);
    }

    // Do not subtract the top/bottom safe areas here. CSS env() now receives
    // the real insets and keeps interactive content clear of system gestures.
    webView.frame = UIEdgeInsetsInsetRect(bounds, UIEdgeInsetsMake(0, 0, tabBarHeight, 0));
}

static void cfbestip_install_edge_to_edge_webview(void) {
    Class controllerClass = objc_getClass("WailsViewController");
    if (controllerClass == Nil) {
        fprintf(stderr, "[CloudflareBestIP] WailsViewController not found; iOS edge-to-edge layout was not installed\n");
        return;
    }

    SEL selector = sel_registerName("viewDidLayoutSubviews");
    Method method = class_getInstanceMethod(controllerClass, selector);
    if (method == NULL) {
        fprintf(stderr, "[CloudflareBestIP] WailsViewController layout method not found\n");
        return;
    }

    IMP current = method_getImplementation(method);
    if (current == (IMP)cfbestip_edge_to_edge_view_did_layout_subviews) return;
    cfbestip_original_view_did_layout_subviews = current;
    method_setImplementation(method, (IMP)cfbestip_edge_to_edge_view_did_layout_subviews);
    fprintf(stderr, "[CloudflareBestIP] iOS WKWebView edge-to-edge layout enabled\n");
}

int main(int argc, char * argv[]) {
    @autoreleasepool {
        // Wails has already registered its Objective-C classes by the time main()
        // runs. Install the edge-to-edge hook before UIKit creates the controller.
        cfbestip_install_edge_to_edge_webview();

        // Disable buffering so stdout/stderr from Go log.Printf flush immediately
        setvbuf(stdout, NULL, _IONBF, 0);
        setvbuf(stderr, NULL, _IONBF, 0);

        // Call UIApplicationMain IMMEDIATELY and start NOTHING else here. Do not
        // start the Go runtime yet: starting it concurrently with UIApplicationMain
        // intermittently corrupts the FrontBoard launch handshake on a physical
        // device, so the app delegate's didFinishLaunchingWithOptions never fires
        // (blank cold launch / 0x8BADF00D). Instead, the WailsAppDelegate (provided
        // by the Go archive) starts the Go runtime itself from
        // didFinishLaunchingWithOptions — i.e. only AFTER UIKit has delivered the
        // launch — so the runtime never races the launch handshake.
        return UIApplicationMain(argc, argv, nil, @"WailsAppDelegate");
    }
}
