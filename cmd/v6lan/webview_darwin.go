//go:build darwin

package main

/*
#cgo darwin CFLAGS: -x objective-c
#cgo darwin LDFLAGS: -framework Cocoa -framework WebKit
#include <stdio.h>
#include <dispatch/dispatch.h>
#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>

static NSWindow *gWindow = nil;
static WKWebView *gWeb = nil;

@interface V6Host : NSObject <NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKScriptMessageHandler>
@end

static void v6ApplyTheme(BOOL dark) {
	if (gWindow == nil) {
		return;
	}
	NSAppearance *appearance = [NSAppearance appearanceNamed:(dark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua)];
	[gWindow setAppearance:appearance];
	if (gWeb != nil) {
		[gWeb setAppearance:appearance];
		CGFloat r = dark ? (0x0E / 255.0) : (0xF3 / 255.0);
		CGFloat g = dark ? (0x0F / 255.0) : (0xF4 / 255.0);
		CGFloat b = dark ? (0x11 / 255.0) : (0xF6 / 255.0);
		[gWeb setUnderPageBackgroundColor:[NSColor colorWithCalibratedRed:r green:g blue:b alpha:1]];
	}
	fprintf(stderr, "v6lan: theme %s\n", dark ? "dark" : "light");
	fflush(stderr);
}

@implementation V6Host
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
	(void)sender;
	return YES;
}
- (void)userContentController:(WKUserContentController *)userContentController didReceiveScriptMessage:(WKScriptMessage *)message {
	(void)userContentController;
	if (![message.name isEqualToString:@"v6theme"]) {
		return;
	}
	BOOL dark = YES;
	if ([message.body isKindOfClass:[NSNumber class]]) {
		dark = [(NSNumber *)message.body boolValue];
	}
	v6ApplyTheme(dark);
}
- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation {
	(void)webView;
	(void)navigation;
	fprintf(stderr, "v6lan: webview loaded\n");
	fflush(stderr);
}
- (void)webView:(WKWebView *)webView didFailProvisionalNavigation:(WKNavigation *)navigation withError:(NSError *)error {
	(void)webView;
	(void)navigation;
	fprintf(stderr, "v6lan: webview failed: %s\n", error.localizedDescription.UTF8String);
	fflush(stderr);
}
- (void)webView:(WKWebView *)webView didFailNavigation:(WKNavigation *)navigation withError:(NSError *)error {
	(void)webView;
	(void)navigation;
	fprintf(stderr, "v6lan: webview failed: %s\n", error.localizedDescription.UTF8String);
	fflush(stderr);
}
@end

static V6Host *gHost = nil;

static void v6ConfigureApp(void) {
	[NSApplication sharedApplication];
	[NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
	if (gHost == nil) {
		gHost = [V6Host new];
		[NSApp setDelegate:gHost];
	}
}

void v6RunWebView(const char *title, const char *urlC) {
	@autoreleasepool {
		v6ConfigureApp();
		NSRect frame = NSMakeRect(0, 0, 1220, 800);
		gWindow = [[NSWindow alloc] initWithContentRect:frame
			styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable)
			backing:NSBackingStoreBuffered
			defer:NO];
		[gWindow setTitle:[NSString stringWithUTF8String:title]];
		[gWindow setMinSize:NSMakeSize(960, 640)];
		[gWindow setReleasedWhenClosed:NO];
		[gWindow setDelegate:gHost];

		WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
		WKUserContentController *content = [[WKUserContentController alloc] init];
		[content addScriptMessageHandler:gHost name:@"v6theme"];
		NSString *bridge = @"window.v6WinSetTheme=function(dark){try{window.webkit.messageHandlers.v6theme.postMessage(dark?1:0);}catch(e){}};";
		WKUserScript *script = [[WKUserScript alloc] initWithSource:bridge injectionTime:WKUserScriptInjectionTimeAtDocumentStart forMainFrameOnly:YES];
		[content addUserScript:script];
		[cfg setUserContentController:content];
		gWeb = [[WKWebView alloc] initWithFrame:frame configuration:cfg];
		[gWeb setNavigationDelegate:gHost];
		[gWindow setContentView:gWeb];
		v6ApplyTheme(YES);

		NSURL *url = [NSURL URLWithString:[NSString stringWithUTF8String:urlC]];
		if (url != nil) {
			[gWeb loadRequest:[NSURLRequest requestWithURL:url]];
		}
		[gWindow center];
		[gWindow makeKeyAndOrderFront:nil];
		[NSApp activateIgnoringOtherApps:YES];
		[NSApp run];
	}
}

void v6StopApp(void) {
	dispatch_async(dispatch_get_main_queue(), ^{
		if (NSApp == nil) {
			return;
		}
		[NSApp terminate:nil];
	});
}

void v6FocusApp(void) {
	dispatch_async(dispatch_get_main_queue(), ^{
		if (gWindow == nil) {
			return;
		}
		[NSApp activateIgnoringOtherApps:YES];
		[gWindow makeKeyAndOrderFront:nil];
	});
}
*/
import "C"
import (
	"runtime"
	"unsafe"
)

func init() {
	// AppKit creates windows only on the process's original thread.
	// Locking it here, before main migrates, keeps that thread for the window.
	runtime.LockOSThread()
}

func runNativeWindow(url string, done <-chan struct{}) {
	if done != nil {
		go func() {
			<-done
			C.v6StopApp()
		}()
	}
	title := C.CString("v6_4Each")
	raw := C.CString(url)
	defer C.free(unsafe.Pointer(title))
	defer C.free(unsafe.Pointer(raw))
	C.v6RunWebView(title, raw)
}

func focusNativeWindow() {
	C.v6FocusApp()
}

func stopNativeWindow() {
	C.v6StopApp()
}
