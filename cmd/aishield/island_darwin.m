// Окно «островка» щита (Objective-C). Вызывается из island_darwin.go.
#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>
#import <QuartzCore/QuartzCore.h>

// «Островок» щита: прозрачная панель под значком щита в строке меню; окошко «вырастает» из значка.
// Всё видимое рисует island.html; здесь — окно, клики сквозь пустые места и мост JS ↔ Go.

extern void goIslandMessage(char *json);

@interface ASPanel : NSPanel
@end
@implementation ASPanel
- (BOOL)canBecomeKeyWindow { return NO; }   // клавиатуру у человека не отбираем
- (BOOL)canBecomeMainWindow { return NO; }
@end

@interface ASWeb : WKWebView
@end
@implementation ASWeb
- (BOOL)acceptsFirstMouse:(NSEvent *)e { return YES; } // первый клик сразу срабатывает
@end

@interface ASIsland : NSObject <WKScriptMessageHandler>
@property (strong) ASPanel *panel;
@property (strong) ASWeb *web;
@property NSRect hot;      // где сейчас островок (в координатах страницы, сверху вниз)
@property NSRect anchor;   // где значок щита (тоже в координатах страницы)
@property BOOL open;
@property NSPoint lastLook;
@property CFTimeInterval lookAt;
@end

static ASIsland *isl;
static const CGFloat IW = 420, IH = 700;

static NSScreen *mainScr(void) { return NSScreen.screens.count ? NSScreen.screens[0] : NSScreen.mainScreen; }

// Окно нашего значка в строке меню (NSStatusBarWindow): его рамка — это место значка.
static NSWindow *statusWin(void) {
	for (NSWindow *w in NSApp.windows)
		if ([NSStringFromClass(w.class) containsString:@"StatusBar"] && w.isVisible) return w;
	return nil;
}

@implementation ASIsland
// Встать под значок и сказать странице, где он. По таймеру и перед каждым показом.
- (void)place {
	NSWindow *sw = statusWin();
	NSScreen *sc = (sw && sw.screen) ? sw.screen : mainScr();
	NSRect f = sc.frame;
	CGFloat mb = NSStatusBar.systemStatusBar.thickness;
	NSRect icon = sw ? sw.frame : NSMakeRect(NSMidX(f) - 15, NSMaxY(f) - mb, 30, mb);
	CGFloat x = MIN(MAX(NSMidX(icon) - IW / 2, NSMinX(f)), NSMaxX(f) - IW);
	NSRect pf = NSMakeRect(x, NSMaxY(f) - IH, IW, IH);
	if (!NSEqualRects(pf, self.panel.frame)) [self.panel setFrame:pf display:YES];
	NSRect a = NSMakeRect(NSMinX(icon) - x, NSMaxY(f) - NSMaxY(icon), icon.size.width, icon.size.height);
	if (!NSEqualRects(a, self.anchor)) {
		self.anchor = a;
		NSString *js = [NSString stringWithFormat:@"window.S&&S.anchor({x:%d,y:%d,w:%d,h:%d,mb:%d})",
			(int)a.origin.x, (int)a.origin.y, (int)a.size.width, (int)a.size.height, (int)mb];
		[self.web evaluateJavaScript:js completionHandler:nil];
	}
}
- (void)resend { self.anchor = NSZeroRect; [self place]; }
- (void)userContentController:(WKUserContentController *)c didReceiveScriptMessage:(WKScriptMessage *)m {
	NSDictionary *d = [m.body isKindOfClass:NSDictionary.class] ? m.body : nil;
	if (!d) return;
	if ([d[@"a"] isEqual:@"hello"]) { [self resend]; return; }
	if ([d[@"a"] isEqual:@"rect"]) {
		self.hot = NSMakeRect([d[@"x"] doubleValue], [d[@"y"] doubleValue], [d[@"w"] doubleValue], [d[@"h"] doubleValue]);
		self.open = [d[@"open"] boolValue];
		[self track];
		return;
	}
	NSData *j = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
	if (!j) return;
	NSString *s = [[NSString alloc] initWithData:j encoding:NSUTF8StringEncoding];
	goIslandMessage((char *)s.UTF8String);
}
// Мышь над островком — окно ловит клики; над пустым местом — пропускает их насквозь.
- (void)track {
	NSPoint p = NSEvent.mouseLocation;
	NSRect f = self.panel.frame;
	NSPoint q = NSMakePoint(p.x - f.origin.x, f.size.height - (p.y - f.origin.y));
	BOOL inside = NSPointInRect(q, NSInsetRect(self.hot, -2, -2));
	if (self.panel.ignoresMouseEvents == inside) self.panel.ignoresMouseEvents = !inside;
	// Окошко открыто — щит следит глазами за курсором везде (WebKit без фокуса движения мыши не видит).
	CFTimeInterval now = CACurrentMediaTime();
	if (self.open && now - self.lookAt > 0.033 &&
		(fabs(q.x - self.lastLook.x) > 2 || fabs(q.y - self.lastLook.y) > 2)) {
		self.lastLook = q; self.lookAt = now;
		[self.web evaluateJavaScript:[NSString stringWithFormat:@"S.look(%d,%d)", (int)q.x, (int)q.y] completionHandler:nil];
	}
}
@end

void islandStart(const char *html) {
	NSString *page = [NSString stringWithUTF8String:html];
	dispatch_async(dispatch_get_main_queue(), ^{
		isl = [ASIsland new];
		ASPanel *p = [[ASPanel alloc] initWithContentRect:NSMakeRect(0, 0, IW, IH)
			styleMask:NSWindowStyleMaskBorderless | NSWindowStyleMaskNonactivatingPanel
			backing:NSBackingStoreBuffered defer:NO];
		p.opaque = NO;
		p.backgroundColor = NSColor.clearColor;
		p.hasShadow = NO;
		p.level = NSStatusWindowLevel + 2; // над строкой меню
		p.collectionBehavior = NSWindowCollectionBehaviorCanJoinAllSpaces | NSWindowCollectionBehaviorStationary |
			NSWindowCollectionBehaviorFullScreenAuxiliary | NSWindowCollectionBehaviorIgnoresCycle;
		p.hidesOnDeactivate = NO;
		p.ignoresMouseEvents = YES;
		p.releasedWhenClosed = NO;
		isl.panel = p;

		WKWebViewConfiguration *cfg = [WKWebViewConfiguration new];
		[cfg.userContentController addScriptMessageHandler:isl name:@"shield"];
		ASWeb *w = [[ASWeb alloc] initWithFrame:NSMakeRect(0, 0, IW, IH) configuration:cfg];
		[w setValue:@NO forKey:@"drawsBackground"];
		if (@available(macOS 12.0, *)) w.underPageBackgroundColor = NSColor.clearColor;
		w.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
		p.contentView = w;
		isl.web = w;
		[w loadHTMLString:page baseURL:nil];
		[isl place];
		[p orderFrontRegardless];

		[NSEvent addGlobalMonitorForEventsMatchingMask:NSEventMaskMouseMoved | NSEventMaskLeftMouseDragged
			handler:^(NSEvent *e) { [isl track]; }];
		[NSEvent addLocalMonitorForEventsMatchingMask:NSEventMaskMouseMoved
			handler:^NSEvent *(NSEvent *e) { [isl track]; return e; }];
		// Клик мимо открытого окошка (в другой программе) — свернуть обратно в значок.
		[NSEvent addGlobalMonitorForEventsMatchingMask:NSEventMaskLeftMouseDown | NSEventMaskRightMouseDown
			handler:^(NSEvent *e) {
				if (!isl.open) return;
				NSWindow *sw = statusWin(); // клик по самому значку — это «переключить», а не «мимо»
				if (sw && NSPointInRect(NSEvent.mouseLocation, NSInsetRect(sw.frame, -2, -2))) return;
				[isl.web evaluateJavaScript:@"S.collapse()" completionHandler:nil];
			}];
		[[NSNotificationCenter defaultCenter] addObserverForName:NSApplicationDidChangeScreenParametersNotification
			object:nil queue:nil usingBlock:^(NSNotification *n) { [isl resend]; }];
		[NSTimer scheduledTimerWithTimeInterval:0.15 repeats:YES block:^(NSTimer *t) { [isl track]; }];
		[NSTimer scheduledTimerWithTimeInterval:1.0 repeats:YES block:^(NSTimer *t) { [isl place]; }];
	});
}

void islandEval(const char *js) {
	NSString *s = [NSString stringWithUTF8String:js];
	dispatch_async(dispatch_get_main_queue(), ^{
		if (!isl.web) return;
		[isl place]; // значок мог сдвинуться — встать под него перед показом
		[isl.web evaluateJavaScript:s completionHandler:nil];
	});
}
