package main

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Cocoa
#include <stdlib.h>
#import <Cocoa/Cocoa.h>

// Простое окно с текстом (справка, журнал, «О программе») и, по желанию, кнопкой-ссылкой.
// Всё, что трогает окна, выполняется в главном потоке (там крутится цикл значка).

@interface ASLinkTarget : NSObject
@end
@implementation ASLinkTarget
- (void)open:(NSButton *)b {
	NSURL *u = [NSURL URLWithString:b.identifier];
	if (u) [[NSWorkspace sharedWorkspace] openURL:u];
}
@end

static NSMutableDictionary<NSString *, NSWindow *> *asWins;
static NSMutableDictionary<NSString *, NSTextView *> *asViews;
static NSMutableSet<NSString *> *asVisible;
static ASLinkTarget *asTarget;

static void asSetText(NSTextView *tv, NSString *text, BOOL mono, BOOL toEnd) {
	NSScrollView *sv = tv.enclosingScrollView;
	NSRect vis = sv.contentView.documentVisibleRect;
	BOOL atEnd = NSMaxY(vis) >= NSHeight(tv.frame) - 4;
	NSFont *f = mono ? [NSFont monospacedSystemFontOfSize:12 weight:NSFontWeightRegular] : [NSFont systemFontOfSize:13];
	NSMutableParagraphStyle *ps = [NSMutableParagraphStyle new];
	ps.lineSpacing = mono ? 2 : 3;
	NSDictionary *attrs = @{NSFontAttributeName: f, NSForegroundColorAttributeName: NSColor.textColor, NSParagraphStyleAttributeName: ps};
	[tv.textStorage setAttributedString:[[NSAttributedString alloc] initWithString:text attributes:attrs]];
	if (toEnd && atEnd) [tv scrollToEndOfDocument:nil];
}

void asShow(const char *cid, const char *ctitle, const char *ctext, const char *clink, const char *clinkTitle, int mono, int toEnd, int w, int h) {
	NSString *wid = [NSString stringWithUTF8String:cid];
	NSString *title = [NSString stringWithUTF8String:ctitle];
	NSString *text = [NSString stringWithUTF8String:ctext];
	NSString *link = clink[0] ? [NSString stringWithUTF8String:clink] : nil;
	NSString *linkTitle = [NSString stringWithUTF8String:clinkTitle];
	dispatch_async(dispatch_get_main_queue(), ^{
		if (!asWins) { asWins = [NSMutableDictionary new]; asViews = [NSMutableDictionary new]; asVisible = [NSMutableSet new]; asTarget = [ASLinkTarget new]; }
		NSWindow *win = asWins[wid];
		NSTextView *tv = asViews[wid];
		if (!win) {
			win = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, w, h)
				styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable | NSWindowStyleMaskMiniaturizable
				backing:NSBackingStoreBuffered defer:NO];
			win.releasedWhenClosed = NO;
			win.minSize = NSMakeSize(360, 240);
			NSView *cv = win.contentView;
			CGFloat bar = link ? 52 : 0;
			NSScrollView *sv = [[NSScrollView alloc] initWithFrame:NSMakeRect(0, bar, w, h - bar)];
			sv.hasVerticalScroller = YES;
			sv.borderType = NSNoBorder;
			sv.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
			tv = [[NSTextView alloc] initWithFrame:NSMakeRect(0, 0, w, h - bar)];
			tv.editable = NO;
			tv.selectable = YES;
			tv.richText = NO;
			tv.drawsBackground = YES;
			tv.backgroundColor = NSColor.textBackgroundColor;
			tv.textContainerInset = NSMakeSize(16, 14);
			tv.verticallyResizable = YES;
			tv.horizontallyResizable = NO;
			tv.autoresizingMask = NSViewWidthSizable;
			tv.textContainer.widthTracksTextView = YES;
			sv.documentView = tv;
			[cv addSubview:sv];
			if (link) {
				NSButton *b = [NSButton buttonWithTitle:linkTitle target:asTarget action:@selector(open:)];
				b.identifier = link;
				b.bezelStyle = NSBezelStyleRounded;
				b.keyEquivalent = @"\r";
				[b sizeToFit];
				NSRect r = b.frame;
				r.origin = NSMakePoint(w - r.size.width - 16, 12);
				b.frame = r;
				b.autoresizingMask = NSViewMinXMargin | NSViewMaxYMargin;
				[cv addSubview:b];
			}
			[[NSNotificationCenter defaultCenter] addObserverForName:NSWindowWillCloseNotification object:win queue:nil
				usingBlock:^(NSNotification *n) { [asVisible removeObject:wid]; }];
			[win center];
			asWins[wid] = win;
			asViews[wid] = tv;
		}
		win.title = title;
		asSetText(tv, text, mono, toEnd);
		if (toEnd) [tv scrollToEndOfDocument:nil]; else [tv scrollToBeginningOfDocument:nil];
		[asVisible addObject:wid];
		[NSApp activateIgnoringOtherApps:YES];
		[win makeKeyAndOrderFront:nil];
	});
}

void asUpdate(const char *cid, const char *ctext, int mono) {
	NSString *wid = [NSString stringWithUTF8String:cid];
	NSString *text = [NSString stringWithUTF8String:ctext];
	dispatch_async(dispatch_get_main_queue(), ^{
		NSTextView *tv = asViews[wid];
		if (tv && [asVisible containsObject:wid] && ![tv.string isEqualToString:text]) asSetText(tv, text, mono, mono);
	});
}

int asIsVisible(const char *cid) {
	NSString *wid = [NSString stringWithUTF8String:cid];
	__block int v = 0;
	dispatch_sync(dispatch_get_main_queue(), ^{ v = [asVisible containsObject:wid] ? 1 : 0; });
	return v;
}
*/
import "C"

import "unsafe"

func cs(s string) *C.char { return C.CString(s) }

func b2i(b bool) C.int {
	if b {
		return 1
	}
	return 0
}

// showText — открыть (или поднять) окно id с текстом. link — кнопка-ссылка внизу (пусто — без неё).
func showText(id, title, text, link, linkTitle string, mono, toEnd bool, w, h int) {
	a, b, c, d, e := cs(id), cs(title), cs(text), cs(link), cs(linkTitle)
	defer func() {
		for _, p := range []*C.char{a, b, c, d, e} {
			C.free(unsafe.Pointer(p))
		}
	}()
	C.asShow(a, b, c, d, e, b2i(mono), b2i(toEnd), C.int(w), C.int(h))
}

func updateText(id, text string, mono bool) {
	a, b := cs(id), cs(text)
	defer C.free(unsafe.Pointer(a))
	defer C.free(unsafe.Pointer(b))
	C.asUpdate(a, b, b2i(mono))
}

func isVisible(id string) bool {
	a := cs(id)
	defer C.free(unsafe.Pointer(a))
	return C.asIsVisible(a) == 1
}
