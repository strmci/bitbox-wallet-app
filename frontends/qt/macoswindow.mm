// SPDX-License-Identifier: Apache-2.0

#include "macoswindow.h"

#include <AppKit/AppKit.h>
#include <QEvent>
#include <QTimer>
#include <QWebEnginePage>
#include <QWebEngineScript>
#include <QWebEngineScriptCollection>
#include <QWebEngineView>
#include <QtMath>

@interface BitBoxTitlebarView : NSView
@end

@implementation BitBoxTitlebarView
- (BOOL)acceptsFirstMouse:(NSEvent*)event {
    return YES;
}

- (void)mouseDown:(NSEvent*)event {
    if (event.clickCount != 2) {
        [self.window performWindowDragWithEvent:event];
    }
}

- (void)mouseUp:(NSEvent*)event {
    if (event.clickCount != 2) {
        return;
    }
    NSString* action = [NSUserDefaults.standardUserDefaults stringForKey:@"AppleActionOnDoubleClick"];
    SEL fillAction = NSSelectorFromString(@"_zoomFill:");
    if ([action isEqualToString:@"Fill"] && [self.window respondsToSelector:fillAction]) {
        // AppKit has no public Fill API.
        [self.window performSelector:fillAction withObject:nil];
    } else if (!action || [action isEqualToString:@"Maximize"] || [action isEqualToString:@"Fill"]) {
        [self.window performZoom:self];
    } else if ([action isEqualToString:@"Minimize"]) {
        [self.window performMiniaturize:self];
    }
}
@end

namespace {

QString preferredRootFontSize() {
    @autoreleasepool {
        // macOS stores Accessibility > Display > Text size as an undocumented category.
        // Observed categories and point sizes: https://stackoverflow.com/a/79080498
        CFStringRef domain = CFSTR("com.apple.universalaccess");
        CFPreferencesAppSynchronize(domain);
        NSDictionary* categories = CFBridgingRelease(
            CFPreferencesCopyAppValue(CFSTR("FontSizeCategory"), domain));
        NSString* category = [categories isKindOfClass:NSDictionary.class] ? categories[@"global"] : nil;
        if (![category isKindOfClass:NSString.class]) {
            return {};
        }
        NSDictionary* points = @{
            @"XXXS": @9, @"XXS": @10, @"XS": @11, @"S": @12, @"M": @13,
            @"L": @14, @"XL": @15, @"XXL": @16, @"XXXL": @17,
            @"AX1": @20, @"AX2": @24, @"AX3": @29, @"AX4": @35, @"AX5": @42,
        };
        NSNumber* size = points[category];
        if (!size) {
            // DEFAULT and unknown categories use the stylesheet's 62.5%.
            return {};
        }
        // Center the scale between S (12pt) and M (13pt). Limit rem-based layout growth
        // once the default text reaches its 28px cap (16px × 1.75).
        const double scale = qMin(size.doubleValue / 12.5, 1.75);
        return QString::number(62.5 * scale) + "%";
    }
}

class MacOSWindow : public QObject {
public:
    explicit MacOSWindow(QWebEngineView* view) : QObject(view), view(view) {
        view->setAttribute(Qt::WA_ContentsMarginsRespectsSafeArea, false);
        @autoreleasepool {
            NSWindow* window = nativeView().window;
            window.styleMask |= NSWindowStyleMaskFullSizeContentView;
            window.titlebarAppearsTransparent = YES;
            window.titleVisibility = NSWindowTitleHidden;
            if (@available(macOS 11.0, *)) {
                window.titlebarSeparatorStyle = NSTitlebarSeparatorStyleNone;
            }
            dragArea = [[BitBoxTitlebarView alloc] initWithFrame:NSZeroRect];
            [window.contentView.superview addSubview:dragArea
                positioned:NSWindowAbove relativeTo:window.contentView];
            resizeObserver = [NSNotificationCenter.defaultCenter
                addObserverForName:NSWindowDidResizeNotification object:window queue:nil
                usingBlock:^(NSNotification*) { updateInsets(); }];
        }
        view->installEventFilter(this);
        styleScript.setName("macos-window-style");
        styleScript.setInjectionPoint(QWebEngineScript::DocumentReady);
        styleScript.setWorldId(QWebEngineScript::ApplicationWorld);
        styleScript.setRunsOnSubFrames(false);
        updateInsets();
    }

    ~MacOSWindow() override {
        [NSNotificationCenter.defaultCenter removeObserver:resizeObserver];
        [dragArea removeFromSuperview];
        [dragArea release];
    }

protected:
    bool eventFilter(QObject* object, QEvent* event) override {
        if (event->type() == QEvent::WindowStateChange) {
            // Safe-area insets settle after the window event.
            QTimer::singleShot(0, this, [this]() { updateInsets(); });
        } else if (event->type() == QEvent::WindowActivate) {
            const QString fontSize = preferredRootFontSize();
            if (fontSize != rootFontSize) {
                rootFontSize = fontSize;
                updateWindowStyle();
            }
        }
        return QObject::eventFilter(object, event);
    }

private:
    NSView* nativeView() const {
        return reinterpret_cast<NSView*>(view->winId());
    }

    void updateInsets() {
        @autoreleasepool {
            NSView* contentView = nativeView();
            NSWindow* window = contentView.window;
            NSView* frameView = window.contentView.superview;
            [frameView layoutSubtreeIfNeeded];
            int height = qCeil(contentView.safeAreaInsets.top);
            if (height > 0 && !(window.styleMask & NSWindowStyleMaskFullScreen)) {
                NSButton* closeButton = [window standardWindowButton:NSWindowCloseButton];
                const CGFloat padding = 20.0;
                NSView* titlebarContainer = closeButton.superview.superview;
                NSRect titlebarFrame = titlebarContainer.frame;
                const CGFloat extraHeight = qMax(0.0, padding + NSHeight(closeButton.frame) - NSHeight(titlebarFrame));
                if (!frameView.isFlipped) {
                    titlebarFrame.origin.y -= extraHeight;
                }
                titlebarFrame.size.height += extraHeight;
                titlebarContainer.frame = titlebarFrame;
                height = qMax(height, qCeil(NSHeight(titlebarFrame)));
                const NSRect closeFrame = [frameView convertRect:closeButton.bounds fromView:closeButton];
                const CGFloat offsetX = padding - NSMinX(closeFrame);
                const CGFloat offsetY = frameView.isFlipped ? padding - NSMinY(closeFrame)
                    : NSMaxY(frameView.bounds) - padding - NSMaxY(closeFrame);
                for (NSWindowButton type : {NSWindowCloseButton, NSWindowMiniaturizeButton, NSWindowZoomButton}) {
                    NSButton* button = [window standardWindowButton:type];
                    NSRect frame = [frameView convertRect:button.bounds fromView:button];
                    frame.origin.x += offsetX;
                    frame.origin.y += offsetY;
                    button.frame = [button.superview convertRect:frame fromView:frameView];
                }
            }
            NSButton* zoomButton = [window standardWindowButton:NSWindowZoomButton];
            const CGFloat left = NSMaxX([frameView convertRect:zoomButton.bounds fromView:zoomButton]) + 8;
            const NSRect bounds = contentView.bounds;
            NSRect rect = [frameView convertRect:NSMakeRect(
                NSMinX(bounds), contentView.isFlipped ? NSMinY(bounds) : NSMaxY(bounds) - height,
                NSWidth(bounds), height) fromView:contentView];
            rect.size.width -= left - rect.origin.x;
            rect.origin.x = left;
            dragArea.frame = rect;
            dragArea.hidden = height == 0;
            if (height == titlebarHeight) {
                return;
            }
            titlebarHeight = height;
            updateWindowStyle();
        }
    }

    void updateWindowStyle() {
        const QString source = QString(
            "if (document.documentElement) {"
            "document.documentElement.style.setProperty('--window-titlebar-height', '%1px');"
            "document.documentElement.style.fontSize = '%2';"
            "}"
        ).arg(titlebarHeight).arg(rootFontSize);

        QWebEngineScriptCollection& scripts = view->page()->scripts();
        scripts.remove(styleScript);
        styleScript.setSourceCode(source);
        scripts.insert(styleScript);
        view->page()->runJavaScript(source, QWebEngineScript::ApplicationWorld);
    }

    QWebEngineView* view;
    NSView* dragArea;
    id resizeObserver;
    QWebEngineScript styleScript;
    QString rootFontSize = preferredRootFontSize();
    int titlebarHeight = -1;
};

}

void setupMacOSWindow(QWebEngineView* view) {
    new MacOSWindow(view);
}
