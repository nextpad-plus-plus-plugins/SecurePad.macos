// SecurePad — macOS port
// Original Windows plugin: "SecurePad" v2.4 by Dominic Tobias (MIT, © 2025).
// https://github.com/dominictobias/securepad  (www.dominictobias.com)
//
// Encrypts / decrypts the current document, or the current selection, IN PLACE
// using a user-supplied key (password). Five menu commands, exactly mirroring
// the Windows plugin:
//
//   • Encrypt Document        — encrypt the whole document
//   • Decrypt Document        — decrypt the whole document
//   • Encrypt Selected Text   — encrypt the current selection
//   • Decrypt Selected Text   — decrypt the current selection
//   • About SecurePad         — info dialog
//
// ── Cipher scheme (reproduced byte-for-byte from the Windows plugin) ─────────
// The Windows plugin uses the Blowfish block cipher (Bruce Schneier's reference
// implementation, blowfish.cpp) in ECB mode, with NO key-derivation function:
// the key bytes are the raw password (narrow/ANSI, clamped to 1..56 bytes) fed
// directly to Blowfish's own key schedule. There is no salt and no IV (ECB).
//
//   Encrypt:  plaintext = <document/selection text> + '\0', then zero-padded up
//             to a multiple of 8 bytes (Blowfish's block size). The padded
//             plaintext is Blowfish-ECB encrypted, then the ciphertext bytes are
//             rendered as an UPPERCASE hex string (2 chars/byte). That hex string
//             replaces the text in the editor. There is no magic/header.
//   Decrypt:  the hex string is decoded back to raw ciphertext bytes, Blowfish-
//             ECB decrypted, and the result (which is the original text followed
//             by a NUL and zero padding) is written back; the NUL terminates it,
//             so the original text is restored.
//
//   Container = uppercaseHex( BlowfishECB( text + NUL, zero-padded to %8 ) )
//
// ── Crypto engine on macOS ───────────────────────────────────────────────────
// We use Apple's CommonCrypto Blowfish (kCCAlgorithmBlowfish + kCCOptionECBMode)
// as the engine. Its ECB output was verified byte-for-byte identical to the
// Windows plugin (and to the Eric Young Blowfish test vectors) — so text
// encrypted on Windows decrypts here, and vice-versa.
//
// ONE caveat handled for full Windows compatibility: CommonCrypto rejects keys
// shorter than 8 bytes (kCCKeySizeMinBlowfish == 8), whereas the Windows plugin
// allows keys of 1..7 bytes too. For keys in that 1..7 byte range we fall back
// to the bundled portable copy of the SAME Schneier Blowfish class (blowfish_
// compat.*, lifted verbatim from the Windows source), which produces identical
// output. Thus the entire Windows key range (1..56 bytes) round-trips and stays
// cross-platform compatible.
//
// ── Platform mapping ─────────────────────────────────────────────────────────
//   ::SendMessage(...)               → nppData._sendMessage(...)
//   Win32 DIALOG (IDD_DLGKEY, two    → programmatic AppKit NSPanel, modal, two
//     ES_PASSWORD edits + verify)         NSSecureTextField (key + verify)
//   MessageBox                       → NSAlert
//   VirtualAlloc / wincrypt          → std::vector<uint8_t> + CommonCrypto
//
// HARD: no host changes. Only the current Scintilla buffer is touched, inside a
// single SCI_BEGINUNDOACTION/ENDUNDOACTION group so the editor's own Undo works.

#include "NppPluginInterfaceMac.h"
#include "Scintilla.h"
#include "blowfish_compat.h"

#import <Cocoa/Cocoa.h>
#import <CommonCrypto/CommonCrypto.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

// ── plugin-wide state ────────────────────────────────────────────────────────
static const char *PLUGIN_NAME = "SecurePad";
static const int   nbFunc      = 5;

// Match the Windows limits (PluginDefinition.h: MAX_CRYPT_KEY=56, MIN_CRYPT_KEY=1).
static const size_t MAX_CRYPT_KEY = 56;
static const size_t MIN_CRYPT_KEY = 1;

NppData  nppData;          // global so the SendMessage() compat macro resolves
FuncItem funcItem[nbFunc];

enum class CryptAction { Encrypt, Decrypt };

// ── platform helpers ─────────────────────────────────────────────────────────
static NppHandle currentScintilla() {
    int which = 0;
    nppData._sendMessage(nppData._nppHandle, NPPM_GETCURRENTSCINTILLA, 0, (intptr_t)&which);
    return (which == 0) ? nppData._scintillaMainHandle : nppData._scintillaSecondHandle;
}

static intptr_t sci(NppHandle h, uint32_t msg, uintptr_t w = 0, intptr_t l = 0) {
    return nppData._sendMessage(h, msg, w, l);
}

static void showAlert(const char *title, const char *msg, NSAlertStyle style) {
    @autoreleasepool {
        NSAlert *alert = [[NSAlert alloc] init];
        alert.alertStyle = style;
        alert.messageText = title ? [NSString stringWithUTF8String:title] : @"";
        alert.informativeText = msg ? [NSString stringWithUTF8String:msg] : @"";
        [alert addButtonWithTitle:@"OK"];
        [alert runModal];
    }
}

// ── core Blowfish-ECB in/out (CommonCrypto for keys >= 8B; portable Schneier
//    class for 1..7B — both byte-identical to the Windows plugin) ─────────────
//
// Encrypts/decrypts `in` (length n, which is always a non-zero multiple of 8)
// into `out` (same length). Returns true on success.
static bool blowfishECB(const uint8_t *key, size_t keyLen,
                        const uint8_t *in, uint8_t *out, size_t n,
                        CryptAction action) {
    if (keyLen == 0 || n == 0 || (n % 8) != 0) return false;
    if (keyLen > MAX_CRYPT_KEY) keyLen = MAX_CRYPT_KEY;   // mirror CBlowFish clamp

    if (keyLen >= kCCKeySizeMinBlowfish) {
        // Primary path: Apple CommonCrypto. ECB, no padding (caller pre-pads to %8).
        size_t moved = 0;
        CCCryptorStatus s = CCCrypt(
            action == CryptAction::Encrypt ? kCCEncrypt : kCCDecrypt,
            kCCAlgorithmBlowfish, kCCOptionECBMode,
            key, keyLen,
            NULL,                 // IV unused in ECB
            in, n,
            out, n, &moved);
        return (s == kCCSuccess && moved == n);
    }

    // Fallback for 1..7 byte keys: the same Schneier Blowfish the Windows plugin
    // ships. Identical ciphertext; preserves full Windows key-range compatibility.
    CBlowFish bf(const_cast<uint8_t *>(key), keyLen);
    if (action == CryptAction::Encrypt) bf.Encrypt(in, out, n, CBlowFish::ECB);
    else                                bf.Decrypt(in, out, n, CBlowFish::ECB);
    return true;
}

// Uppercase hex encode (matches the Windows CharStr2HexStr: 2 hex chars/byte).
static std::string toHexUpper(const uint8_t *buf, size_t n) {
    static const char *H = "0123456789ABCDEF";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s.push_back(H[buf[i] >> 4]);
        s.push_back(H[buf[i] & 0x0F]);
    }
    return s;
}

// Decode hex (matches the Windows Hex2Char: case-insensitive on A-F, stops a
// nibble on any non-hex char — mirroring the original's tolerant behaviour).
static std::vector<uint8_t> fromHex(const std::string &hex) {
    auto nib = [](char c, bool &ok) -> int {
        if (c >= '0' && c <= '9') { ok = true; return c - '0'; }
        if (c >= 'A' && c <= 'F') { ok = true; return c - 'A' + 10; }
        if (c >= 'a' && c <= 'f') { ok = true; return c - 'a' + 10; }
        ok = false; return 0;
    };
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i + 1 < hex.size() || i + 1 == hex.size(); i += 2) {
        if (i + 1 >= hex.size()) break;
        bool okHi = false, okLo = false;
        int hi = nib(hex[i], okHi);
        int lo = nib(hex[i + 1], okLo);
        if (!okHi) break;                 // original breaks out of Hex2Char on bad hi
        uint8_t b = (uint8_t)((hi << 4) + (okLo ? lo : 0));
        out.push_back(b);
        if (!okLo) break;
    }
    return out;
}

// Transform a plaintext/ciphertext string per the Windows container format.
// On Encrypt: input is arbitrary text → output is the uppercase-hex container.
// On Decrypt: input is the hex container → output is the recovered text.
// `ok` reports decrypt failures (e.g. the text isn't a valid container).
static std::string cryptTransform(const std::string &input,
                                  const uint8_t *key, size_t keyLen,
                                  CryptAction action, bool &ok) {
    ok = true;
    if (action == CryptAction::Encrypt) {
        // Build plaintext = text + NUL, zero-padded up to a multiple of 8
        // (faithful to the Windows path: textLength = len+1 then round up to %8).
        size_t plen = input.size() + 1;            // +1 for the NUL terminator
        while (plen % 8 != 0) ++plen;
        std::vector<uint8_t> pt(plen, 0);
        memcpy(pt.data(), input.data(), input.size());  // remainder stays 0x00

        std::vector<uint8_t> ct(plen, 0);
        if (!blowfishECB(key, keyLen, pt.data(), ct.data(), plen, CryptAction::Encrypt)) {
            ok = false;
            return std::string();
        }
        return toHexUpper(ct.data(), plen);             // the uppercase-hex container
    }

    // Decrypt: hex-decode → Blowfish-decrypt → read up to first NUL.
    std::vector<uint8_t> raw = fromHex(input);
    // Drop any trailing partial block (container is always a whole number of
    // 8-byte blocks; stray whitespace/newlines reduce to nothing here).
    raw.resize((raw.size() / 8) * 8);
    if (raw.empty()) {
        ok = false;                                     // not a valid container
        return std::string();
    }
    std::vector<uint8_t> dec(raw.size(), 0);
    if (!blowfishECB(key, keyLen, raw.data(), dec.data(), raw.size(), CryptAction::Decrypt)) {
        ok = false;
        return std::string();
    }
    // Result is text + NUL + zero padding → take up to the first NUL.
    size_t end = 0;
    while (end < dec.size() && dec[end] != 0) ++end;
    return std::string(reinterpret_cast<char *>(dec.data()), end);
}

// ── password dialog (programmatic AppKit, modal) ─────────────────────────────
// Mirrors the Win32 IDD_DLGKEY: two ES_PASSWORD fields ("enter" + "verify"),
// OK/Cancel, with the same validation (both filled, must match, length within
// MIN..MAX). Returns the key bytes via outKey; returns NO if the user cancelled.
@interface SPKeyDialog : NSObject <NSWindowDelegate, NSTextFieldDelegate>
@property(nonatomic, strong) NSWindow         *window;
@property(nonatomic, strong) NSSecureTextField *field1;
@property(nonatomic, strong) NSSecureTextField *field2;
@property(nonatomic, assign) BOOL               accepted;
@end

@implementation SPKeyDialog

- (NSTextField *)label:(NSString *)s frame:(NSRect)f to:(NSView *)v {
    NSTextField *t = [NSTextField labelWithString:s];
    t.frame = f;
    [v addSubview:t];
    return t;
}

- (void)build {
    const CGFloat W = 380, H = 200;
    _window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, W, H)
                                          styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable)
                                            backing:NSBackingStoreBuffered
                                              defer:NO];
    _window.title = @"Enter Crypt Key";
    _window.delegate = self;
    _window.releasedWhenClosed = NO;
    NSView *root = _window.contentView;

    // Group caption (matches the GROUPBOX text in the .rc).
    NSTextField *cap = [self label:@"Please enter the crypt key to encrypt/decrypt the text:"
                            frame:NSMakeRect(20, H - 40, W - 40, 18) to:root];
    cap.font = [NSFont systemFontOfSize:12];

    [self label:@"Key:" frame:NSMakeRect(20, H - 78, 110, 18) to:root];
    _field1 = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(135, H - 80, W - 155, 24)];
    _field1.delegate = self;
    [root addSubview:_field1];

    [self label:@"Verify (re-enter):" frame:NSMakeRect(20, H - 116, 110, 18) to:root];
    _field2 = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(135, H - 118, W - 155, 24)];
    _field2.delegate = self;
    [root addSubview:_field2];

    NSButton *ok = [NSButton buttonWithTitle:@"OK" target:self action:@selector(ok:)];
    ok.frame = NSMakeRect(W - 190, 20, 80, 30);
    ok.keyEquivalent = @"\r";                 // Enter = default
    [root addSubview:ok];

    NSButton *cancel = [NSButton buttonWithTitle:@"Cancel" target:self action:@selector(cancel:)];
    cancel.frame = NSMakeRect(W - 100, 20, 80, 30);
    cancel.keyEquivalent = @"\033";           // Esc = cancel
    [root addSubview:cancel];

    [_window setInitialFirstResponder:_field1];
}

- (void)ok:(id)sender {
    // Commit any in-progress field edit, then validate (mirrors DlgProcCryptKey).
    [self.window makeFirstResponder:nil];
    std::string k1 = _field1.stringValue ? _field1.stringValue.UTF8String : "";
    std::string k2 = _field2.stringValue ? _field2.stringValue.UTF8String : "";

    if (k1.empty() || k2.empty()) {
        showAlert("Please try again", "Both fields must be filled in!", NSAlertStyleWarning);
        return;
    }
    if (k1 != k2) {
        showAlert("Please try again", "The keys did not match!", NSAlertStyleWarning);
        return;
    }
    if (k1.size() < MIN_CRYPT_KEY) {
        showAlert("Please try again", "The key was too short!", NSAlertStyleWarning);
        return;
    }
    if (k1.size() > MAX_CRYPT_KEY) {
        char buf[128];
        snprintf(buf, sizeof(buf), "The key was too long! (key=%zu, max=%zu)", k1.size(), MAX_CRYPT_KEY);
        showAlert("Please try again", buf, NSAlertStyleWarning);
        return;
    }
    self.accepted = YES;
    [NSApp stopModal];
}

- (void)cancel:(id)sender                      { self.accepted = NO; [NSApp stopModal]; }
- (void)windowWillClose:(NSNotification *)n    { if (!self.accepted) { self.accepted = NO; [NSApp stopModal]; } }

// Returns YES + fills outKey if the user accepted a valid key; NO on cancel.
- (BOOL)runForKey:(std::string &)outKey {
    [self build];
    [self.window center];
    self.accepted = NO;
    [NSApp runModalForWindow:self.window];
    [self.window orderOut:nil];
    if (self.accepted) {
        outKey = self.field1.stringValue ? self.field1.stringValue.UTF8String : "";
        if (outKey.size() > MAX_CRYPT_KEY) outKey.resize(MAX_CRYPT_KEY);
        return YES;
    }
    return NO;
}
@end

// Prompt for the key; returns false if the user cancelled.
static bool promptForKey(std::string &outKey) {
    __block bool got = false;
    @autoreleasepool {
        SPKeyDialog *dlg = [[SPKeyDialog alloc] init];
        got = [dlg runForKey:outKey];
    }
    return got;
}

// ── commands ─────────────────────────────────────────────────────────────────
static void cryptDoc(CryptAction action) {
    @autoreleasepool {
        std::string key;
        if (!promptForKey(key)) return;                 // cancelled

        NppHandle h = currentScintilla();
        intptr_t textLength = sci(h, SCI_GETTEXTLENGTH); // excludes the NUL
        if (textLength <= 0) {
            showAlert("Error", "The document is empty!", NSAlertStyleWarning);
            return;
        }

        std::string text((size_t)textLength, '\0');
        sci(h, SCI_GETTEXT, (uintptr_t)(textLength + 1), (intptr_t)&text[0]);

        bool ok = false;
        std::string result = cryptTransform(text, (const uint8_t *)key.data(), key.size(), action, ok);
        if (!ok) {
            showAlert("Error",
                      action == CryptAction::Decrypt
                          ? "Could not decrypt the document. The text is not valid SecurePad "
                            "ciphertext, or the key is wrong."
                          : "Encryption failed.",
                      NSAlertStyleCritical);
            return;
        }

        sci(h, SCI_BEGINUNDOACTION);
        sci(h, SCI_SETTEXT, 0, (intptr_t)result.c_str());
        sci(h, SCI_ENDUNDOACTION);
    }
}

static void cryptSelection(CryptAction action) {
    @autoreleasepool {
        std::string key;
        if (!promptForKey(key)) return;                 // cancelled

        NppHandle h = currentScintilla();
        intptr_t selStart = sci(h, SCI_GETSELECTIONSTART);
        intptr_t selEnd   = sci(h, SCI_GETSELECTIONEND);
        if (selEnd == 0 || (selEnd - selStart) == 0) {
            showAlert("Error", "No text was selected!", NSAlertStyleWarning);
            return;
        }

        // SCI_GETSELTEXT writes the selected text (NUL-terminated) into the buffer.
        intptr_t selLen = selEnd - selStart;
        std::string sel((size_t)selLen, '\0');
        sci(h, SCI_GETSELTEXT, 0, (intptr_t)&sel[0]);

        bool ok = false;
        std::string result = cryptTransform(sel, (const uint8_t *)key.data(), key.size(), action, ok);
        if (!ok) {
            showAlert("Error",
                      action == CryptAction::Decrypt
                          ? "Could not decrypt the selection. The selected text is not valid "
                            "SecurePad ciphertext, or the key is wrong."
                          : "Encryption failed.",
                      NSAlertStyleCritical);
            return;
        }

        sci(h, SCI_BEGINUNDOACTION);
        sci(h, SCI_REPLACESEL, 0, (intptr_t)result.c_str());
        sci(h, SCI_ENDUNDOACTION);
    }
}

static void encryptDoc()       { cryptDoc(CryptAction::Encrypt); }
static void decryptDoc()       { cryptDoc(CryptAction::Decrypt); }
static void encryptSelection() { cryptSelection(CryptAction::Encrypt); }
static void decryptSelection() { cryptSelection(CryptAction::Decrypt); }

static void aboutDlg() {
    showAlert("SecurePad",
              "SecurePad for Notepad++ (macOS port)\n"
              "Version 1.0.0\n\n"
              "Encrypt or decrypt the current document or selection in place, using a key of "
              "your choice (Blowfish cipher). Be careful: once encrypted you can only decrypt "
              "with the same key.\n\n"
              "Features:\n"
              "- Encrypt / decrypt the whole document\n"
              "- Encrypt / decrypt the current selection\n"
              "- Blowfish cipher, byte-compatible with the Windows plugin\n\n"
              "Original Windows plugin by Dominic Tobias (MIT)\n"
              "macOS port by Andrey Letov\n"
              "Project home: https://github.com/nextpad-plus-plus-plugins/SecurePad.macos",
              NSAlertStyleInformational);
}

// ── plugin exports ───────────────────────────────────────────────────────────
extern "C" NPP_EXPORT void setInfo(NppData data) {
    nppData = data;
    memset(funcItem, 0, sizeof(funcItem));

    strncpy(funcItem[0]._itemName, "Encrypt Document", NPP_MENU_ITEM_SIZE - 1);
    funcItem[0]._pFunc  = encryptDoc;
    funcItem[0]._pShKey = nullptr;

    strncpy(funcItem[1]._itemName, "Decrypt Document", NPP_MENU_ITEM_SIZE - 1);
    funcItem[1]._pFunc  = decryptDoc;
    funcItem[1]._pShKey = nullptr;

    strncpy(funcItem[2]._itemName, "Encrypt Selected Text", NPP_MENU_ITEM_SIZE - 1);
    funcItem[2]._pFunc  = encryptSelection;
    funcItem[2]._pShKey = nullptr;

    strncpy(funcItem[3]._itemName, "Decrypt Selected Text", NPP_MENU_ITEM_SIZE - 1);
    funcItem[3]._pFunc  = decryptSelection;
    funcItem[3]._pShKey = nullptr;

    strncpy(funcItem[4]._itemName, "About SecurePad", NPP_MENU_ITEM_SIZE - 1);
    funcItem[4]._pFunc  = aboutDlg;
    funcItem[4]._pShKey = nullptr;
}

extern "C" NPP_EXPORT const char *getName() { return PLUGIN_NAME; }

extern "C" NPP_EXPORT FuncItem *getFuncsArray(int *nbF) { *nbF = nbFunc; return funcItem; }

extern "C" NPP_EXPORT void beNotified(SCNotification *n) {
    (void)n;   // SecurePad has no toolbar icon and needs no notifications
}

extern "C" NPP_EXPORT intptr_t messageProc(uint32_t m, uintptr_t w, intptr_t l) {
    (void)m; (void)w; (void)l;
    return 1;
}
