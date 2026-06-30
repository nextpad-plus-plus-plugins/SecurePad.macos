SecurePad (macOS port)
======================

This is the **macOS port** of the SecurePad plugin for Nextpad++ (the macOS port
of Notepad++). It is functionally identical to the original Windows plugin and
**fully compatible with it**: text encrypted by SecurePad on Windows decrypts
here, and vice-versa.

**Commands** (in the Plugins → SecurePad menu): *Encrypt Document*, *Decrypt
Document*, *Encrypt Selected Text*, *Decrypt Selected Text*, *About SecurePad*.
A modal dialog with two secure password fields prompts for the key (re-enter to
confirm). The transform is applied in place, inside a single undo group.

**Cipher (unchanged from the original):** Blowfish in ECB mode, with **no
key-derivation** — the password bytes (1–56 bytes) are used directly as the
Blowfish key. There is no salt and no IV. The on-disk/in-buffer container is the
ciphertext rendered as an **UPPERCASE hex string**, i.e.
`uppercaseHex( BlowfishECB( text + NUL, zero-padded to a multiple of 8 ) )`.

**Crypto on macOS:** Apple's CommonCrypto (`kCCAlgorithmBlowfish`, ECB) is the
engine; its output was verified byte-for-byte identical to the Windows plugin and
to the Eric Young Blowfish test vectors. CommonCrypto only accepts keys ≥ 8 bytes,
so for keys of 1–7 bytes the port falls back to the *same* Schneier Blowfish
reference implementation the Windows plugin ships (`src/blowfish_compat.*`),
preserving full compatibility across the whole 1–56-byte key range.

----

SecurePad can be used to securely encrypt your documents.

SecurePad can be used, among other things for:

- Encrypting files on your hard drive with information like passwords, bank details, and other sensitive information.

- Sending sensitive information across the internet, such as through email.

SecurePad uses the powerful and secure [Blowfish cipher](https://en.wikipedia.org/wiki/Blowfish_(cipher)), though it is always advised that you use a reasonably complex password. It also means you should be careful because there is no way to recover your information if you forget the key you used!

Changelog
=========

v2.4
----
Fixed issue #13, regression form PR #12, completely replacing functionality with just the npp template code
Adpated to size_t for documents greater 2GB

v2.3
----

Recompiled with latest plugin files for compatibility with latest Notepad++ (8.3)
Added arm64 version
Updated to VS2022

v2.2
----

Recompiled with latest plugin files for compatibility with latest Notepad++ (6.5.1). Note that the compatibility break may have occurred before this. I have only tested that it works with this version, though it is likely to work with Notepad++ versions before 6.5 too.

v2.1
----

Security fix introduced in 2.0 (do not use 2.0!)

v2
--

Updated to Unicode

v1
--

Initial release
