// blowfish_compat.h — portable Blowfish (Schneier reference implementation).
//
// This is the SAME Blowfish class used by the original SecurePad Windows plugin
// (blowfish.h / blowfish.cpp by Bruce Schneier, "Applied Cryptography" 2nd ed.),
// with the only changes being the removal of <windows.h> and the cosmetic
// MessageBox() error popups (replaced by silent clamping, matching the Windows
// behaviour for valid inputs). Its ECB output is byte-for-byte identical to
// Apple CommonCrypto's kCCAlgorithmBlowfish (verified against the Eric Young
// test vectors) AND to the Windows plugin, for every key length 1..56.
//
// SecurePad uses this only for keys of 1..7 bytes — CommonCrypto's Blowfish
// rejects keys shorter than 8 bytes (kCCKeySizeMinBlowfish == 8), but the
// Windows plugin allows keys down to 1 byte, so we keep this faithful fallback
// to preserve full cross-platform (Windows) compatibility across the whole key
// range. Keys >= 8 bytes go through CommonCrypto in SecurePad.mm.

#ifndef SECUREPAD_BLOWFISH_COMPAT_H
#define SECUREPAD_BLOWFISH_COMPAT_H

#include <cstddef>

// Block Structure
struct SBlock {
    SBlock(unsigned int l = 0, unsigned int r = 0) : m_uil(l), m_uir(r) {}
    SBlock(const SBlock& roBlock) : m_uil(roBlock.m_uil), m_uir(roBlock.m_uir) {}
    SBlock& operator^=(SBlock& b) { m_uil ^= b.m_uil; m_uir ^= b.m_uir; return *this; }
    unsigned int m_uil, m_uir;
};

class CBlowFish {
public:
    enum { ECB = 0, CBC = 1, CFB = 2 };

    CBlowFish(unsigned char* ucKey, size_t n, const SBlock& roChain = SBlock(0UL, 0UL));

    void ResetChain() { m_oChain = m_oChain0; }

    // Encrypt/Decrypt buffer in place
    void Encrypt(unsigned char* buf, size_t n, int iMode = ECB);
    void Decrypt(unsigned char* buf, size_t n, int iMode = ECB);

    // Encrypt/Decrypt from input buffer to output buffer
    void Encrypt(const unsigned char* in, unsigned char* out, size_t n, int iMode = ECB);
    void Decrypt(const unsigned char* in, unsigned char* out, size_t n, int iMode = ECB);

private:
    unsigned int F(unsigned int ui);
    void Encrypt(SBlock&);
    void Decrypt(SBlock&);

private:
    SBlock m_oChain0;
    SBlock m_oChain;
    unsigned int m_auiP[18];
    unsigned int m_auiS[4][256];
    static const unsigned int scm_auiInitP[18];
    static const unsigned int scm_auiInitS[4][256];
};

inline unsigned char BF_Byte(unsigned int ui) { return (unsigned char)(ui & 0xff); }

inline unsigned int CBlowFish::F(unsigned int ui) {
    return ((m_auiS[0][BF_Byte(ui >> 24)] + m_auiS[1][BF_Byte(ui >> 16)]) ^ m_auiS[2][BF_Byte(ui >> 8)]) + m_auiS[3][BF_Byte(ui)];
}

#endif // SECUREPAD_BLOWFISH_COMPAT_H
