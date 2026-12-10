"""Skrypty wyjsc transakcji: rozpoznawanie typu i zamiana na adres Bitcoina

Adresy starego typu (P2PKH, P2SH) sa w base58check, adresy SegWit (P2WPKH, P2WSH, P2TR)
w bech32 / bech32m (BIP173, BIP350).
"""

import hashlib

BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_STALA = 0x2BC830A3


def base58check(prefiks, dane):
    """Adres base58check: prefiks + dane + 4 bajty sumy kontrolnej"""
    calosc = bytes([prefiks]) + dane
    calosc += hashlib.sha256(hashlib.sha256(calosc).digest()).digest()[:4]
    liczba = int.from_bytes(calosc, "big")
    tekst = ""
    while liczba:
        liczba, reszta = divmod(liczba, 58)
        tekst = BASE58[reszta] + tekst
    zera = len(calosc) - len(calosc.lstrip(b"\x00")) # kazdy bajt 0 na poczatku to "1"
    return "1" * zera + tekst


def _bech32_polymod(wartosci):
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    suma = 1
    for v in wartosci:
        gora = suma >> 25
        suma = (suma & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if (gora >> i) & 1:
                suma ^= generator[i]
    return suma


def _na_5_bitow(dane):
    wynik, akumulator, bity = [], 0, 0
    for bajt in dane:
        akumulator = (akumulator << 8) | bajt
        bity += 8
        while bity >= 5:
            bity -= 5
            wynik.append((akumulator >> bity) & 31)
    if bity:
        wynik.append((akumulator << (5 - bity)) & 31)
    return wynik


def adres_segwit(wersja, program, hrp="bc"):
    """Adres bech32 (wersja 0) albo bech32m (wersja 1+, np. Taproot)"""
    dane = [wersja] + _na_5_bitow(program)
    stala = 1 if wersja == 0 else BECH32M_STALA
    rozwiniety_hrp = [ord(z) >> 5 for z in hrp] + [0] + [ord(z) & 31 for z in hrp]
    polymod = _bech32_polymod(rozwiniety_hrp + dane + [0] * 6) ^ stala
    suma = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32[d] for d in dane + suma)


def hash160(dane):
    return hashlib.new("ripemd160", hashlib.sha256(dane).digest()).digest()


def opisz_skrypt(skrypt):
    """Zwraca (typ, adres) skryptu wyjscia; adres = None, gdy skrypt go nie ma"""
    s = bytes(skrypt)
    if len(s) == 25 and s[:3] == b"\x76\xa9\x14" and s[23:] == b"\x88\xac":
        return "P2PKH", base58check(0x00, s[3:23])
    if len(s) == 23 and s[:2] == b"\xa9\x14" and s[22] == 0x87:
        return "P2SH", base58check(0x05, s[2:22])
    if len(s) == 22 and s[:2] == b"\x00\x14":
        return "P2WPKH", adres_segwit(0, s[2:])
    if len(s) == 34 and s[:2] == b"\x00\x20":
        return "P2WSH", adres_segwit(0, s[2:])
    if len(s) == 34 and s[:2] == b"\x51\x20":
        return "P2TR", adres_segwit(1, s[2:])
    if len(s) in (35, 67) and s[0] == len(s) - 2 and s[-1] == 0xAC:
        # P2PK: sam klucz publiczny; pokazujemy adres P2PKH tego klucza
        return "P2PK", base58check(0x00, hash160(s[1:-1]))
    if s[:1] == b"\x6a":
        return "OP_RETURN", None # dane zapisane w blockchainie, nie da sie ich wydac
    if len(s) >= 4 and 0x51 <= s[0] <= 0x60 and len(s) == s[1] + 2 and 2 <= s[1] <= 40:
        return f"SegWit v{s[0] - 0x50}", adres_segwit(s[0] - 0x50, s[2:])
    return "niestandardowy", None
