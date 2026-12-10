import struct
import unittest

from bitlab.wiadomosci import (
    MAGIC, odczytaj_adres_sieciowy, odczytaj_alert, odczytaj_block, odczytaj_headers,
    odczytaj_message, odczytaj_naglowek, odczytaj_pong, odczytaj_reject, odczytaj_tx,
    odczytaj_varint, odczytaj_varstr, odczytaj_version, odczytaj_wektory_inventories,
    opisz_uslugi, podwojny_sha256, sprawdz_sume, wytnij_wiadomosci, zbuduj_adres_sieciowy,
    zbuduj_alert, zbuduj_getblocks, zbuduj_getdata, zbuduj_getheaders, zbuduj_inv,
    zbuduj_message, zbuduj_ping, zbuduj_reject, zbuduj_varint, zbuduj_varstr,
    zbuduj_version, zbuduj_wiadomosc,
)


class TestNaglowek(unittest.TestCase):

    def test_verack_bajt_w_bajt(self):
        oczekiwane = bytes.fromhex("f9beb4d9" "76657261636b000000000000" "00000000" "5df6e0e2")
        self.assertEqual(zbuduj_wiadomosc("verack", b""), oczekiwane)

    def test_naglowek_ma_24_bajty_i_dobre_pola(self):
        w = zbuduj_wiadomosc("ping", b"12345678")
        self.assertEqual(len(w), 24 + 8)
        nazwa, dlugosc, suma = odczytaj_naglowek(w[:24])
        self.assertEqual(nazwa, "ping")
        self.assertEqual(dlugosc, 8)
        self.assertEqual(suma, podwojny_sha256(b"12345678")[:4])

    def test_zly_magic(self):
        zly = b"\x00\x00\x00\x00" + zbuduj_wiadomosc("verack", b"")[4:24]
        with self.assertRaises(ValueError):
            odczytaj_naglowek(zly)

    def test_suma_kontrolna(self):
        suma = podwojny_sha256(b"abc")[:4]
        self.assertTrue(sprawdz_sume(b"abc", suma))
        self.assertFalse(sprawdz_sume(b"abd", suma))


class TestWytnijWiadomosci(unittest.TestCase):
    """Bufor odbioru: z przypadkowych kawalkow skladamy cale wiadomosci"""

    def setUp(self):
        self.strumien = (zbuduj_version("1.2.3.4", 8333)
                         + zbuduj_wiadomosc("verack", b"")
                         + zbuduj_ping(12345))

    def test_rozne_kawalki(self):
        for rozmiar in (1, 7, 24, 100, 1000):
            with self.subTest(kawalki_po=rozmiar):  
                bufor = bytearray()
                nazwy = []
                for i in range(0, len(self.strumien), rozmiar):
                    bufor += self.strumien[i:i + rozmiar]
                    nazwy += [nazwa for nazwa, _ in wytnij_wiadomosci(bufor)]
                self.assertEqual(nazwy, ["version", "verack", "ping"])
                self.assertEqual(len(bufor), 0) 

    def test_niedokonczona_wiadomosc_zostaje_w_buforze(self):
        bufor = bytearray(self.strumien[:30])  
        self.assertEqual(wytnij_wiadomosci(bufor), [])
        self.assertEqual(len(bufor), 30)  # nic nie zginelo, czeka na reszte

    def test_uszkodzona_wiadomosc(self):
        zepsuta = bytearray(zbuduj_ping(12345))
        zepsuta[-1] ^= 0xFF 
        with self.assertRaises(ValueError):
            wytnij_wiadomosci(zepsuta)

    def test_zla_suma_pominieta_reszta_czytana(self):
        zepsuta = bytearray(zbuduj_ping(12345))
        zepsuta[-1] ^= 0xFF
        bufor = bytearray(zbuduj_ping(1)) + zepsuta + bytearray(zbuduj_ping(2))
        zle = []
        wiadomosci = wytnij_wiadomosci(bufor, przy_zlej_sumie=zle.append)
        self.assertEqual([odczytaj_pong(t) for _, t in wiadomosci], [1, 2]) # dobre przed i po zlej
        self.assertEqual(zle, ["ping"])
        self.assertEqual(bufor, bytearray()) # zla tez zostala wycieta z bufora


class TestVarint(unittest.TestCase):

    PRZYKLADY = [
        (0, "00"),
        (252, "fc"), # najwieksza na 1 bajcie
        (253, "fdfd00"), # najmniejsza z fd
        (1000, "fde803"),
        (0xFFFF, "fdffff"),
        (0x10000, "fe00000100"), # najmniejsza z fe
        (0xFFFFFFFF, "feffffffff"),
        (0x100000000, "ff0000000001000000"), # najmniejsza z ff
        (0xFFFFFFFFFFFFFFFF, "ffffffffffffffffff"),
    ]

    def test_budowanie(self):
        for liczba, hexy in self.PRZYKLADY:
            with self.subTest(liczba=liczba):
                self.assertEqual(zbuduj_varint(liczba).hex(), hexy)

    def test_odczyt(self):
        for liczba, hexy in self.PRZYKLADY:
            with self.subTest(liczba=liczba):
                dane = bytes.fromhex(hexy)
                self.assertEqual(odczytaj_varint(dane, 0), (liczba, len(dane)))

    def test_odczyt_od_srodka(self):
        dane = b"\xaa\xbb" + zbuduj_varint(1000) + b"\xcc"
        liczba, poz = odczytaj_varint(dane, 2)
        self.assertEqual(liczba, 1000)
        self.assertEqual(dane[poz], 0xCC)  

    def test_bledy(self):
        for zle in (b"", b"\xfd", b"\xfd\x01", b"\xfe\x01\x02\x03", b"\xff" + bytes(7)):
            with self.subTest(dane=zle.hex()):
                with self.assertRaises(ValueError):
                    odczytaj_varint(zle, 0)
        with self.assertRaises(ValueError):
            zbuduj_varint(-1)
        with self.assertRaises(ValueError):
            zbuduj_varint(2 ** 64)


class TestVarstr(unittest.TestCase):

    def test_krotki(self):
        v = zbuduj_varstr(b"/BitLab:0.1/")
        self.assertEqual(v, b"\x0c/BitLab:0.1/")
        self.assertEqual(odczytaj_varstr(v, 0), (b"/BitLab:0.1/", 13))

    def test_pusty(self):
        self.assertEqual(zbuduj_varstr(b""), b"\x00")
        self.assertEqual(odczytaj_varstr(b"\x00", 0), (b"", 1))

    def test_dlugi(self):
        tekst = b"x" * 300  
        v = zbuduj_varstr(tekst)
        self.assertEqual(v[:3], b"\xfd\x2c\x01") 
        self.assertEqual(odczytaj_varstr(v, 0), (tekst, 303))

    def test_za_krotki(self):
        with self.assertRaises(ValueError):
            odczytaj_varstr(b"\x05abc", 0) 


class TestAdresSieciowy(unittest.TestCase):

    def test_ipv4_bajt_w_bajt(self):
        b = zbuduj_adres_sieciowy("135.181.141.137", 8333, uslugi=1)
        self.assertEqual(len(b), 26)
        self.assertEqual(b[:8], struct.pack("<Q", 1))                           
        self.assertEqual(b[8:24], bytes(10) + b"\xff\xff" + bytes([135, 181, 141, 137])) 
        self.assertEqual(b[24:], b"\x20\x8d")                                  

    def test_tam_i_z_powrotem(self):
        for ip in ("135.181.141.137", "0.0.0.0", "2001:db8::1", "::1"):
            with self.subTest(ip=ip):
                b = zbuduj_adres_sieciowy(ip, 18333, uslugi=1033)
                adres, poz = odczytaj_adres_sieciowy(b, 0)
                self.assertEqual(adres, {"uslugi": 1033, "ip": ip, "port": 18333})
                self.assertEqual(poz, 26)

    def test_ipv6_z_dopiskiem_karty(self):
        b = zbuduj_adres_sieciowy("fe80::1%12", 8333)
        self.assertEqual(odczytaj_adres_sieciowy(b, 0)[0]["ip"], "fe80::1")

    def test_za_krotki(self):
        with self.assertRaises(ValueError):
            odczytaj_adres_sieciowy(bytes(25), 0)


class TestVersion(unittest.TestCase):

    def test_nasz_version_tam_i_z_powrotem(self):
        w = zbuduj_version("135.181.141.137", 8333)
        nazwa, dlugosc, _ = odczytaj_naglowek(w[:24])
        self.assertEqual(nazwa, "version")
        self.assertEqual(dlugosc, len(w) - 24)

        v = odczytaj_version(w[24:])
        self.assertEqual(v["wersja"], 70016)
        self.assertEqual(v["uslugi"], 0)
        self.assertEqual(v["nazwa"], "/BitLab:0.1/")
        self.assertEqual(v["wysokosc"], 0)
        self.assertEqual(v["widzi_nas"]["ip"], "135.181.141.137") 
        self.assertEqual(v["widzi_nas"]["port"], 8333)

    def test_flaga_relay(self):
        self.assertEqual(zbuduj_version("1.2.3.4", 8333)[-1], 0) # domyslnie bez ogloszen transakcji
        self.assertEqual(zbuduj_version("1.2.3.4", 8333, relay=True)[-1], 1)

    def test_version_wezla_z_dluga_nazwa(self):
        tresc = struct.pack("<iQq", 70016, 1033, 1_700_000_000)
        tresc += zbuduj_adres_sieciowy("5.6.7.8", 50000) 
        tresc += zbuduj_adres_sieciowy("0.0.0.0", 0)      
        tresc += struct.pack("<Q", 42)                     
        tresc += zbuduj_varstr(b"/" + b"x" * 298 + b"/")  
        tresc += struct.pack("<i", 977949) + b"\x01"

        v = odczytaj_version(tresc)
        self.assertEqual(v["uslugi"], 1033)
        self.assertEqual(len(v["nazwa"]), 300)
        self.assertEqual(v["wysokosc"], 977949)
        self.assertEqual(v["widzi_nas"], {"uslugi": 0, "ip": "5.6.7.8", "port": 50000})

    def test_opisz_uslugi(self):
        self.assertEqual(opisz_uslugi(0), [])
        self.assertEqual(len(opisz_uslugi(1 | 8 | 1024)), 3)


class TestPing(unittest.TestCase):

    def test_ping_i_pong(self):
        w = zbuduj_ping(0x1122334455667788)
        self.assertEqual(w[:4], MAGIC)
        self.assertEqual(odczytaj_naglowek(w[:24])[0], "ping")
        self.assertEqual(odczytaj_pong(w[24:]), 0x1122334455667788)  # pong ma te sama tresc


class TestInventory(unittest.TestCase):

    HASH1 = "00" * 32
    HASH2 = "11" * 32

    def test_inv_i_getdata_tam_i_z_powrotem(self):
        wektory = [{"typ": "block", "hash": self.HASH1}, {"typ": "tx", "hash": self.HASH2}]
        inv = zbuduj_inv(wektory)
        getdata = zbuduj_getdata(wektory)

        self.assertEqual(odczytaj_naglowek(inv[:24])[0], "inv")
        self.assertEqual(odczytaj_naglowek(getdata[:24])[0], "getdata")
        wpisy = odczytaj_wektory_inventories(inv[24:])
        self.assertEqual([w["typ_nazwa"] for w in wpisy], ["block", "tx"])
        self.assertEqual([w["hash"] for w in wpisy], [self.HASH1, self.HASH2])

    def test_bledny_hash(self):
        with self.assertRaises(ValueError):
            zbuduj_inv([{"typ": "block", "hash": "xyz"}])


class TestGetBlocksGetHeaders(unittest.TestCase):

    def test_getblocks_i_getheaders(self):
        loc = "aa" * 32
        stop = "bb" * 32
        gb = zbuduj_getblocks([loc], stop)
        gh = zbuduj_getheaders([loc], stop)
        self.assertEqual(odczytaj_naglowek(gb[:24])[0], "getblocks")
        self.assertEqual(odczytaj_naglowek(gh[:24])[0], "getheaders")

    def test_headers_odczyt(self):
        header = (
            struct.pack("<i", 2)
            + bytes.fromhex("11" * 32)[::-1]
            + bytes.fromhex("22" * 32)[::-1]
            + struct.pack("<I", 1_700_000_000)
            + struct.pack("<I", 0x1d00ffff)
            + struct.pack("<I", 123)
        )
        tresc = b"\x01" + header + b"\x00"
        wpisy = odczytaj_headers(tresc)
        self.assertEqual(len(wpisy), 1)
        self.assertEqual(wpisy[0]["wersja"], 2)
        self.assertEqual(wpisy[0]["prev_hash"], "11" * 32)
        self.assertEqual(wpisy[0]["merkle_root"], "22" * 32)

    def test_headers_wymaga_tx_count_zero(self):
        header = bytes(80)
        with self.assertRaises(ValueError):
            odczytaj_headers(b"\x01" + header + b"\x01")


def minimal_tx_bytes():
    return (
        struct.pack("<I", 1)
        + b"\x01"
        + bytes(32)
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x00"
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", 50_000_000_000)
        + b"\x00"
        + struct.pack("<I", 0)
    )


def minimal_block_bytes(tx_bytes):
    naglowek = (
        struct.pack("<i", 2)
        + bytes.fromhex("11" * 32)[::-1]
        + bytes.fromhex("22" * 32)[::-1]
        + struct.pack("<I", 1_700_000_000)
        + struct.pack("<I", 0x1d00ffff)
        + struct.pack("<I", 123)
    )
    return naglowek + b"\x01" + tx_bytes


class TestEtap2Wiadomosci(unittest.TestCase):

    def test_message_tam_i_z_powrotem(self):
        w = zbuduj_message("diagnostyka")
        self.assertEqual(odczytaj_naglowek(w[:24])[0], "message")
        self.assertEqual(odczytaj_message(w[24:]), "diagnostyka")

    def test_reject_tam_i_z_powrotem(self):
        w = zbuduj_reject("block", 16, "zly blok", bytes.fromhex("aa" * 32))
        self.assertEqual(odczytaj_naglowek(w[:24])[0], "reject")
        r = odczytaj_reject(w[24:])
        self.assertEqual((r["komenda"], r["kod"], r["powod"]), ("block", 16, "zly blok"))
        self.assertEqual(r["dane"], bytes.fromhex("aa" * 32))

    def test_alert_tam_i_z_powrotem(self):
        w = zbuduj_alert(b"abc", b"sig")
        self.assertEqual(odczytaj_naglowek(w[:24])[0], "alert")
        a = odczytaj_alert(w[24:])
        self.assertEqual(a, {"payload": b"abc", "podpis": b"sig"})

    def test_tx_parser(self):
        tx = odczytaj_tx(minimal_tx_bytes())
        self.assertEqual(tx["wersja"], 1)
        self.assertEqual((tx["wejscia"], tx["wyjscia"]), (1, 1))
        self.assertEqual(tx["rozmiar"], len(minimal_tx_bytes()))

    def test_block_parser(self):
        tx = minimal_tx_bytes()
        blok = odczytaj_block(minimal_block_bytes(tx))
        self.assertEqual(blok["tx_count"], 1)
        self.assertEqual(blok["tx_hashes"], [podwojny_sha256(tx)[::-1].hex()])
        self.assertEqual(blok["prev_hash"], "11" * 32)


if __name__ == "__main__":
    unittest.main()
