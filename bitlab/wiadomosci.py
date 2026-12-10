import hashlib
import random
import socket
import struct
import time

MAGIC = bytes.fromhex("f9beb4d9") # znak bitcoin

TYP_INVENTORY = {
    "error": 0,
    "tx": 1,
    "block": 2,
}
WITNESS = 0x40000000 # flaga w typie inventory: "wyslij razem z danymi witness (SegWit)"
MAX_HEADERS = 2000 # najwiecej naglowkow w jednej wiadomosci headers

TYP_INVENTORY_NAZWA = {wartosc: nazwa for nazwa, wartosc in TYP_INVENTORY.items()}


def podwojny_sha256(dane):
    """Liczy SHA-256 dwa razy. Bitcoin uzywa tego do sum kontrolnych."""
    return hashlib.sha256(hashlib.sha256(dane).digest()).digest()


def _hex_hash_na_le(hash_hex):
    if len(hash_hex) != 64:
        raise ValueError("hash musi miec 64 znaki hex")
    try:
        dane = bytes.fromhex(hash_hex)
    except ValueError as blad:
        raise ValueError("hash nie jest poprawnym hex") from blad
    return dane[::-1]


def _hash_le_na_hex(hash_le):
    if len(hash_le) != 32:
        raise ValueError("hash musi miec 32 bajty")
    return hash_le[::-1].hex()


def zbuduj_wiadomosc(nazwa, tresc):
    """Skleja naglowek i tresć. Zwraca bajty gotowe do wyslania"""
    naglowek = MAGIC #
    naglowek += nazwa.encode().ljust(12, b"\x00") 
    naglowek += struct.pack("<I", len(tresc)) 
    naglowek += podwojny_sha256(tresc)[:4] 
    return naglowek + tresc


def odczytaj_naglowek(naglowek):
    """Odczytuje 24 bajty naglowka"""
    if naglowek[0:4] != MAGIC:
        raise ValueError("to nie jest wiadomosc Bitcoina")
    nazwa = naglowek[4:16].rstrip(b"\x00").decode() 
    dlugosc = struct.unpack("<I", naglowek[16:20])[0] 
    suma = naglowek[20:24]
    return nazwa, dlugosc, suma


def sprawdz_sume(tresc, suma):
    return podwojny_sha256(tresc)[:4] == suma


def wytnij_wiadomosci(bufor, przy_zlej_sumie=None):
    """Wycina z bufora wszystkie cale wiadomosci i zwraca je jako liste (nazwa, tresc)

    Wiadomosc ze zla suma kontrolna jest juz wycieta z bufora, wiec kolejne da sie czytac dalej.
    Bez przy_zlej_sumie zgloszony zostaje ValueError; z nia wiadomosc jest pomijana,
    a przy_zlej_sumie(nazwa) dostaje jej nazwe (np. zeby odeslac reject).
    """
    wiadomosci = []
    while len(bufor) >= 24:                
        nazwa, dlugosc, suma = odczytaj_naglowek(bytes(bufor[:24]))
        if len(bufor) < 24 + dlugosc:    
            break                          
        tresc = bytes(bufor[24:24 + dlugosc])
        del bufor[:24 + dlugosc]          
        if not sprawdz_sume(tresc, suma):
            if przy_zlej_sumie is None:
                raise ValueError(f"zla suma kontrolna w wiadomosci '{nazwa}': wiadomosc uszkodzona")
            przy_zlej_sumie(nazwa)
            continue
        wiadomosci.append((nazwa, tresc))
    return wiadomosci


def zbuduj_varint(liczba):
    """Zapisuje liczbe jako varint"""
    if liczba < 0:
        raise ValueError("varint nie moze byc ujemny")
    if liczba < 0xFD:                              
        return bytes([liczba])
    if liczba <= 0xFFFF:                           
        return b"\xfd" + struct.pack("<H", liczba)
    if liczba <= 0xFFFFFFFF:                        
        return b"\xfe" + struct.pack("<I", liczba)
    if liczba <= 0xFFFFFFFFFFFFFFFF:                
        return b"\xff" + struct.pack("<Q", liczba)
    raise ValueError("liczba za duza na varint")


def odczytaj_varint(dane, poz):
    """Czyta varint z "dane" od pozycji poz """
    if poz >= len(dane):
        raise ValueError("za malo bajtow na varint")
    pierwszy = dane[poz]
    if pierwszy < 0xFD:                          
        return pierwszy, poz + 1

    ile, format_ = {0xFD: (2, "<H"), 0xFE: (4, "<I"), 0xFF: (8, "<Q")}[pierwszy]
    if poz + 1 + ile > len(dane):
        raise ValueError("za malo bajtow na varint")
    liczba = struct.unpack(format_, dane[poz + 1:poz + 1 + ile])[0]
    return liczba, poz + 1 + ile


def zbuduj_varstr(dane):
    """Zapisuje bajty jako varstr"""
    return zbuduj_varint(len(dane)) + dane


def odczytaj_varstr(dane, poz):
    """Czyta varstr z "dane" od pozycji "poz"""
    dlugosc, poz = odczytaj_varint(dane, poz)  
    if poz + dlugosc > len(dane):
        raise ValueError("za malo bajtow na varstr")
    return dane[poz:poz + dlugosc], poz + dlugosc  

PRZEDROSTEK_IPV4 = bytes(10) + b"\xff\xff"

def zbuduj_adres_sieciowy(ip, port, uslugi=0):
    """Adres komputera w formacie Bitcoina"""
    ip = ip.split("%")[0] 
    if ":" in ip: 
        ip16 = socket.inet_pton(socket.AF_INET6, ip)                    
    else:
        ip16 = PRZEDROSTEK_IPV4 + socket.inet_pton(socket.AF_INET, ip) 
    dane = struct.pack("<Q", uslugi) 
    dane += ip16                     
    dane += struct.pack(">H", port)  
    return dane


def odczytaj_adres_sieciowy(dane, poz):
    """Czyta adres sieciowy od pozycji "poz"""
    if poz + 26 > len(dane):
        raise ValueError("za malo bajtow na adres sieciowy")
    uslugi = struct.unpack("<Q", dane[poz:poz + 8])[0]
    ip16 = dane[poz + 8:poz + 24]
    if ip16[:12] == PRZEDROSTEK_IPV4: 
        ip = socket.inet_ntop(socket.AF_INET, ip16[12:])
    else:
        ip = socket.inet_ntop(socket.AF_INET6, ip16)
    port = struct.unpack(">H", dane[poz + 24:poz + 26])[0]
    return {"uslugi": uslugi, "ip": ip, "port": port}, poz + 26


def zbuduj_version(ip, port, relay=False):
    """Nasz version

    relay=True prosi wezel, zeby ogloszal nam (inv) nowe transakcje - potrzebne, zeby pobrac
    najnowsza transakcje. Domyslnie wylaczone: ogloszenia przychodza co chwile, a obecna
    obsluga inv nadpisywalaby nimi liste blokow z getblocks.
    """
    tresc = struct.pack("<i", 70016) # wersja protokolu
    tresc += struct.pack("<Q", 0)                        
    tresc += struct.pack("<q", int(time.time()))          
    tresc += zbuduj_adres_sieciowy(ip, port) # adres wezla, do ktorego mowimy
    tresc += zbuduj_adres_sieciowy("0.0.0.0", 0) # nasz adres 
    tresc += struct.pack("<Q", random.getrandbits(64)) # losowa liczba (nonce)
    tresc += zbuduj_varstr(b"/BitLab:0.1/") # nazwa programu: dlugosc + tekst
    tresc += struct.pack("<i", 0)
    tresc += b"\x01" if relay else b"\x00" # relay: czy chcemy dostawac ogloszenia transakcji
    return zbuduj_wiadomosc("version", tresc)


USLUGI = {
    1: "udostepnia caly lancuch blokow",
    8: "obsluguje SegWit",
    1024: "udostepnia ostatnie bloki (co najmniej 288)",
}


def odczytaj_version(tresc):
    """Czyta version wezla"""
    wersja = struct.unpack("<i", tresc[0:4])[0]     
    uslugi = struct.unpack("<Q", tresc[4:12])[0]   
    czas = struct.unpack("<q", tresc[12:20])[0]     
    widzi_nas, _ = odczytaj_adres_sieciowy(tresc, 20)
    nazwa, poz = odczytaj_varstr(tresc, 80)         
    nazwa = nazwa.decode(errors="replace")           
    wysokosc = struct.unpack("<i", tresc[poz:poz + 4])[0]   
    return {"wersja": wersja, "uslugi": uslugi, "czas": czas,
            "nazwa": nazwa, "wysokosc": wysokosc, "widzi_nas": widzi_nas}


def opisz_uslugi(uslugi):
    """Zamienia liczbe z pola "uslugi" na liste opisow"""
    return [opis for bit, opis in USLUGI.items() if uslugi & bit]


def zbuduj_ping(liczba):
    """Wiadomosć ping"""
    return zbuduj_wiadomosc("ping", struct.pack("<Q", liczba))


def odczytaj_pong(tresc):
    """Odczytuje liczbe z wiadomosci pong"""
    return struct.unpack("<Q", tresc)[0]


def _zbuduj_wektory_inventories(wektory):
    tresc = zbuduj_varint(len(wektory))
    for wektor in wektory:
        typ = wektor["typ"]
        if isinstance(typ, str):
            if typ not in TYP_INVENTORY:
                raise ValueError(f"nieznany typ inventory: {typ}")
            typ = TYP_INVENTORY[typ]
        tresc += struct.pack("<I", int(typ))
        tresc += _hex_hash_na_le(wektor["hash"])
    return tresc


def odczytaj_wektory_inventories(tresc):
    ile, poz = odczytaj_varint(tresc, 0)
    wpisy = []
    for _ in range(ile):
        if poz + 36 > len(tresc):
            raise ValueError("za malo bajtow na inventory")
        typ = struct.unpack("<I", tresc[poz:poz + 4])[0]
        hash_hex = _hash_le_na_hex(tresc[poz + 4:poz + 36])
        wpisy.append({
            "typ": typ,
            "typ_nazwa": TYP_INVENTORY_NAZWA.get(typ & ~WITNESS, "unknown"),
            "hash": hash_hex,
        })
        poz += 36
    if poz != len(tresc):
        raise ValueError("smieciowe bajty na koncu inventory")
    return wpisy


def zbuduj_inv(wektory):
    return zbuduj_wiadomosc("inv", _zbuduj_wektory_inventories(wektory))


def zbuduj_getdata(wektory):
    return zbuduj_wiadomosc("getdata", _zbuduj_wektory_inventories(wektory))


def _zbuduj_lancuch_pytania(nazwa, locatory, hash_stop="0" * 64, wersja=70016):
    tresc = struct.pack("<i", int(wersja))
    tresc += zbuduj_varint(len(locatory))
    for hash_hex in locatory:
        tresc += _hex_hash_na_le(hash_hex)
    tresc += _hex_hash_na_le(hash_stop)
    return zbuduj_wiadomosc(nazwa, tresc)


def zbuduj_getblocks(locatory, hash_stop="0" * 64, wersja=70016):
    return _zbuduj_lancuch_pytania("getblocks", locatory, hash_stop, wersja)


def zbuduj_getheaders(locatory, hash_stop="0" * 64, wersja=70016):
    return _zbuduj_lancuch_pytania("getheaders", locatory, hash_stop, wersja)


def odczytaj_headers(tresc):
    ile, poz = odczytaj_varint(tresc, 0)
    naglowki = []
    for _ in range(ile):
        if poz + 80 > len(tresc):
            raise ValueError("za malo bajtow na naglowek bloku")
        bajty_naglowka = tresc[poz:poz + 80]
        wersja = struct.unpack("<i", bajty_naglowka[0:4])[0]
        prev_hash = _hash_le_na_hex(bajty_naglowka[4:36])
        merkle_root = _hash_le_na_hex(bajty_naglowka[36:68])
        czas = struct.unpack("<I", bajty_naglowka[68:72])[0]
        bits = struct.unpack("<I", bajty_naglowka[72:76])[0]
        nonce = struct.unpack("<I", bajty_naglowka[76:80])[0]
        poz += 80
        tx_count, poz = odczytaj_varint(tresc, poz)
        if tx_count != 0:
            raise ValueError("headers musi miec tx_count = 0")
        naglowki.append({
            "hash": _hash_le_na_hex(podwojny_sha256(bajty_naglowka)),
            "wersja": wersja,
            "prev_hash": prev_hash,
            "merkle_root": merkle_root,
            "czas": czas,
            "bits": bits,
            "nonce": nonce,
            "surowy": bytes(bajty_naglowka),
        })
    if poz != len(tresc):
        raise ValueError("smieciowe bajty na koncu headers")
    return naglowki


def zbuduj_message(tekst):
    if isinstance(tekst, str):
        tekst = tekst.encode("utf-8")
    return zbuduj_wiadomosc("message", zbuduj_varstr(tekst))


def odczytaj_message(tresc):
    tekst, poz = odczytaj_varstr(tresc, 0)
    if poz != len(tresc):
        raise ValueError("smieciowe bajty na koncu message")
    return tekst.decode("utf-8", errors="replace")


def zbuduj_reject(nazwa_komendy, kod, powod, dane=b""):
    if isinstance(nazwa_komendy, str):
        nazwa_komendy = nazwa_komendy.encode("ascii")
    if isinstance(powod, str):
        powod = powod.encode("utf-8")
    tresc = zbuduj_varstr(nazwa_komendy)
    tresc += bytes([int(kod) & 0xFF])
    tresc += zbuduj_varstr(powod)
    tresc += dane
    return zbuduj_wiadomosc("reject", tresc)


def odczytaj_reject(tresc):
    komenda, poz = odczytaj_varstr(tresc, 0)
    if poz >= len(tresc):
        raise ValueError("za malo bajtow na kod reject")
    kod = tresc[poz]
    powod, poz = odczytaj_varstr(tresc, poz + 1)
    dane = tresc[poz:]
    return {
        "komenda": komenda.decode("ascii", errors="replace"),
        "kod": kod,
        "powod": powod.decode("utf-8", errors="replace"),
        "dane": dane,
    }


def zbuduj_alert(payload=b"", podpis=b""):
    tresc = zbuduj_varstr(payload) + zbuduj_varstr(podpis)
    return zbuduj_wiadomosc("alert", tresc)


def odczytaj_alert(tresc):
    payload, poz = odczytaj_varstr(tresc, 0)
    podpis, poz = odczytaj_varstr(tresc, poz)
    if poz != len(tresc):
        raise ValueError("smieciowe bajty na koncu alert")
    return {
        "payload": payload,
        "podpis": podpis,
    }


def _odczytaj_tx(dane, poz):
    """Czyta jedna transakcje od pozycji poz (zwykla albo SegWit). Zwraca (tx, pozycja za nia)

    W formacie SegWit po wersji sa bajty 00 01 (marker i flaga), a po wyjsciach dane witness
    kazdego wejscia. Hash transakcji (txid) liczy sie z bajtow BEZ markera, flagi i witness.
    """
    start = poz
    if poz + 4 > len(dane):
        raise ValueError("za malo bajtow na wersje tx")
    wersja = struct.unpack("<i", dane[poz:poz + 4])[0]
    poz += 4

    segwit = dane[poz:poz + 2] == b"\x00\x01"
    if segwit:
        poz += 2
    poczatek_wejsc = poz

    ile_wejsc, poz = odczytaj_varint(dane, poz)
    wejscia = []
    for _ in range(ile_wejsc):
        if poz + 36 > len(dane):
            raise ValueError("za malo bajtow na wejscie tx")
        poprzednia = _hash_le_na_hex(dane[poz:poz + 32])
        indeks = struct.unpack("<I", dane[poz + 32:poz + 36])[0]
        dl_skryptu, poz = odczytaj_varint(dane, poz + 36)
        if poz + dl_skryptu + 4 > len(dane):
            raise ValueError("za malo bajtow na skrypt/signature tx")
        wejscia.append({
            "poprzednia_tx": poprzednia, # z ktorej transakcji pochodza srodki
            "indeks": indeks, # ktore wyjscie tamtej transakcji
            "coinbase": poprzednia == "0" * 64 and indeks == 0xFFFFFFFF, # nowe monety z wydobycia
            "skrypt": dane[poz:poz + dl_skryptu],
            "sekwencja": struct.unpack("<I", dane[poz + dl_skryptu:poz + dl_skryptu + 4])[0],
            "witness": [],
        })
        poz += dl_skryptu + 4

    ile_wyjsc, poz = odczytaj_varint(dane, poz)
    wyjscia = []
    for _ in range(ile_wyjsc):
        if poz + 8 > len(dane):
            raise ValueError("za malo bajtow na wartosc wyjscia tx")
        wartosc = struct.unpack("<q", dane[poz:poz + 8])[0] # w satoshi (1 BTC = 100 000 000)
        dl_skryptu, poz = odczytaj_varint(dane, poz + 8)
        if poz + dl_skryptu > len(dane):
            raise ValueError("za malo bajtow na scriptPubKey")
        wyjscia.append({"wartosc": wartosc, "skrypt": dane[poz:poz + dl_skryptu]})
        poz += dl_skryptu
    koniec_wyjsc = poz

    if segwit:
        for wejscie in wejscia:
            ile, poz = odczytaj_varint(dane, poz)
            for _ in range(ile):
                dl, poz = odczytaj_varint(dane, poz)
                if poz + dl > len(dane):
                    raise ValueError("za malo bajtow na witness")
                wejscie["witness"].append(dane[poz:poz + dl])
                poz += dl

    if poz + 4 > len(dane):
        raise ValueError("za malo bajtow na lock_time tx")
    lock_time = struct.unpack("<I", dane[poz:poz + 4])[0]
    poz += 4

    calosc = bytes(dane[start:poz])
    bez_witness = bytes(dane[start:start + 4] + dane[poczatek_wejsc:koniec_wyjsc] + dane[poz - 4:poz])
    return {
        "hash": _hash_le_na_hex(podwojny_sha256(bez_witness)), # txid
        "wtxid": _hash_le_na_hex(podwojny_sha256(calosc)),
        "wersja": wersja,
        "segwit": segwit,
        "wejscia": ile_wejsc,
        "wyjscia": ile_wyjsc,
        "lista_wejsc": wejscia,
        "lista_wyjsc": wyjscia,
        "lock_time": lock_time,
        "rozmiar": len(calosc),
        "waga": len(bez_witness) * 3 + len(calosc), # limit bloku: 4 000 000
        "bajty": calosc,
        "bajty_bez_witness": bez_witness,
    }, poz


def odczytaj_tx(tresc):
    tx, koniec = _odczytaj_tx(tresc, 0)
    if koniec != len(tresc):
        raise ValueError("smieciowe bajty na koncu tx")
    return tx


def odczytaj_block(tresc):
    if len(tresc) < 81:
        raise ValueError("za malo bajtow na block")
    naglowek = bytes(tresc[:80])
    tx_count, poz = odczytaj_varint(tresc, 80)
    transakcje = []
    for _ in range(tx_count):
        tx, poz = _odczytaj_tx(tresc, poz)
        transakcje.append(tx)
    if poz != len(tresc):
        raise ValueError("smieciowe bajty na koncu block")
    return {
        "hash": _hash_le_na_hex(podwojny_sha256(naglowek)),
        "wersja": struct.unpack("<i", naglowek[0:4])[0],
        "prev_hash": _hash_le_na_hex(naglowek[4:36]),
        "merkle_root": _hash_le_na_hex(naglowek[36:68]),
        "czas": struct.unpack("<I", naglowek[68:72])[0],
        "bits": struct.unpack("<I", naglowek[72:76])[0],
        "nonce": struct.unpack("<I", naglowek[76:80])[0],
        "tx_count": tx_count,
        "tx_hashes": [tx["hash"] for tx in transakcje],
        "transakcje": transakcje,
        "rozmiar": len(tresc),
        "naglowek": naglowek,
    }


def zbuduj_tx(bajty_tx):
    return zbuduj_wiadomosc("tx", bytes(bajty_tx))


def zbuduj_block(bajty_bloku):
    return zbuduj_wiadomosc("block", bytes(bajty_bloku))


def zbuduj_notfound(wektory):
    return zbuduj_wiadomosc("notfound", _zbuduj_wektory_inventories(wektory))


def zbuduj_headers(naglowki):
    """headers: lista 80-bajtowych naglowkow (najwyzej 2000), po kazdym tx_count = 0"""
    if len(naglowki) > MAX_HEADERS:
        raise ValueError(f"headers moze miec najwyzej {MAX_HEADERS} naglowkow")
    tresc = zbuduj_varint(len(naglowki))
    for naglowek in naglowki:
        if len(naglowek) != 80:
            raise ValueError("naglowek bloku ma 80 bajtow")
        tresc += bytes(naglowek) + b"\x00"
    return zbuduj_wiadomosc("headers", tresc)


def odczytaj_lancuch_pytania(tresc):
    """Czyta getblocks/getheaders od wezla. Zwraca (lista locatorow, hash_stop)"""
    if len(tresc) < 4:
        raise ValueError("za malo bajtow na wersje")
    ile, poz = odczytaj_varint(tresc, 4)
    if poz + 32 * (ile + 1) != len(tresc):
        raise ValueError("zla dlugosc getheaders/getblocks")
    locatory = [_hash_le_na_hex(tresc[poz + 32 * i:poz + 32 * i + 32]) for i in range(ile)]
    return locatory, _hash_le_na_hex(tresc[poz + 32 * ile:])
