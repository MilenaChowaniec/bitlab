"""Wiadomosci getaddr i addr
"""
import struct

from .wiadomosci import (
    odczytaj_adres_sieciowy, odczytaj_varint, zbuduj_adres_sieciowy, zbuduj_varint,
    zbuduj_wiadomosc,
)

MAX_ADRESOW = 1000 # adresy 1 wiadomosc addr
ROZMIAR_WPISU = 4 + 26 # czas + adres sieciowy


def zbuduj_getaddr():
    return zbuduj_wiadomosc("getaddr", b"")


def zbuduj_addr(adresy):
    """Wiadomosc addr"""
    if len(adresy) > MAX_ADRESOW:
        raise ValueError(f"addr moze miec maksymalnie {MAX_ADRESOW} adresow")
    tresc = zbuduj_varint(len(adresy))
    for a in adresy:
        tresc += struct.pack("<I", a["czas"])
        tresc += zbuduj_adres_sieciowy(a["ip"], a["port"], a.get("uslugi", 0))
    return zbuduj_wiadomosc("addr", tresc)


def odczytaj_addr(tresc):
    """Czyta tresc addr i zwraca liste slownikow
    """
    ile, poz = odczytaj_varint(tresc, 0)
    if ile > MAX_ADRESOW:
        raise ValueError(f"addr z {ile} adresami (limit {MAX_ADRESOW})")
    if poz + ile * ROZMIAR_WPISU > len(tresc):
        raise ValueError("za malo bajtow w addr")

    adresy = []
    for _ in range(ile):
        czas = struct.unpack("<I", tresc[poz:poz + 4])[0]
        adres, poz = odczytaj_adres_sieciowy(tresc, poz + 4)
        adres["czas"] = czas
        adresy.append(adres)
    return adresy