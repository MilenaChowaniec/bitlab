"""Udawany wezel do testow"""

import socket
import threading
import time

from bitlab.wiadomosci import (
    odczytaj_pong, wytnij_wiadomosci, zbuduj_ping, zbuduj_version, zbuduj_wiadomosc,
)
from bitlab.adresy import zbuduj_addr
from bitlab.petla import PetlaZdarzen

LICZBA_PINGU_WEZLA = 777 # liczba w pingu, ktory wezel wysyla do nas


class UdawanyWezel:

    def __init__(self, wita=True, odpowiada_na_ping=True, pinguje_nas=False, rozlacza_po_przywitaniu=False, zajety_po_przywitaniu=0, adresy_dla_getaddr=None, oglasza_adres=None, wysyla_po_przywitaniu=b"", odpowiedzi=None):
        self.odpowiedzi = odpowiedzi or {} # nazwa wiadomosci od nas -> bajty (albo funkcja tresc -> bajty), ktore wezel odsyla
        self.wysyla_po_przywitaniu = wysyla_po_przywitaniu # dowolne bajty wysylane po verack
        self.odebrane_tresci = [] # (nazwa, tresc) wszystkich wiadomosci od nas
        self.wita = wita
        self.odpowiada_na_ping = odpowiada_na_ping
        self.pinguje_nas = pinguje_nas
        self.rozlacza_po_przywitaniu = rozlacza_po_przywitaniu
        self.zajety_po_przywitaniu = zajety_po_przywitaniu # ile sekund po przywitaniu nic nie czyta
        self.adresy_dla_getaddr = adresy_dla_getaddr 
        self.oglasza_adres = oglasza_adres
        self.odebrane = [] # nazwy wiadomosci, ktore dostal od nas
        self.pongi = [] # liczby z pongow, ktore dostal od nas
        self.rozlaczony = threading.Event() # dzwoni, gdy polaczenie sie skonczylo
        self.serwer = socket.create_server(("127.0.0.1", 0)) 
        self.port = self.serwer.getsockname()[1]
        threading.Thread(target=self._dzialaj, name="udawany-wezel", daemon=True).start()

    def zamknij(self):
        self.serwer.close()

    def _dzialaj(self):
        try:
            klient, adres = self.serwer.accept()
        except OSError:
            return # serwer zamkniety, zanim ktos sie polaczyl
        try:
            self._rozmawiaj(klient, adres)
        except OSError:
            pass # druga strona zamknela polaczenie
        finally:
            klient.close()
            self.rozlaczony.set()

    def _rozmawiaj(self, klient, adres):
        bufor = bytearray()
        while True:
            dane = klient.recv(65536)
            if not dane:
                return # nasz program sie rozlaczyl
            bufor += dane
            for nazwa, tresc in wytnij_wiadomosci(bufor):
                self.odebrane.append(nazwa)
                self.odebrane_tresci.append((nazwa, tresc))
                if nazwa in self.odpowiedzi:
                    odpowiedz = self.odpowiedzi[nazwa]
                    klient.sendall(odpowiedz(tresc) if callable(odpowiedz) else odpowiedz)

                if nazwa == "version" and self.wita:
                    # wezel odpowiada swoim version i verack
                    klient.sendall(zbuduj_version(adres[0], adres[1]) + zbuduj_wiadomosc("verack", b""))

                elif nazwa == "verack": # przywitanie skonczone
                    if self.rozlacza_po_przywitaniu:
                        time.sleep(0.2) 
                        return
                    if self.wysyla_po_przywitaniu:
                        klient.sendall(self.wysyla_po_przywitaniu)
                    if self.oglasza_adres:
                        klient.sendall(zbuduj_addr([self.oglasza_adres]))
                    if self.pinguje_nas:
                        klient.sendall(zbuduj_ping(LICZBA_PINGU_WEZLA))
                    if self.zajety_po_przywitaniu:
                        time.sleep(self.zajety_po_przywitaniu) # nie czyta: bufor systemu sie zapelnia

                elif nazwa == "ping" and self.odpowiada_na_ping:
                    klient.sendall(zbuduj_wiadomosc("pong", tresc))

                elif nazwa == "pong":
                    self.pongi.append(odczytaj_pong(tresc))

                elif nazwa == "getaddr" and self.adresy_dla_getaddr is not None:
                    klient.sendall(zbuduj_addr(self.adresy_dla_getaddr))

_petla = None

def wspolna_petla():
    global _petla
    if _petla is None:
        _petla = PetlaZdarzen()
        _petla.start()
    return _petla

def czekaj_az(warunek, limit=3):
    """Czeka, az warunek() bedzie prawdziwy"""
    koniec = time.monotonic() + limit
    while time.monotonic() < koniec:
        if warunek():
            return True
        time.sleep(0.02)
    return warunek()
