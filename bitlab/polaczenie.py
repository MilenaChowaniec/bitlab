"""Jedno polaczenie z wezlem Bitcoina"""

import errno     
import os     
import random  
import socket    
import threading  
import time    

from .logi import log
from .wiadomosci import (
    odczytaj_alert,
    odczytaj_block,
    odczytaj_headers,
    odczytaj_message,
    odczytaj_pong, odczytaj_version,
    odczytaj_reject,
    odczytaj_tx,
    odczytaj_wektory_inventories,
    wytnij_wiadomosci, zbuduj_alert, zbuduj_getblocks, zbuduj_getdata, zbuduj_getheaders,
    zbuduj_message, zbuduj_ping, zbuduj_reject,
    zbuduj_version, zbuduj_wiadomosc,
)
from .adresy import odczytaj_addr, zbuduj_getaddr

PORT = 8333 # port bitcoina
LIMIT_PINGU = 10 # ile sekund czekamy na pong od wezla
LIMIT_PRZYWITANIA = 10 # ile sekund czekamy na polaczenie TCP + version/verack
LIMIT_GETADDR = 10
LIMIT_HEADERS = 10
LACZENIE_TRWA = (0, errno.EINPROGRESS, errno.EWOULDBLOCK, 10035)


def blad_sieci(kod):
    """Zamienia numer bledu z gniazda na OSError z czytelnym opisem"""
    opis = getattr(socket, "errorTab", {}).get(kod) or os.strerror(kod)
    return OSError(kod, opis)


class Polaczenie:
    """Jedno polaczenie z wezlem Bitcoina i wszystko, co o nim wiemy

    Stan polaczenia:
      "nowe"- obiekt utworzony
      "laczenie"- czekamy, az system zestawi polaczenie TCP
      "witanie" - TCP jest, wymieniamy version/verack
      "gotowe" - przywitani
      "zamkniete" - koniec
    """

    def __init__(self, adres, port, petla):
        self.adres = adres 
        self.port = port
        self.petla = petla # petla zdarzen, ktora bedzie pilnowac naszego gniazda
        self.gniazdo = None 
        self.stan = "nowe"
        self.blad = None # dlaczego polaczenie sie zakonczylo 
        self.bufor = bytearray() 
        self.kolejka = bytearray() 
        self.version = None # slownik z danymi wezla z jego wiadomosci version
        self.odebrane = 0 
        self.pingi = 0 
        self.ostatni_ping = None 

        # Do przywitania:
        self._dostalem_verack = False # czy wezel potwierdzil nasz version
        self._przywitany = threading.Event() # watek sieci dzwoni nim, gdy przywitanie sie skonczy

        # Do pomiaru pingu:
        self._ping_liczba = None # liczba wyslana w naszym pingu
        self._ping_start = None # kiedy wyslalismy ping (odczyt stopera)
        self._dzwonek = threading.Event() # watek sieci dzwoni nim, gdy przyjdzie pong na nasz ping
        self.przy_adresach = None
        self.adresy_getaddr = []
        self._czekam_na_addr = False
        self._addr_dzwonek = threading.Event()
        self.ostatnie_inventory = []
        self.ostatnie_naglowki = []
        self.ostatnia_message = None
        self.ostatni_reject = None
        self.ostatni_alert = None
        self.ostatnia_tx = None
        self.ostatni_block = None
        self._headers_dzwonek = threading.Event()

    @property
    def aktywne(self):
        """Czy polaczenie trwa i jestesmy przywitani"""
        return self.stan == "gotowe"

    #  wolane z watku glownego (polecenia)

    def polacz(self):
        """Zleca petli polaczenie i przywitanie, i czeka, az sie skonczy"""

        rodzina, _, _, _, adres_ip = socket.getaddrinfo(self.adres, self.port, type=socket.SOCK_STREAM)[0]

        # samo laczenie robi watek sieci
        self.petla.zlec(self._zacznij, rodzina, adres_ip)

        if not self._przywitany.wait(LIMIT_PRZYWITANIA):
            self.petla.zlec(self._zamknij).wait(2) # za dlugo - zamykamy
            raise TimeoutError(f"brak przywitania w ciagu {LIMIT_PRZYWITANIA} s")


        if not self.aktywne:
            raise ConnectionError(self.blad)

    def rozlacz(self):
        """Zamyka polaczenie"""
        zrobione = self.petla.zlec(self._zamknij)
        zrobione.wait(2) 

    def wyslij_ping(self):
        """Zleca wyslanie pingu i czeka na pong """

        self._dzwonek.clear() 
        self.petla.zlec(self._zacznij_ping, random.getrandbits(64)) 

        zadzwonil = self._dzwonek.wait(LIMIT_PINGU) # glowny watek sie zatrymuje i czeka na dzwonek

        if zadzwonil and self.aktywne:
            return self.ostatni_ping

        log.warning(f"brak pong od {self.adres} w ciagu {LIMIT_PINGU} s")
        return None # pong nie przyszedl albo polaczenie sie zerwalo

    #  wolane przez petle zdarzen 
    def wyslij_getaddr(self):
        """Wysyla getaddr, czek na addr, zwraca liste adresow
        """
        if not self.aktywne: 
            return []
        self._addr_dzwonek.clear()
        self.petla.zlec(self._zacznij_getaddr)
        self._addr_dzwonek.wait(LIMIT_GETADDR)
        self.petla.zlec(self._skoncz_getaddr).wait(2)

        adresy = list(self.adresy_getaddr)
        if not adresy:
            log.warning(f"nie ma addr od {self.adres} przez {LIMIT_GETADDR} s")
        return adresy
    
    def mozna_czytac(self):
        """Wola ja petla zdarzen, gdy w gniezdzie pojawily sie bajty"""
        try:
            dane = self.gniazdo.recv(65536) 
            if not dane: 
                raise ConnectionError("wezel zamknal polaczenie")
            self.bufor += dane # dokladamy na koniec bufora
            # wycinamy z bufora wszystkie CALE wiadomosci
            for nazwa, tresc in wytnij_wiadomosci(self.bufor):
                log.debug(f"odebrano od wezla: {nazwa} ({24 + len(tresc)} B)") # 24 B to naglowek
                self._obsluz(nazwa, tresc)
        except BlockingIOError:
            return 
        except (OSError, ValueError) as blad: 
            self._zakoncz(blad)

    def mozna_pisac(self):
        """Wola ja petla zdarzen, gdy mozna pisac do gniazda"""

        if self.stan == "laczenie":
            kod = self.gniazdo.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) # 0 = udalo sie
            if kod != 0: 
                self._zakoncz(blad_sieci(kod))
                return
            log.debug(f"polaczenie TCP z {self.adres}:{self.port} otwarte")
            self.stan = "witanie"
            self._wyslij(zbuduj_version(self.ip, self.port)) # pierwsza wiadomosc: nasz version
            return

        self._wypchnij()

    #  wewnetrzne (watek sieci)

    def wyslij_getdata(self, wektory):
        if not self.aktywne:
            return False
        self.petla.zlec(self._wyslij, zbuduj_getdata(wektory))
        return True

    def wyslij_getblocks(self, locatory, hash_stop="0" * 64):
        if not self.aktywne:
            return False
        self.petla.zlec(self._wyslij, zbuduj_getblocks(locatory, hash_stop))
        return True

    def pobierz_headers(self, locatory, hash_stop="0" * 64):
        if not self.aktywne:
            return []
        self._headers_dzwonek.clear()
        self.petla.zlec(self._zacznij_getheaders, locatory, hash_stop)
        self._headers_dzwonek.wait(LIMIT_HEADERS)
        return list(self.ostatnie_naglowki)

    def wyslij_message(self, tekst):
        if not self.aktywne:
            return False
        self.petla.zlec(self._wyslij, zbuduj_message(tekst))
        return True

    def wyslij_reject(self, komenda, kod, powod, dane=b""):
        if not self.aktywne:
            return False
        self.petla.zlec(self._wyslij, zbuduj_reject(komenda, kod, powod, dane))
        return True

    def wyslij_alert(self, payload=b"", podpis=b""):
        if not self.aktywne:
            return False
        self.petla.zlec(self._wyslij, zbuduj_alert(payload, podpis))
        return True

    def _zacznij(self, rodzina, adres_ip):
        """Otwiera nieblokujace gniazdo i zaczyna laczenie"""
        self.ip = adres_ip[0] 
        try:
            self.gniazdo = socket.socket(rodzina, socket.SOCK_STREAM) 
            self.gniazdo.setblocking(False) 
            kod = self.gniazdo.connect_ex(adres_ip) # zaczyna laczenie i od razu wraca
            if kod not in LACZENIE_TRWA:
                raise blad_sieci(kod) 
        except OSError as blad:
            self._zakoncz(blad)
            return

        self.stan = "laczenie"
        self.petla.pilnuj(self) 
        self.petla.chce_pisac(self, True) 

    def _obsluz(self, nazwa, tresc):
        """Reaguje na jedna wiadomosc od wezla"""

        # przywitanie
        if self.stan == "witanie":
            if nazwa == "version": # jesli otrzymalismy version
                self.version = odczytaj_version(tresc)
                self._wyslij(zbuduj_wiadomosc("verack", b"")) # verack ma pusta tresc
            elif nazwa == "verack":
                self._dostalem_verack = True
            else:
                log.debug(f"   nieznana wiadomosć '{nazwa}', pomijam")

            if self.version is not None and self._dostalem_verack: # mamy oba = przywitani
                self.stan = "gotowe"
                log.info(f"przywitanie z {self.adres}:{self.port} zakonczone "
                         f"({self.version['nazwa']}, {self.version['wysokosc']} blokow)")
                self._przywitany.set() # budzimy watek glowny czekajacy w polacz()
            return

        self.odebrane += 1

        if nazwa == "ping": # odsylamy pong z ta sama liczba
            self._wyslij(zbuduj_wiadomosc("pong", tresc))
            self.pingi += 1

        elif nazwa == "pong": # odpowiedz na nasz ping
            # sprawdzamy, czy to odpowiedz na NASZ ostatni ping
            if odczytaj_pong(tresc) == self._ping_liczba:
                self.ostatni_ping = time.perf_counter() - self._ping_start 
                self._ping_liczba = None 
                log.debug(f"   pong pasuje do naszego pingu, czas {self.ostatni_ping * 1000:.0f} ms")
                self._dzwonek.set() 
            else:
                log.debug("   pong nie pasuje do naszego pingu")
        elif nazwa == "addr":
            self._obsluz_addr(tresc)
        elif nazwa in ("inv", "getdata"):
            self._obsluz_inventory(nazwa, tresc)
        elif nazwa == "headers":
            self._obsluz_headers(tresc)
        elif nazwa == "message":
            self._obsluz_message(tresc)
        elif nazwa == "reject":
            self._obsluz_reject(tresc)
        elif nazwa == "alert":
            self._obsluz_alert(tresc)
        elif nazwa == "tx":
            self._obsluz_tx(tresc)
        elif nazwa == "block":
            self._obsluz_block(tresc)
        else:
            log.debug(f"   nieznana wiadomosć '{nazwa}'")

    def _obsluz_addr(self, tresc):
        """lista adresow innych wezlow """
        try:
            adresy = odczytaj_addr(tresc)
        except ValueError as blad:
            log.warning(f"uszkodzony addr od {self.adres}: {blad}")
            return
        log.debug(f"   addr: {len(adresy)} adresow")

        if self.przy_adresach is not None:
            try:
                self.przy_adresach(adresy)
            except Exception:
                log.exception("blad w przy_adresach")

        if self._czekam_na_addr:
            self.adresy_getaddr += adresy
            if len(adresy) > 1:
                self._addr_dzwonek.set()

    def _obsluz_inventory(self, nazwa, tresc):
        try:
            wektory = odczytaj_wektory_inventories(tresc)
        except ValueError as blad:
            log.warning(f"uszkodzone {nazwa} od {self.adres}: {blad}")
            return
        self.ostatnie_inventory = wektory
        log.debug(f"   {nazwa}: {len(wektory)} pozycji")

    def _obsluz_headers(self, tresc):
        try:
            naglowki = odczytaj_headers(tresc)
        except ValueError as blad:
            log.warning(f"uszkodzone headers od {self.adres}: {blad}")
            return
        self.ostatnie_naglowki = naglowki
        log.debug(f"   headers: {len(naglowki)} naglowkow")
        self._headers_dzwonek.set()

    def _obsluz_message(self, tresc):
        try:
            tekst = odczytaj_message(tresc)
        except ValueError as blad:
            log.warning(f"uszkodzone message od {self.adres}: {blad}")
            return
        self.ostatnia_message = tekst
        log.debug(f"   message: {tekst[:120]}")

    def _obsluz_reject(self, tresc):
        try:
            dane = odczytaj_reject(tresc)
        except ValueError as blad:
            log.warning(f"uszkodzone reject od {self.adres}: {blad}")
            return
        self.ostatni_reject = dane
        log.debug(f"   reject: {dane['komenda']} kod={dane['kod']} powod={dane['powod']}")

    def _obsluz_alert(self, tresc):
        try:
            dane = odczytaj_alert(tresc)
        except ValueError as blad:
            log.warning(f"uszkodzone alert od {self.adres}: {blad}")
            return
        self.ostatni_alert = dane
        log.debug(f"   alert: payload={len(dane['payload'])}B podpis={len(dane['podpis'])}B")

    def _obsluz_tx(self, tresc):
        try:
            tx = odczytaj_tx(tresc)
        except ValueError as blad:
            log.warning(f"uszkodzone tx od {self.adres}: {blad}")
            return
        self.ostatnia_tx = tx
        log.debug(f"   tx: {tx['hash']} wejscia={tx['wejscia']} wyjscia={tx['wyjscia']}")

    def _obsluz_block(self, tresc):
        try:
            blok = odczytaj_block(tresc)
        except ValueError as blad:
            log.warning(f"uszkodzone block od {self.adres}: {blad}")
            return
        self.ostatni_block = blok
        log.debug(f"   block: {blok['hash']} tx={blok['tx_count']}")

    def _zacznij_getaddr(self):
        """Wysyla getaddr"""
        if not self.aktywne:
            return
        self.adresy_getaddr = []
        self._czekam_na_addr = True
        self._wyslij(zbuduj_getaddr())

    def _skoncz_getaddr(self):
        self._czekam_na_addr = False

    def _zacznij_getheaders(self, locatory, hash_stop):
        if not self.aktywne:
            return
        self.ostatnie_naglowki = []
        self._wyslij(zbuduj_getheaders(locatory, hash_stop))

    def _zacznij_ping(self, liczba):
        """Wysyla nasz ping"""
        if not self.aktywne: 
            return
        self._ping_liczba = liczba 
        self._ping_start = time.perf_counter() 
        self._wyslij(zbuduj_ping(liczba))

    def _wyslij(self, bajty):
        """Wklada wiadomosc do kolejki wysylania i wysyla z niej tyle, ile sie da"""
        nazwa = bajty[4:16].rstrip(b"\x00").decode() # nazwa wiadomosci z naglowka, do logu
        self.kolejka += bajty # na koniec kolejki
        log.debug(f"do kolejki: {nazwa} ({len(bajty)} B)")
        self._wypchnij()

    def _wypchnij(self):
        """Wysyla z poczatku kolejki tyle bajtow, ile system przyjmie"""
        try:
            wyslano = self.gniazdo.send(self.kolejka) 
            del self.kolejka[:wyslano] # wyslane wyrzucamy z kolejki
            log.debug(f"wyslano do wezla {wyslano} B, w kolejce zostalo {len(self.kolejka)} B")
        except BlockingIOError:
            pass 
        except OSError as blad:
            self._zakoncz(blad)
            return

        self.petla.chce_pisac(self, len(self.kolejka) > 0)

    def _zamknij(self):
        """Zamyka polaczenie """
        if self.stan == "zamkniete":
            return # juz zamkniete
        byl_gotowy = self.aktywne # zapamietujemy przed sprzataniem, bo potem stan to "zamkniete"
        self._sprzatnij()
        if byl_gotowy:
            log.info(f"rozlaczono z wezlem: {self.adres}:{self.port}")

    def _zakoncz(self, blad):
        """Sprzatanie po bledzie albo po tym, jak wezel sie rozlaczyl"""
        if self.stan == "zamkniete":
            return
        byl_gotowy = self.aktywne
        self.blad = blad 
        self._sprzatnij()
        if byl_gotowy: # rozlaczenie w trakcie rozmowy
            log.warning(f"wezel {self.adres} zakonczyl polaczenie: {blad}")
        else: # nieudane laczenie
            log.debug(f"nie udalo sie polaczyc/przywitac z {self.adres}: {blad}")

    def _sprzatnij(self):
        """Wspolna czesc zamykania"""
        self.stan = "zamkniete"
        if self.gniazdo is not None: 
            self.petla.przestan_pilnowac(self) # najpierw wyrejestrowac, potem zamknac
            self.gniazdo.close()
        self._przywitany.set() 
        self._dzwonek.set() 
        self._addr_dzwonek.set()
        self._headers_dzwonek.set()

