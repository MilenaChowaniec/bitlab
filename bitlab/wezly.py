"""Odkrywanie wezlow Bitcoina"""

import ipaddress
import socket
import time
import threading
import concurrent.futures
from .logi import log
from .polaczenie import PORT, Polaczenie

WATKI_CRAWL = 8
MAX_REJESTR = 100_000

DNS_SEEDS = [
    "seed.bitcoin.sipa.be",
    "dnsseed.bluematt.me",
    "dnsseed.bitcoin.dashjr.org",
    "seed.bitcoinstats.com",
    "seed.btc.petertodd.org",
]

STALE_WEZLY = [
    {"ip": "93.89.146.184", "port": PORT, "uslugi": 1},
    {"ip": "34.82.26.8", "port": PORT, "uslugi": 1},
    {"ip": "220.244.179.246", "port": PORT, "uslugi": 1},
    {"ip": "9.195.229.204", "port": PORT, "uslugi": 1}, 
]

def adres_sensowny(ip, port):
    if not 0 < int(port) <= 65535:
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_unspecified or a.is_multicast)

class RejestrAdresow:

    def __init__(self):

        self._adresy = {}
        self._zamek = threading.Lock()
    
    def dodaj(self, ip, port, uslugi=0, czas=None, zrodlo="nieznane"):

        klucz = (ip, int(port))
        teraz = int(time.time())
        znacznik = teraz if czas is None else min(int(czas), teraz + 600) 
        with self._zamek:
            istniejacy = self._adresy.get(klucz)
            if istniejacy is None:
                if len(self._adresy) >= MAX_REJESTR:
                    return
                self._adresy[klucz] = {
                    "ip": ip,
                    "port": int(port),
                    "uslugi": uslugi,
                    "czas": znacznik,
                    "zrodlo": zrodlo,
                }
            else:
                wiarygodne = not zrodlo.startswith(("dns", "stale"))
                if uslugi and (wiarygodne or not istniejacy["uslugi"]):
                    istniejacy["uslugi"] = uslugi
                if znacznik >= istniejacy["czas"]:
                    istniejacy["czas"] = znacznik
                istniejacy["zrodlo"] = zrodlo
    
    def dodaj_wiele(self, wpisy, zrodlo="addr"):

        for wpis in wpisy:
            if not adres_sensowny(wpis["ip"], wpis["port"]):
                continue
            self.dodaj(
                ip=wpis["ip"],
                port=wpis["port"],
                uslugi=wpis.get("uslugi", 0),
                czas=wpis.get("czas"),
                zrodlo=zrodlo,
            )

    def wszystkie(self):

        with self._zamek:
            kopie = [dict(w) for w in self._adresy.values()]
        return sorted(kopie, key=lambda w: w["czas"], reverse=True)
    
    def statystyki(self):
        """Podsumowanie rejestru"""

        wpisy = self.wszystkie()
        ipv6 = sum(1 for w in wpisy if ":" in w["ip"])
        zrodla = {}
        for w in wpisy:
            nazwa = w["zrodlo"].split(":")[0]
            zrodla[nazwa] = zrodla.get(nazwa, 0) + 1
        return {
            "wszystkie": len(wpisy),
            "ipv4": len(wpisy) - ipv6,
            "ipv6": ipv6,
            "pelne": sum(1 for w in wpisy if w["uslugi"] & 1),
            "ograniczone": sum(1 for w in wpisy if w["uslugi"] & 1024 and not w["uslugi"] & 1),
            "segwit": sum(1 for w in wpisy if w["uslugi"] & 8),
            "zrodla": zrodla,
        }
    
    def __len__(self):

        with self._zamek:
            return len(self._adresy)


def pobierz_z_dns_seed(seed, port=PORT, limit=20):

    wyniki = []
    widziane = set()
    try:
        wpisy = socket.getaddrinfo(seed, port, type=socket.SOCK_STREAM)
    except OSError as blad:
        log.warning(f"blad zapytania DNS do {seed}: {blad}")
        return wyniki

    for _, _, _, _, sockaddr in wpisy:
        ip = sockaddr[0]
        if ip not in widziane:
            widziane.add(ip)
            wyniki.append({
                "ip": ip,
                "port": port,
                "uslugi": 1,
                "czas": int(time.time()),
                "zrodlo": f"dns:{seed}",
            })
            if len(wyniki) >= limit:
                break
    return wyniki


def odkryj_wezly(rejestr, uzyj_dns=True, uzyj_stalych=True, seedy=None):

    nowe = []
    if uzyj_dns:
        for seed in (seedy or DNS_SEEDS):
            znalezione = pobierz_z_dns_seed(seed)
            rejestr.dodaj_wiele(znalezione, zrodlo=f"dns:{seed}")
            nowe.extend(znalezione)
    if uzyj_stalych:
        rejestr.dodaj_wiele(STALE_WEZLY, zrodlo="stale")
        nowe.extend(STALE_WEZLY)
    return nowe

def odpytaj_wezel(ip, port, petla, rejestr):

    p = Polaczenie(ip, port, petla)
    p.przy_adresach = lambda adresy: rejestr.dodaj_wiele(adresy, zrodlo=f"addr:{ip}:{port}")
    try:
        p.polacz()
        adresy = p.wyslij_getaddr()
        return {"ip": ip, "port": port, "program": p.version["nazwa"], "adresy": len(adresy), "blad": None}
    except (OSError, ValueError) as blad:
        return {"ip": ip, "port": port, "program": None, "adresy": 0, "blad": str(blad)}
    finally:
        p.rozlacz()


def wybierz_kandydatow(rejestr, ile, odpytane):

    kandydaci = []
    for w in rejestr.wszystkie():
        klucz = (w["ip"], w["port"])
        if ":" in w["ip"] or klucz in odpytane:
            continue
        kandydaci.append(klucz)
        if len(kandydaci) >= ile:
            break
    return kandydaci


def szukaj_wezlow(rejestr, petla, odpytane, ile=10, watki=WATKI_CRAWL, przy_wyniku=None):

    kandydaci = wybierz_kandydatow(rejestr, ile, odpytane)
    if not kandydaci:
        return []
    odpytane.update(kandydaci)

    wyniki = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(watki, len(kandydaci))) as pula:
        zadania = [pula.submit(odpytaj_wezel, ip, port, petla, rejestr) for ip, port in kandydaci]
        for zadanie in concurrent.futures.as_completed(zadania):
            wynik = zadanie.result()
            wyniki.append(wynik)
            if przy_wyniku is not None:
                przy_wyniku(wynik)
    return wyniki

def szukaj_rekurencyjnie(rejestr, petla, odpytane, ile=10, rundy=3, przy_wyniku=None):
    wszystkie = []
    for _ in range(rundy):
        wyniki = szukaj_wezlow(rejestr, petla, odpytane, ile, przy_wyniku=przy_wyniku)
        if not wyniki:
            break
        wszystkie += wyniki
    return wszystkie