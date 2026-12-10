"""shell, gdzie wpisuje sie polecenia"""

import sys   
import time 

from collections import Counter
from . import logi                             
from .logi import log                          
from .petla import PetlaZdarzen                
from .bloki import lancuch, sprawdz_blok, sprawdz_naglowki
from .magazyn import magazyn
from .polaczenie import LIMIT_BLOKU, LIMIT_GETADDR, LIMIT_PINGU, LIMIT_TX, PORT, Polaczenie
from .skrypty import opisz_skrypt  
from .wiadomosci import MAX_HEADERS, TYP_INVENTORY, odczytaj_tx, opisz_uslugi           
from .wezly import WATKI_CRAWL, RejestrAdresow, odkryj_wezly, szukaj_rekurencyjnie, szukaj_wezlow
# wszystkie polaczenia: numer -> Polaczenie
polaczenia = {}
nastepny_numer = 1 # numer, ktory dostanie kolejne polaczenie

petla = PetlaZdarzen()

rejestr = RejestrAdresow()
odpytane = set()
programy = Counter()

def usun_zerwane():
    """Wyrzuca z listy polaczenia, ktore sie zakonczyly """
    for numer, p in list(polaczenia.items()):
        if not p.aktywne: # wezel nas rozlaczyl albo wystapil blad
            print(f"polaczenie nr {numer} ({p.adres}:{p.port}) zostalo zakonczone")
            del polaczenia[numer]


def wybierz_polaczenie(argumenty):
    """Zwraca polaczenie wskazane numerem w argumentach albo jedyne, jakie jest"""
    usun_zerwane() # najpierw sprzatamy, zeby nie wybrac martwego polaczenia

    if not polaczenia: # slownik pusty: nie ma z czego wybierac
        print("nie jestes polaczony z zadnym wezlem (wpisz: connect <adres>)")
        return None

    if not argumenty: # bez numeru
        if len(polaczenia) == 1:
            return next(iter(polaczenia.values())) # jedyne polaczenie
        print(f"masz {len(polaczenia)} polaczenia, podaj numer: {', '.join(map(str, polaczenia))}"
              " (lista: status)")
        return None

    # jesli nie ma takiego polaczenia
    if not argumenty[0].isdigit() or int(argumenty[0]) not in polaczenia:
        print(f"nie ma polaczenia nr {argumenty[0]} (lista: status)")
        return None
    return polaczenia[int(argumenty[0])]


def wypisz_version(w):
    """Wypisuje dane z wiadomosci version w konsoli"""

    print(f"  program wezla: {w['nazwa']}")           
    print(f"  wersja protokolu: {w['wersja']}")       
    print(f"  liczba blokow: {w['wysokosc']}")       
    print(f"  uslugi: {w['uslugi']}")                
    for opis in opisz_uslugi(w["uslugi"]):      
        print(f"                    - {opis}")
    print(f"  zegar wezla: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(w['czas']))}")
    print(f"  widzi nas jako: {w['widzi_nas']['ip']} port {w['widzi_nas']['port']}")


# polecenia

def polecenie_connect(argumenty):
    global nastepny_numer # to sprawi, ze bedziemy edytowac ta sama zmienna caly czas

    if len(argumenty) not in (1, 2): # jesli polecenie jest blednie wpisane, tzn samo "connect"
        print("popraw polecenie, poprawne uzycie: connect <adres> [port]")
        return

    adres = argumenty[0] # adres wezla

    port = PORT # port bitcoina

    if len(argumenty) == 2: # uzytkownik podal tez port
        if not argumenty[1].isdigit(): # port sklada sie z samych cyfr
            print(f"port sklada sie z samych cyfr, niepoprawny port: {argumenty[1]}")
            return

        port = int(argumenty[1])

    usun_zerwane()
    for numer, p in polaczenia.items(): # z tym samym wezlem drugi raz sie nie laczymy
        if p.adres == adres and p.port == port:
            print(f"juz jestes polaczony z {adres}:{port} (polaczenie nr {numer})")
            return

    print(f"laczenie z wezlem: {adres}:{port} ... ")
    nowe = Polaczenie(adres, port, petla) # tworzenie obiektu Polaczenie, ktore zawiera wszystkie dane, w razie nieudanego polaczenia
   # kazdy addr od tego wezla (nie tylko odpowiedz na getaddr) trafia do rejestru
    nowe.przy_adresach = lambda adresy: rejestr.dodaj_wiele(adresy, zrodlo=f"addr:{adres}:{port}")
   
    try:
         
        # polacz() czeka, az skonczy sie przywitanie (version/verack) albo minie limit czasu
        nowe.polacz()
    except (OSError, ValueError) as blad:
        log.error(f"nie udalo sie polaczyc z wezlem: {adres}:{port}: {blad}")
        return

    numer = nastepny_numer
    nastepny_numer += 1
    polaczenia[numer] = nowe # dopisujemy do listy polaczen
    print(f"--- polaczenie nr {numer}, version wezla:")
    wypisz_version(nowe.version) # dane, ktore wezel przyslal o sobie przy przywitaniu
    rejestr.dodaj(nowe.ip, port, uslugi=nowe.version["uslugi"], zrodlo="version")

def polecenie_status(argumenty):
    if not argumenty: # bez numeru: lista wszystkich polaczen
        usun_zerwane()
        if not polaczenia:
            print("nie jestes polaczony z zadnym wezlem")
            return
        if len(polaczenia) > 1: 
            adresy = {numer: f"{p.adres}:{p.port}" for numer, p in polaczenia.items()}
            szer = max(len(a) for a in adresy.values()) 
            print(f" nr  {'adres':<{szer}}  {'program wezla':<24}  ping")
            for numer, p in polaczenia.items():
                ping = "-" if p.ostatni_ping is None else f"{p.ostatni_ping * 1000:.0f} ms"
                print(f" {numer:>2}  {adresy[numer]:<{szer}}  {p.version['nazwa']:<24}  {ping}")
            print("szczegoly jednego polaczenia: status <nr>")
            return

    polaczenie = wybierz_polaczenie(argumenty) # numer z argumentu albo jedyne polaczenie
    if polaczenie is None:
        return

    print(f"polaczony z {polaczenie.adres}:{polaczenie.port}")
    print(f"  po przywitaniu odebrano {polaczenie.odebrane} wiadomosci, "
          f"odpowiedziano na {polaczenie.pingi} pingow")

    if polaczenie.ostatni_ping is None:
        print("  ostatni ping: jeszcze nie wyslano zadnego (wpisz: ping)")
    else:
        print(f"  ostatni ping: {polaczenie.ostatni_ping * 1000:.0f} ms")
    wypisz_version(polaczenie.version)


def polecenie_ping(argumenty):
    polaczenie = wybierz_polaczenie(argumenty) # numer z argumentu albo jedyne polaczenie
    if polaczenie is None:
        return

    print(f"wyslano ping do {polaczenie.adres}, czekam na pong...")

    try:
        czas = polaczenie.wyslij_ping()
    except OSError as blad:
        log.error(f"nie udalo sie wyslac pingu: {blad}")
        return

    if czas is not None: # pong przyszedl
        print(f"pong odebrany, czas odpowiedzi: {czas * 1000:.0f} ms")
    elif not polaczenie.aktywne: # w trakcie czekania wezel nas rozlaczyl
        print("polaczenie zostalo zerwane, zanim przyszedl pong")
    else: # polaczenie dziala, ale wezel nie odpowiedzial na czas
        print(f"brak odpowiedzi w ciagu {LIMIT_PINGU} sekund")

def polecenie_seeds(argumenty):
    przed = len(rejestr)
    print("pytam seedy DNS i dopisuje liste wezlow wpisanych na stale")
    odkryj_wezly(rejestr)
    print(f"nowych adresow: {len(rejestr) - przed}, wszystkie adresy razem w rejestrze: {len(rejestr)} (lista: peers)")


def polecenie_getaddr(argumenty):
    polaczenie = wybierz_polaczenie(argumenty)
    if polaczenie is None:
        return

    przed = len(rejestr)
    print(f"wyslano getaddr do {polaczenie.adres}, czekam na addr")
    adresy = polaczenie.wyslij_getaddr()

    if adresy:
        print(f"addr odebrany: {len(adresy)} adresow, nowych w rejestrze: {len(rejestr) - przed}"
              f" (razem {len(rejestr)}, lista: peers)")
    elif not polaczenie.aktywne:
        print("polaczenie zostalo zerwane przed addr")
    else:
        print(f"brak addr przez {LIMIT_GETADDR} sekund "
              "(wezel odpowiada na getaddr tylko raz na polaczenie. Przetestuj inny wezel)")


def polecenie_peers(argumenty):
    ile = 20
    if argumenty:
        if not argumenty[0].isdigit() or int(argumenty[0]) == 0:
            print("Popraw polecenie. Jak poprawnie uzyc: peers [ile]")
            return
        ile = int(argumenty[0])

    if not len(rejestr):
        print("Pusty rejestr adresow")
        return

    print(f"poznane adresy: {len(rejestr)}, najnowsze {min(ile, len(rejestr))}:")
    for nr, w in enumerate(rejestr.wszystkie()[:ile], 1):
        czas = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(w["czas"]))
        print(f" {nr:>3}  {w['ip']:<40} {w['port']:<6} {czas}  uslugi: {w['uslugi']:<5} {w['zrodlo']}")
    print("polaczenie z adresem z listy: connect <ip> [port]")

def polecenie_crawl(argumenty):
    
    ile, rundy = 10, 1
    try:
        if len(argumenty) > 2:
            raise ValueError
        if argumenty:
            ile = int(argumenty[0])
        if len(argumenty) == 2:
            rundy = int(argumenty[1])
        if ile < 1 or rundy < 1:
            raise ValueError
    except ValueError:
        print("popraw polecenie, poprawne uzycie: crawl [ile] [rundy]")
        return
    if not len(rejestr):
        print("rejestr jest pusty (trzeba wpisac seeds)")
        return

    def pokaz(w): 
        if w["blad"] is None:
            print(f"  {w['ip']}:{w['port']}  {w['program']}  adresow: {w['adresy']}")
        else:
            print(f"  {w['ip']}:{w['port']}  brak polaczenia ({w['blad'][:60]})")

    przed = len(rejestr)
    print(f"odpytuje do {ile} wezlow z rejestru (po {WATKI_CRAWL} naraz)")
    wyniki = szukaj_rekurencyjnie(rejestr, petla, odpytane, ile, rundy, pokaz)
    
    if not wyniki:
        print("nie ma juz nieodpytanych adresow IPv4 (nalezy wpisac seeds albo getaddr)")
        return
    odpowiedzialo = [w for w in wyniki if w["blad"] is None]
    programy.update(w["program"] for w in odpowiedzialo)
    print(f"odpowiedzialo {len(odpowiedzialo)} z {len(wyniki)}, nowych adresow w rejestrze: "
          f"{len(rejestr) - przed} (razem {len(rejestr)}, podsumowanie: stats)")


def polecenie_stats(argumenty):
    if not len(rejestr):
        print("rejestr jest pusty (nalezy wpisac seeds albo getaddr)")
        return

    st = rejestr.statystyki()
    print(f"adresow w rejestrze: {st['wszystkie']} (IPv4: {st['ipv4']}, IPv6: {st['ipv6']})")
    print(f"  z calym lancuchem blokow (NETWORK): {st['pelne']}")
    print(f"  przyciete, tylko ostatnie bloki: {st['ograniczone']}")
    print(f"  z SegWit: {st['segwit']}")
    print("  (uslugi adresow z DNS i listy stalej sa tylko zalozone, nie sprawdzone)")
    print("  zrodlo ostatniej wiadomosci o adresie:")
    for zrodlo, ile in sorted(st["zrodla"].items(), key=lambda para: -para[1]):
        print(f"    {zrodlo:<8} {ile}")

    if programy:
        print(f"  programy wezli (z version, {sum(programy.values())} wezlow odpytanych przez crawl):")
        for nazwa, ile in programy.most_common(5):
            print(f"    {nazwa:<28} {ile}")


def _czy_hash(hash_hex):
    if len(hash_hex) != 64:
        return False
    try:
        bytes.fromhex(hash_hex)
    except ValueError:
        return False
    return True


def _rozdziel_numer(argumenty, tylko_istniejacy=False):
    """Oddziela numer polaczenia [nr] od reszty argumentow

    Pierwszy argument jest numerem polaczenia, gdy sklada sie z samych cyfr i jest krotszy
    niz hash (64 znaki). Przy tylko_istniejacy=True (message, alert) numerem jest tylko numer
    istniejacego polaczenia, bo tekst albo payload tez moga zaczynac sie od liczby.
    Zwraca ([numer] albo [], reszta) - pierwsza czesc idzie prosto do wybierz_polaczenie().
    """
    if argumenty and argumenty[0].isdigit() and len(argumenty[0]) < 64:
        if not tylko_istniejacy or int(argumenty[0]) in polaczenia:
            return argumenty[:1], argumenty[1:]
    return [], argumenty


def polecenie_inv(argumenty):
    numer, argumenty = _rozdziel_numer(argumenty)
    if len(argumenty) == 1:
        print("popraw polecenie, poprawne uzycie: inv [nr] albo inv [nr] <tx|block> <hash> [hash...]")
        return
    polaczenie = wybierz_polaczenie(numer)
    if polaczenie is None:
        return

    if argumenty: # wysylamy inv: "mam te bloki/transakcje"
        typ = argumenty[0].lower()
        if typ not in ("tx", "block"):
            print("typ musi byc tx albo block")
            return
        hashe = [h.lower() for h in argumenty[1:]]
        if not all(_czy_hash(h) for h in hashe):
            print("kazdy hash musi miec 64 znaki hex")
            return
        if not polaczenie.wyslij_inv([{"typ": typ, "hash": h} for h in hashe]):
            print("polaczenie nie jest aktywne")
            return
        print(f"wyslano inv: {len(hashe)} x {typ}")
        mamy = magazyn.tx if typ == "tx" else magazyn.block
        if not all(mamy(h) for h in hashe):
            print(f"uwaga: nie wszystkie ogloszone obiekty sa w magazynie - na getdata o nie wezel dostanie notfound")
        return

    wektory = polaczenie.ostatnie_inventory
    if not wektory:
        print("brak odebranej wiadomosci inv/getdata na tym polaczeniu")
    else:
        print(f"ostatnie inventory: {len(wektory)} pozycji")
        for i, wektor in enumerate(wektory[:20], 1):
            print(f" {i:>3}  {wektor['typ_nazwa']:<7} {wektor['hash']}")
        if len(wektory) > 20:
            print(f" ... i jeszcze {len(wektory) - 20}")
    print(f"transakcji ogloszonych przez wezel: {len(polaczenie.ogloszone_tx)} (najnowsza: tx)")


def polecenie_getdata(argumenty):
    numer, argumenty = _rozdziel_numer(argumenty)
    if not (1 <= len(argumenty) <= 2):
        print("popraw polecenie, poprawne uzycie: getdata [nr] <hash> [typ]")
        return
    polaczenie = wybierz_polaczenie(numer)
    if polaczenie is None:
        return

    hash_hex = argumenty[0].lower()
    if not _czy_hash(hash_hex):
        print("hash musi miec 64 znaki hex")
        return

    typ = argumenty[1].lower() if len(argumenty) == 2 else "block"
    if typ not in TYP_INVENTORY:
        print(f"nieznany typ: {typ} (dostepne: {', '.join(TYP_INVENTORY)})")
        return

    ok = polaczenie.wyslij_getdata([{"typ": typ, "hash": hash_hex}])
    if not ok:
        print("polaczenie nie jest aktywne")
        return
    print(f"wyslano getdata: typ={typ}, hash={hash_hex}")


def polecenie_getblocks(argumenty):
    numer, argumenty = _rozdziel_numer(argumenty)
    if not (1 <= len(argumenty) <= 2):
        print("popraw polecenie, poprawne uzycie: getblocks [nr] <hash_locator> [hash_stop]")
        return
    polaczenie = wybierz_polaczenie(numer)
    if polaczenie is None:
        return

    locator = argumenty[0].lower()
    stop = argumenty[1].lower() if len(argumenty) == 2 else "0" * 64
    if not _czy_hash(locator) or not _czy_hash(stop):
        print("hash_locator i hash_stop musza miec po 64 znaki hex")
        return

    ok = polaczenie.wyslij_getblocks([locator], stop)
    if not ok:
        print("polaczenie nie jest aktywne")
        return
    print("wyslano getblocks")


def polecenie_getheaders(argumenty):
    numer, argumenty = _rozdziel_numer(argumenty)
    if not (1 <= len(argumenty) <= 2):
        print("popraw polecenie, poprawne uzycie: getheaders [nr] <hash_locator> [hash_stop]")
        return
    polaczenie = wybierz_polaczenie(numer)
    if polaczenie is None:
        return

    locator = argumenty[0].lower()
    stop = argumenty[1].lower() if len(argumenty) == 2 else "0" * 64
    if not _czy_hash(locator) or not _czy_hash(stop):
        print("hash_locator i hash_stop musza miec po 64 znaki hex")
        return

    print("wyslano getheaders, czekam na odpowiedz...")
    naglowki = polaczenie.pobierz_headers([locator], stop)
    if not naglowki:
        print("brak wiadomosci headers")
        return
    print(f"odebrano headers: {len(naglowki)}")
    for i, naglowek in enumerate(naglowki[:10], 1):
        print(f" {i:>3}  {naglowek['hash']}  czas={naglowek['czas']} nonce={naglowek['nonce']}")
    if len(naglowki) > 10:
        print(f" ... i jeszcze {len(naglowki) - 10}")


def polecenie_message(argumenty):
    numer, argumenty = _rozdziel_numer(argumenty, tylko_istniejacy=True)
    polaczenie = wybierz_polaczenie(numer)
    if polaczenie is None:
        return

    if not argumenty:
        if polaczenie.ostatnia_message is None:
            print("brak odebranej wiadomosci message na tym polaczeniu")
            return
        print(f"ostatnia wiadomosc message: {polaczenie.ostatnia_message}")
        return

    tekst = " ".join(argumenty)
    if not polaczenie.wyslij_message(tekst):
        print("polaczenie nie jest aktywne")
        return
    print(f"wyslano message: {tekst}")


def polecenie_reject(argumenty):
    numer, argumenty = _rozdziel_numer(argumenty)
    polaczenie = wybierz_polaczenie(numer)
    if polaczenie is None:
        return

    if not argumenty:
        if polaczenie.ostatni_reject is None:
            print("brak odebranej wiadomosci reject na tym polaczeniu")
            return
        odrzucono = polaczenie.ostatni_reject
        print(f"ostatni reject: komenda={odrzucono['komenda']} kod={odrzucono['kod']} powod={odrzucono['powod']}")
        if odrzucono["dane"]:
            print(f"dane: {odrzucono['dane'].hex()}")
        return

    if len(argumenty) < 3:
        print("popraw polecenie, poprawne uzycie: reject [nr] <komenda> <kod> <powod>")
        return
    komenda = argumenty[0]
    if not argumenty[1].isdigit():
        print("kod reject musi byc liczba 0..255")
        return
    kod = int(argumenty[1])
    if not 0 <= kod <= 255:
        print("kod reject musi byc liczba 0..255")
        return
    powod = " ".join(argumenty[2:])
    if not polaczenie.wyslij_reject(komenda, kod, powod):
        print("polaczenie nie jest aktywne")
        return
    print(f"wyslano reject: komenda={komenda} kod={kod} powod={powod}")


def polecenie_alert(argumenty):
    numer, argumenty = _rozdziel_numer(argumenty, tylko_istniejacy=True)
    polaczenie = wybierz_polaczenie(numer)
    if polaczenie is None:
        return

    if not argumenty:
        if polaczenie.ostatni_alert is None:
            print("brak odebranej wiadomosci alert na tym polaczeniu")
            return
        alert = polaczenie.ostatni_alert
        print(f"ostatni alert: payload={len(alert['payload'])}B podpis={len(alert['podpis'])}B")
        if alert["payload"]:
            print(f"payload(hex): {alert['payload'].hex()}")
        return

    payload = argumenty[0]
    podpis = argumenty[1] if len(argumenty) > 1 else ""
    try:
        payload_b = bytes.fromhex(payload)
        podpis_b = bytes.fromhex(podpis) if podpis else b""
    except ValueError:
        print("payload i podpis musza byc hex")
        return

    if not polaczenie.wyslij_alert(payload_b, podpis_b):
        print("polaczenie nie jest aktywne")
        return
    print(f"wyslano alert: payload={len(payload_b)}B podpis={len(podpis_b)}B")


def btc(satoshi):
    """Kwota w satoshi jako tekst w BTC (bez bledow zaokraglen float)"""
    znak = "-" if satoshi < 0 else ""
    satoshi = abs(satoshi)
    return f"{znak}{satoshi // 100_000_000}.{satoshi % 100_000_000:08d} BTC"


def wypisz_tx(tx, ile=10):
    print(f"tx: {tx['hash']}")
    print(f"  wersja={tx['wersja']} segwit={'tak' if tx['segwit'] else 'nie'} rozmiar={tx['rozmiar']} B "
          f"waga={tx['waga']} lock_time={tx['lock_time']}")
    print(f"  wejscia ({tx['wejscia']}) - skad pochodza srodki:")
    for i, we in enumerate(tx["lista_wejsc"][:ile], 1):
        if we["coinbase"]:
            print(f"   {i:>3}  coinbase: nowe monety z wydobycia bloku")
        else:
            print(f"   {i:>3}  wyjscie {we['indeks']} transakcji {we['poprzednia_tx']}")
    if tx["wejscia"] > ile:
        print(f"        ... i jeszcze {tx['wejscia'] - ile}")
    razem = sum(wy["wartosc"] for wy in tx["lista_wyjsc"])
    print(f"  wyjscia ({tx['wyjscia']}), razem {btc(razem)}:")
    for i, wy in enumerate(tx["lista_wyjsc"][:ile], 1):
        typ, adres = opisz_skrypt(wy["skrypt"])
        print(f"   {i:>3}  {btc(wy['wartosc']):>20}  {typ:<14} {adres or ''}")
    if tx["wyjscia"] > ile:
        print(f"        ... i jeszcze {tx['wyjscia'] - ile}")
    if not all(we["coinbase"] for we in tx["lista_wejsc"]):
        print("  (oplaty nie da sie policzyc: wejscia wskazuja tylko poprzednie transakcje, bez kwot)")


def _pobierz_i_wypisz_tx(polaczenie, hash_hex):
    """getdata o transakcje, czekanie i wypisanie. Zwraca True, gdy sie udalo"""
    tx = polaczenie.pobierz_tx(hash_hex)
    if tx is not None:
        wypisz_tx(tx)
        return True
    if polaczenie.nie_znaleziono:
        print("wezel odpowiedzial notfound: nie ma tej transakcji "
              "(wydaje tylko transakcje z mempoola, czyli jeszcze niewpisane do bloku)")
    elif not polaczenie.aktywne:
        print("polaczenie zostalo zerwane")
    else:
        print(f"brak odpowiedzi w ciagu {LIMIT_TX} sekund")
    return False


def polecenie_tx(argumenty):
    numer, argumenty = _rozdziel_numer(argumenty)
    if len(argumenty) > 1:
        print("popraw polecenie, poprawne uzycie: tx [nr] [hash]")
        return
    polaczenie = wybierz_polaczenie(numer)
    if polaczenie is None:
        return

    if argumenty: # konkretna transakcja
        hash_hex = argumenty[0].lower()
        if not _czy_hash(hash_hex):
            print("hash musi miec 64 znaki hex")
            return
        print(f"pobieram transakcje {hash_hex}...")
        _pobierz_i_wypisz_tx(polaczenie, hash_hex)
        return

    # bez hasha: najnowsza transakcja ogloszona przez wezel
    ogloszone = list(polaczenie.ogloszone_tx)
    for hash_hex in reversed(ogloszone[-3:]): # gdy najnowszej juz nie ma, probujemy wczesniejszych
        print(f"najnowsza transakcja ogloszona przez wezel: {hash_hex}, pobieram...")
        if _pobierz_i_wypisz_tx(polaczenie, hash_hex) or not polaczenie.aktywne:
            return

    if polaczenie.ostatnia_tx is not None:
        print("ostatnia odebrana transakcja:")
        wypisz_tx(polaczenie.ostatnia_tx)
    elif not ogloszone:
        print("wezel nie ogloszil jeszcze zadnej transakcji - poczekaj kilka sekund i sprobuj ponownie")


def wypisz_block(blok):
    wysokosc = lancuch.wysokosc(blok["hash"])
    print(f"block: {blok['hash']}" + (f"  (wysokosc {wysokosc})" if wysokosc is not None else ""))
    print(f"  prev={blok['prev_hash']}")
    print(f"  merkle={blok['merkle_root']}")
    czas = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(blok["czas"]))
    print(f"  czas={czas} bits={blok['bits']:#010x} nonce={blok['nonce']}")
    print(f"  tx_count={blok['tx_count']} rozmiar={blok['rozmiar']} B")
    for i, h in enumerate(blok["tx_hashes"][:5], 1):
        print(f"    tx[{i}] {h}")
    if len(blok["tx_hashes"]) > 5:
        print(f"    ... i jeszcze {len(blok['tx_hashes']) - 5}")
    if blok["transakcje"]:
        coinbase = blok["transakcje"][0]
        print(f"  nagroda w coinbase (nagroda za blok + oplaty): "
              f"{btc(sum(wy['wartosc'] for wy in coinbase['lista_wyjsc']))}")
    print("  poprawnosc bloku:")
    wyniki = sprawdz_blok(blok)
    for nazwa, ok, opis in wyniki:
        print(f"    [{'OK' if ok else 'BLAD'}] {nazwa}: {opis}")
    print("  => blok " + ("POPRAWNY" if all(ok for _, ok, _ in wyniki) else "NIEPOPRAWNY"))


def _pobierz_i_wypisz_block(polaczenie, hash_hex):
    print(f"pobieram blok {hash_hex}...")
    blok = polaczenie.pobierz_block(hash_hex)
    if blok is not None:
        wypisz_block(blok)
    elif polaczenie.nie_znaleziono:
        print("wezel odpowiedzial notfound: nie ma tego bloku")
    elif not polaczenie.aktywne:
        print("polaczenie zostalo zerwane")
    else:
        print(f"brak odpowiedzi w ciagu {LIMIT_BLOKU} sekund")


def polecenie_block(argumenty):
    numer, argumenty = _rozdziel_numer(argumenty)
    if len(argumenty) > 1:
        print("popraw polecenie, poprawne uzycie: block [nr] [hash]")
        return
    polaczenie = wybierz_polaczenie(numer)
    if polaczenie is None:
        return
    if argumenty:
        hash_hex = argumenty[0].lower()
        if not _czy_hash(hash_hex):
            print("hash musi miec 64 znaki hex")
            return
        _pobierz_i_wypisz_block(polaczenie, hash_hex)
        return
    blok = polaczenie.ostatni_block
    if blok is None:
        print("brak odebranej wiadomosci block na tym polaczeniu (pobierz: block <hash> albo findblock)")
        return
    wypisz_block(blok)


def znajdz_hash_bloku(polaczenie, wysokosc):
    """Hash bloku na danej wysokosci: kolejne getheaders od najblizszego znanego punktu lancucha

    Kazdy pobrany naglowek musi laczyc sie z poprzednim i miec poprawny proof-of-work.
    """
    znany = lancuch.hash_na(wysokosc)
    if znany is not None:
        return znany
    w, hash_hex = lancuch.najblizszy_ponizej(wysokosc)
    print(f"szukam od znanego bloku na wysokosci {w}: {wysokosc - w} naglowkow do pobrania "
          f"(po {MAX_HEADERS} w jednej wiadomosci headers)")
    zapytan = 0
    while w < wysokosc:
        naglowki = polaczenie.pobierz_headers([hash_hex])
        if not naglowki:
            print("wezel nie odeslal naglowkow" if polaczenie.aktywne else "polaczenie zostalo zerwane")
            return None
        blad = sprawdz_naglowki(naglowki, hash_hex)
        if blad:
            print(f"niepoprawne naglowki od wezla: {blad}")
            return None
        for i, n in enumerate(naglowki, 1):
            punkt = lancuch.hash_na(w + i)
            if punkt is not None and punkt != n["hash"]:
                print(f"naglowek na wysokosci {w + i} niezgodny z punktem kontrolnym - inny lancuch")
                return None
            lancuch.dodaj(w + i, n)
        w += len(naglowki)
        hash_hex = naglowki[-1]["hash"]
        zapytan += 1
        if zapytan % 5 == 0:
            print(f"  ... wysokosc {w}")
    return lancuch.hash_na(wysokosc)


def polecenie_findblock(argumenty):
    # tu jedna liczba to zawsze wysokosc; dwie: numer polaczenia i wysokosc
    if not (1 <= len(argumenty) <= 2) or not all(a.isdigit() for a in argumenty):
        print("popraw polecenie, poprawne uzycie: findblock [nr] <wysokosc>")
        return
    polaczenie = wybierz_polaczenie(argumenty[:-1])
    if polaczenie is None:
        return
    wysokosc = int(argumenty[-1])
    najwyzszy = polaczenie.version["wysokosc"] if polaczenie.version else 0
    if wysokosc > najwyzszy:
        print(f"wezel zna tylko {najwyzszy} blokow - nie ma bloku na wysokosci {wysokosc}")
        return
    start = time.monotonic()
    hash_hex = znajdz_hash_bloku(polaczenie, wysokosc)
    if hash_hex is None:
        return
    print(f"blok na wysokosci {wysokosc}: {hash_hex} (znaleziony w {time.monotonic() - start:.1f} s)")
    _pobierz_i_wypisz_block(polaczenie, hash_hex)


def _lista_magazynu(typ):
    transakcje, bloki = magazyn.ostatnie()
    lista = transakcje if typ == "tx" else bloki
    if not lista:
        print(f"magazyn jest pusty - najpierw pobierz {'transakcje: tx' if typ == 'tx' else 'blok: block <hash> albo findblock'}")
        return
    print(f"{'transakcje' if typ == 'tx' else 'bloki'} w magazynie (ostatnie {min(10, len(lista))} z {len(lista)}):")
    for h in lista[-10:]:
        print(f"  {h}")


def polecenie_sendtx(argumenty):
    numer, argumenty = _rozdziel_numer(argumenty)
    if not argumenty:
        _lista_magazynu("tx")
        return
    if len(argumenty) > 1:
        print("popraw polecenie, poprawne uzycie: sendtx [nr] <hash z magazynu | transakcja w hex>")
        return
    tekst = argumenty[0].lower()
    if _czy_hash(tekst):
        bajty = magazyn.tx(tekst)
        if bajty is None:
            print("nie ma tej transakcji w magazynie (sendtx bez argumentow pokazuje, co jest)")
            return
    else:
        try:
            bajty = bytes.fromhex(tekst)
            tx = odczytaj_tx(bajty)
        except ValueError as blad:
            print(f"to nie jest poprawna transakcja w hex: {blad}")
            return
        magazyn.dodaj_tx(tx["hash"], bajty)
    polaczenie = wybierz_polaczenie(numer)
    if polaczenie is None:
        return
    tx = odczytaj_tx(bajty)
    if not polaczenie.wyslij_tx(bajty):
        print("polaczenie nie jest aktywne")
        return
    print(f"wyslano tx {tx['hash']} ({len(bajty)} B)")


def polecenie_sendblock(argumenty):
    numer, argumenty = _rozdziel_numer(argumenty)
    if not argumenty:
        _lista_magazynu("block")
        return
    if len(argumenty) > 1 or not _czy_hash(argumenty[0].lower()):
        print("popraw polecenie, poprawne uzycie: sendblock [nr] <hash z magazynu>")
        return
    bajty = magazyn.block(argumenty[0].lower())
    if bajty is None:
        print("nie ma tego bloku w magazynie (sendblock bez argumentow pokazuje, co jest)")
        return
    polaczenie = wybierz_polaczenie(numer)
    if polaczenie is None:
        return
    if not polaczenie.wyslij_block(bajty):
        print("polaczenie nie jest aktywne")
        return
    print(f"wyslano block {argumenty[0].lower()} ({len(bajty)} B)")


def polecenie_headers(argumenty):
    numer, argumenty = _rozdziel_numer(argumenty)
    if not (1 <= len(argumenty) <= 2) or not _czy_hash(argumenty[0].lower()) \
            or (len(argumenty) == 2 and not argumenty[1].isdigit()):
        print(f"popraw polecenie, poprawne uzycie: headers [nr] <hash_od> [ile, najwyzej {MAX_HEADERS}]")
        return
    ile = min(int(argumenty[1]), MAX_HEADERS) if len(argumenty) == 2 else MAX_HEADERS
    naglowki = lancuch.naglowki_po([argumenty[0].lower()], limit=ile)
    if not naglowki:
        print("nie znam naglowkow po tym bloku - najpierw pobierz je (findblock albo getheaders)")
        return
    polaczenie = wybierz_polaczenie(numer)
    if polaczenie is None:
        return
    if not polaczenie.wyslij_headers(naglowki):
        print("polaczenie nie jest aktywne")
        return
    print(f"wyslano headers: {len(naglowki)} naglowkow")


def polecenie_disconnect(argumenty):
    polaczenie = wybierz_polaczenie(argumenty) # numer z argumentu albo jedyne polaczenie
    if polaczenie is None:
        return
    polaczenie.rozlacz() # zleca zamkniecie gniazda watkowi sieci
    for numer, p in list(polaczenia.items()): 
        if p is polaczenie: 
            del polaczenia[numer]


def polecenie_loglevel(argumenty):
    if not argumenty: # samo "loglevel": pokazujemy obecny poziom
        print(f"obecny poziom logow na ekranie: {logi.aktualny_poziom()}")
        print(f"dostepne poziomy: {', '.join(logi.POZIOMY)}")
        return

    poziom = argumenty[0].lower() 

    if poziom not in logi.POZIOMY:
        print(f"nieznany poziom: {poziom} (dostepne: {', '.join(logi.POZIOMY)})")
        return

    logi.ustaw_poziom(poziom) # zmienia tylko to, co widac na ekranie

    print(f"poziom logow na ekranie: {poziom} (plik {logi.PLIK_LOGU} dostaje zawsze wszystko)")


def polecenie_help(argumenty):
    print("polecenia:")
    print("     connect <adres> [port]  polacz sie z wezlem Bitcoina (mozna z kilkoma naraz)")
    print("     status [nr]             lista polaczen albo dane jednego wezla")
    print("     ping [nr]               sprawdz, czy wezel odpowiada, i zmierz czas odpowiedzi")
    print("     seeds                   zapytaj seedy DNS i dopisz liste stala do rejestru adresow")
    print("     getaddr [nr]            popros wezel o adresy innych wezlow (addr)")
    print("     peers [ile]             pokaz poznane adresy (domyslnie 20 najswiezszych)")
    print("     crawl [ile] [rundy]     odpytaj wezly z rejestru o ich adresy")
    print("     stats                   podsumowanie rejestru adresow")
    print("     inv [nr]                pokaz ostatnie inventory (inv/getdata)")
    print("     inv [nr] <tx|block> <hash>...  wyslij inv: \"mam te bloki/transakcje\"")
    print("     getdata [nr] <hash> [typ]  popros o obiekt (domyslnie block, mozna tx)")
    print("     getblocks [nr] <loc> [stop]  popros o inventory blokow")
    print("     getheaders [nr] <loc> [stop]  popros o naglowki blokow")
    print("     message [nr] [tekst]    wyslij diagnostyczne message albo pokaz ostatnie")
    print("     reject [nr] ...         wyslij reject albo pokaz ostatnio odebrany")
    print("     alert [nr] [payload] [sig]  wyslij alert (hex) albo pokaz ostatni")
    print("     tx [nr] [hash]          pobierz najnowsza ogloszona transakcje (albo te o hashu)")
    print("     block [nr] [hash]       pobierz blok i sprawdz poprawnosc (bez hasha: ostatni odebrany)")
    print("     findblock [nr] <wys>    znajdz blok na danej wysokosci w lancuchu, pobierz i sprawdz")
    print("     sendtx [nr] [hash|hex]  wyslij transakcje (tx); bez argumentu: lista w magazynie")
    print("     sendblock [nr] [hash]   wyslij blok (block); bez argumentu: lista w magazynie")
    print("     headers [nr] <hash> [ile]  wyslij do 2000 znanych naglowkow po bloku <hash>")
    print("     disconnect [nr]         rozlacz sie z wezlem")
    print("                             [nr] mozna pominac, gdy jest tylko jedno polaczenie")
    print("     loglevel [poziom]       pokaz albo zmien poziom logow na ekranie")
    print("                             (debug, info, warning, error)")
    print("     help                    pomoc")
    print("     exit                    wyjscie")

POLECENIA = {
    "connect": polecenie_connect,
    "status": polecenie_status,
    "ping": polecenie_ping,
    "seeds": polecenie_seeds,
    "getaddr": polecenie_getaddr,
    "peers": polecenie_peers,
    "crawl": polecenie_crawl,
    "stats": polecenie_stats,
    "inv": polecenie_inv,
    "getdata": polecenie_getdata,
    "getblocks": polecenie_getblocks,
    "getheaders": polecenie_getheaders,
    "message": polecenie_message,
    "reject": polecenie_reject,
    "alert": polecenie_alert,
    "tx": polecenie_tx,
    "block": polecenie_block,
    "findblock": polecenie_findblock,
    "sendtx": polecenie_sendtx,
    "sendblock": polecenie_sendblock,
    "headers": polecenie_headers,
    "disconnect": polecenie_disconnect,
    "loglevel": polecenie_loglevel,
    "help": polecenie_help,
}


# podpowiadanie polecen klawiszem TAB

try:
    import msvcrt 
    readline = None
except ImportError:
    msvcrt = None
    try:
        import readline
    except ImportError:
        readline = None


def pasujace_polecenia(tekst):
    """Lista polecen zaczynajacych sie od tekstu"""
    return [nazwa for nazwa in list(POLECENIA) + ["exit"] if nazwa.startswith(tekst)]


def podpowiedz(tekst, numer):
    """readline wola te funkcje po wcisnieciu TAB: numer = 0, 1, 2..."""

    if readline is not None and " " in readline.get_line_buffer().lstrip():
        return None  # podpowiadamy tylko pierwsze slowo

    pasujace = pasujace_polecenia(tekst)
    if numer < len(pasujace):
        return pasujace[numer] + " "
    return None


def wlacz_podpowiadanie():
    """Podpina funkcje podpowiedz() pod klawisz TAB"""
    if msvcrt is not None:
        return # na Windowsie TAB obsluguje wczytaj_linie()
    if readline is None:
        log.info("brak biblioteki readline, TAB nie dziala")
        return
    readline.set_completer(podpowiedz)
    readline.parse_and_bind("tab: complete")


def pisz(tekst):
    """Wypisuje tekst bez przechodzenia do nowej linii i od razu pokazuje go na ekranie"""
    sys.stdout.write(tekst)
    sys.stdout.flush()


def wczytaj_linie(zacheta):
    """na Windowsie z podpowiadaniem TAB"""
    if msvcrt is None or not sys.stdin.isatty():
        return input(zacheta)

    pisz(zacheta)
    linia = "" # to, co uzytkownik do tej pory wpisal
    while True:
        znak = msvcrt.getwch()

        if znak == "\r": # Enter
            pisz("\n")
            return linia
        if znak == "\x03": # Ctrl+C
            raise KeyboardInterrupt
        if znak == "\x1a": # Ctrl+Z 
            raise EOFError
        if znak in ("\x00", "\xe0"): 
            msvcrt.getwch() 
            continue

        if znak == "\x08": 
            if linia:
                linia = linia[:-1]
                pisz("\b \b") 
            continue

        if znak == "\t": # TAB
            if " " in linia:
                continue # podpowiadamy tylko pierwsze slowo 
            pasujace = pasujace_polecenia(linia)
            if len(pasujace) == 1: # jedno pasujace
                dopisz = pasujace[0][len(linia):] + " "
                linia += dopisz
                pisz(dopisz)
            elif len(pasujace) > 1: 
                pisz("\n" + "  ".join(pasujace) + "\n" + zacheta + linia)
            continue

        if znak.isprintable():
            linia += znak
            pisz(znak) 


#  pętla poleceń

def main():
    """Start programu"""
    logi.skonfiguruj()      
    wlacz_podpowiadanie()   
    petla.start() # uruchamia watek "siec" z petla zdarzen
    log.debug("BitLab uruchomiony")

    # adres wezla podany przy starcie
    argumenty_startu = sys.argv[1:] 
    if argumenty_startu:
        polecenie_connect(argumenty_startu)
    while True: 
        try:
            linia = wczytaj_linie("bitlab> ").split()
        except (EOFError, KeyboardInterrupt): 
            print()
            break
        if not linia: # pusty Enter: nic nie robimy
            continue

        nazwa, argumenty = linia[0], linia[1:] # pierwsze slowo to polecenie, reszta to argumenty
        log.debug(f"polecenie: {' '.join(linia)}")
        if nazwa == "exit":
            break
        if nazwa in POLECENIA:
            POLECENIA[nazwa](argumenty) 
        else:
            print(f"nieznane polecenie: {nazwa}")

    for p in polaczenia.values(): # przy wyjsciu zamykamy wszystkie polaczenia
        if p.aktywne:
            p.rozlacz()
    log.debug("BitLab zakonczony")
    print("papa")


if __name__ == "__main__":
    main()
